//! CloudFront distribution control plane and native origin delivery.
//! Unsupported configuration is rejected before publishing any distribution.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use axum::body::{to_bytes, Body};
use axum::response::Response;
use bytes::Bytes;
use http::{header, uri::Authority, HeaderMap, Method, StatusCode, Uri};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::amplify::HostingOrigin;
use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::identity::trusted_role;
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use quick_xml::events::Event;
use quick_xml::Reader;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Mutex;
use uuid::Uuid;

mod cache_policy;
mod config;
mod origin;
mod origin_access_control;
mod persistence;
mod tags;
mod vpc_origin;
use cache_policy::CacheKey;
pub use config::{CloudFrontConfig, ViewerCountries};
use origin::Origin;
use origin_access_control::OriginAccessControl;
pub use persistence::CloudFrontPersistenceError;
use persistence::Persistence;
use tags::Tags;

const API: &str = "/2020-05-31";
const NS: &str = "http://cloudfront.amazonaws.com/doc/2020-05-31/";
const MAX_BODY: usize = 64 * 1024;
const MAX_CACHE_ENTRIES: usize = 256;
const MAX_CACHE_BYTES: usize = 16 * 1024 * 1024;
const MAX_OBJECT_BYTES: usize = 1024 * 1024;
const MAX_VIEWER_BYTES: usize = 16 * 1024 * 1024;
const MAX_XML_NODES: usize = 256;
const MAX_XML_DEPTH: usize = 32;
const MAX_DISTRIBUTION_PAGE_SIZE: usize = 100;
// Canonical XML can expand each input byte to an entity, add the namespace,
// and synthesize the OriginGroups and Quantity elements.
const MAX_STORED_CONFIG_BYTES: usize = MAX_BODY * "&quot;".len() + NS.len() + 128;
const MAX_STORED_CONFIG_NODES: usize = MAX_XML_NODES + 2;
const MAX_CACHE_TTL_SECONDS: u64 = 60;
const VIEWER_DOMAIN_SUFFIX: &str = ".cloudfront.localhost";
const DEFAULT_ERROR_CACHE_TTL_SECONDS: u64 = 10;
const VIEWER_RESPONSE_HEADERS: &[&str] = &[
    "content-type",
    "content-encoding",
    "etag",
    "last-modified",
    "cache-control",
    "expires",
];

#[derive(Clone, Copy)]
enum ViewerProtocol {
    AllowAll,
    RedirectToHttps,
    HttpsOnly,
}

#[derive(Clone, Copy)]
enum CachePolicy {
    Legacy(Duration),
    Managed(&'static cache_policy::ManagedCachePolicy),
}

impl CachePolicy {
    fn managed(self) -> Option<&'static cache_policy::ManagedCachePolicy> {
        match self {
            Self::Legacy(_) => None,
            Self::Managed(policy) => Some(policy),
        }
    }

    fn forwards_cookies(self) -> bool {
        self.managed()
            .is_some_and(cache_policy::ManagedCachePolicy::forwards_cookies)
    }

    fn success_ttl(self, headers: &HeaderMap) -> Duration {
        match self {
            Self::Legacy(ttl) => {
                if prohibits_caching(headers) {
                    Duration::ZERO
                } else {
                    ttl
                }
            }
            Self::Managed(policy) => {
                if policy.min_ttl == 0 && prohibits_caching(headers) {
                    return Duration::ZERO;
                }
                let seconds = origin_cache_age(headers)
                    .or_else(|| {
                        let expires = headers.get(header::EXPIRES)?.to_str().ok()?;
                        let expires = httpdate::parse_http_date(expires).ok()?;
                        Some(
                            expires
                                .duration_since(SystemTime::now())
                                .unwrap_or_default()
                                .as_secs(),
                        )
                    })
                    .unwrap_or(policy.default_ttl);
                Duration::from_secs(
                    seconds.clamp(policy.min_ttl, policy.max_ttl.min(MAX_CACHE_TTL_SECONDS)),
                )
            }
        }
    }

    fn error_ttl(
        self,
        status: StatusCode,
        headers: &HeaderMap,
        custom: Option<&CustomError>,
    ) -> Duration {
        let minimum = match (self, custom) {
            (Self::Managed(policy), _) if policy.max_ttl == 0 => return Duration::ZERO,
            (Self::Legacy(_), None) => return Duration::ZERO,
            (_, Some(custom)) => custom.ttl.as_secs(),
            (Self::Managed(_), None) => DEFAULT_ERROR_CACHE_TTL_SECONDS,
        };
        let age = origin_cache_age(headers);
        let cacheable = match status.as_u16() {
            404 | 414 | 501 => !prohibits_caching(headers),
            500 | 502..=504 => true,
            400 | 403 | 405 | 412 | 415 => age.is_some(),
            _ => false,
        };
        if !cacheable {
            return Duration::ZERO;
        }
        let minimum = match self {
            Self::Managed(policy) => minimum.max(policy.min_ttl),
            Self::Legacy(_) => minimum,
        };
        Duration::from_secs(age.unwrap_or(0).max(minimum).min(MAX_CACHE_TTL_SECONDS))
    }
}

fn cache_directives(headers: &HeaderMap) -> impl Iterator<Item = &str> {
    headers
        .get_all("cache-control")
        .into_iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|header| header.split(',').map(str::trim))
}

fn prohibits_caching(headers: &HeaderMap) -> bool {
    cache_directives(headers).any(|directive| {
        let name = directive.split('=').next().unwrap_or_default().trim();
        ["private", "no-store", "no-cache"]
            .iter()
            .any(|directive| name.eq_ignore_ascii_case(directive))
            && !excludes_set_cookie(directive)
    })
}

fn excludes_set_cookie(directive: &str) -> bool {
    directive.split_once('=').is_some_and(|(name, fields)| {
        name.trim().eq_ignore_ascii_case("no-cache")
            && fields.trim().eq_ignore_ascii_case("\"Set-Cookie\"")
    })
}

fn origin_cache_age(headers: &HeaderMap) -> Option<u64> {
    ["s-maxage", "max-age"].into_iter().find_map(|name| {
        cache_directives(headers).find_map(|directive| {
            let (key, value) = directive.split_once('=')?;
            if !key.trim().eq_ignore_ascii_case(name) {
                return None;
            }
            value.trim().trim_matches('"').parse().ok()
        })
    })
}

#[derive(Clone)]
struct CustomError {
    page: Option<(Uri, StatusCode)>,
    ttl: Duration,
}

#[derive(Clone)]
struct Config {
    xml: String,
    caller_reference: String,
    origin: Origin,
    origin_access_control_id: Option<String>,
    enabled: bool,
    default_root_object: Option<String>,
    viewer_protocol: ViewerProtocol,
    cache_policy: CachePolicy,
    custom_errors: Arc<BTreeMap<StatusCode, CustomError>>,
}

struct Distribution {
    id: String,
    account: String,
    etag: u64,
    cache_generation: u64,
    updated_at: String,
    config: Config,
    tags: Tags,
    cache: HashMap<CacheKey, Cached>,
    cache_bytes: usize,
    invalidations: Vec<Invalidation>,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Invalidation {
    id: String,
    caller_reference: String,
    paths: Vec<String>,
    created_at: String,
}

#[derive(Clone)]
struct Cached {
    status: StatusCode,
    body: Bytes,
    headers: HeaderMap,
    expires: Instant,
}

impl Cached {
    fn size(&self) -> usize {
        self.body.len()
            + self
                .headers
                .iter()
                .map(|(name, value)| {
                    std::mem::size_of::<(http::HeaderName, http::HeaderValue)>()
                        + name.as_str().len()
                        + value.len()
                })
                .sum::<usize>()
    }
}

#[derive(Default)]
struct State {
    distributions: BTreeMap<String, Distribution>,
    caller_refs: HashMap<(String, String), String>,
    origin_access_controls: HashMap<String, BTreeMap<String, OriginAccessControl>>,
    vpc_origins: HashMap<String, BTreeMap<String, vpc_origin::VpcOrigin>>,
}

struct ListPage<'a> {
    marker: &'a str,
    max_items: usize,
}

impl<'a> ListPage<'a> {
    fn parse(query: Option<&'a str>, default_size: usize) -> Option<Self> {
        let mut marker = None;
        let mut max_items = None;
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|s| !s.is_empty())
        {
            match pair.split_once('=')? {
                ("Marker", value)
                    if marker.is_none() && value.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                {
                    marker = Some(value);
                }
                ("MaxItems", value) if max_items.is_none() => {
                    max_items = Some(value.parse::<usize>().ok()?);
                }
                _ => return None,
            }
        }
        Some(Self {
            marker: marker.unwrap_or_default(),
            max_items: max_items.unwrap_or(default_size),
        })
    }
}

#[derive(Clone)]
pub struct CloudFrontHandler {
    registry: Weak<ServiceRegistry>,
    state: Arc<Mutex<State>>,
    persistence: Option<Arc<Persistence>>,
    origin_dns: Option<Arc<OriginDnsResolver>>,
    amplify: Option<Arc<dyn HostingOrigin>>,
    viewer_countries: ViewerCountries,
}

pub type OriginDnsResolver = dyn Fn(&str, &str) -> Option<std::net::Ipv4Addr> + Send + Sync;

impl CloudFrontHandler {
    pub fn new(registry: &Arc<ServiceRegistry>) -> Arc<Self> {
        Arc::new(Self {
            registry: Arc::downgrade(registry),
            state: Arc::new(Mutex::new(State::default())),
            persistence: None,
            origin_dns: None,
            amplify: None,
            viewer_countries: ViewerCountries::default(),
        })
    }

    async fn process(&self, request: &ServiceRequest) -> Response {
        let path = request.uri.path();
        if path.starts_with(API) {
            let handler = self.clone();
            let request = request.clone();
            tokio::task::spawn_blocking(move || handler.control(&request))
                .await
                .unwrap_or_else(|_| error("InternalError", 500))
        } else {
            self.viewer(request).await
        }
    }

    fn control(&self, request: &ServiceRequest) -> Response {
        if request.body.len() > MAX_BODY {
            return error("InvalidArgument", 400);
        }
        let path = request.uri.path().trim_end_matches('/');
        if let Some(response) = self.origin_access_control(request, path) {
            return response;
        }
        if let Some(response) = self.vpc_origin_control(request, path) {
            return response;
        }
        if let Some(response) = self.cache_policy(request, path) {
            return response;
        }
        if path == format!("{API}/tagging") && request.method == Method::GET {
            return self.list_tags(request);
        }
        if path == format!("{API}/distribution") {
            return match request.method {
                Method::POST => self.create(request),
                Method::GET => self.list(request),
                _ => error("InvalidArgument", 400),
            };
        }
        let Some(suffix) = path.strip_prefix(&format!("{API}/distribution/")) else {
            return error("NoSuchDistribution", 404);
        };
        let segments: Vec<&str> = suffix.split('/').collect();
        match segments.as_slice() {
            [id] => match request.method {
                Method::GET => self.get(request, id, false),
                Method::DELETE => self.delete(request, id),
                _ => error("InvalidArgument", 400),
            },
            [id, "config"] => match request.method {
                Method::GET => self.get(request, id, true),
                Method::PUT => self.update(request, id),
                _ => error("InvalidArgument", 400),
            },
            [id, "invalidation"] => match request.method {
                Method::POST => self.invalidate(request, id),
                Method::GET => self.list_invalidations(request, id),
                _ => error("InvalidArgument", 400),
            },
            [id, "invalidation", inv_id] if request.method == Method::GET => {
                self.get_invalidation(request, id, inv_id)
            }
            _ => error("NoSuchDistribution", 404),
        }
    }

    fn commit(
        &self,
        request: &ServiceRequest,
        operation: &'static str,
        write: impl FnOnce(&Persistence) -> Result<(), CloudFrontPersistenceError>,
    ) -> bool {
        let Some(persistence) = self.persistence.as_deref() else {
            return true;
        };
        if write(persistence).is_err() {
            tracing::error!(
                service = "cloudfront", operation, request_id = %request.request_id,
                cause_code = "state_write_failed", "CloudFront state write failed"
            );
            return false;
        }
        true
    }

    fn authorize_control_plane(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: String,
    ) -> bool {
        self.authorize_control_plane_with_context(
            request,
            action,
            resource,
            verified_request_context(request),
        )
    }

    fn authorize_control_plane_with_context(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: String,
        context: BTreeMap<String, Vec<String>>,
    ) -> bool {
        let Some(registry) = self.registry.upgrade() else {
            return false;
        };
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return true;
        };
        if !evaluator.strict_sigv4_required() {
            return true;
        }
        let identity = RequestIdentity {
            account_id: request.account_id.clone(),
            access_key_id: request
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .and_then(RequestIdentity::access_key_from_authorization),
            arn: None,
        };
        evaluator
            .authorize(AuthorizationRequest {
                request_identity: identity,
                delegated_identity: trusted_role(request),
                source_service: "cloudfront".into(),
                action: action.into(),
                resource,
                context,
            })
            .is_ok()
    }

    fn create(&self, request: &ServiceRequest) -> Response {
        let id = format!(
            "E{}",
            Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase()
        );
        let (config, tags) = match request.uri.query() {
            Some("WithTags" | "WithTags=") => {
                let (config, tags) = match tags::parse_distribution(&request.body) {
                    Ok(parsed) => parsed,
                    Err(code) => return config_error(code),
                };
                let mut context = verified_request_context(request);
                tags::insert_context(&mut context, "aws:requesttag", &tags);
                context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
                if !self.authorize_control_plane_with_context(
                    request,
                    "cloudfront:CreateDistribution",
                    "*".into(),
                    context.clone(),
                ) || !self.authorize_control_plane_with_context(
                    request,
                    "cloudfront:TagResource",
                    distribution_arn(&request.account_id, &id),
                    context,
                ) {
                    return error("AccessDenied", 403);
                }
                (config, tags)
            }
            None => {
                if !self.authorize_control_plane(
                    request,
                    "cloudfront:CreateDistribution",
                    "*".into(),
                ) {
                    return error("AccessDenied", 403);
                }
                match parse_config(&request.body) {
                    Ok(config) => (config, Tags::new()),
                    Err(code) => return config_error(code),
                }
            }
            Some(_) => return error("InvalidArgument", 400),
        };
        let mut state = self.state.blocking_lock();
        if !state.accepts_origin_access_control(&request.account_id, &config) {
            return error("InvalidOriginAccessControl", 400);
        }
        if !state.accepts_vpc_origin(&request.account_id, &config) {
            return error("InvalidArgument", 400);
        }
        if state
            .caller_refs
            .contains_key(&(request.account_id.clone(), config.caller_reference.clone()))
        {
            return error("DistributionAlreadyExists", 409);
        }
        if state.distributions.len() >= 1000 {
            return error("TooManyDistributions", 400);
        }
        let distribution = Distribution {
            id: id.clone(),
            account: request.account_id.clone(),
            etag: 1,
            cache_generation: 0,
            updated_at: timestamp(),
            config,
            tags,
            cache: HashMap::new(),
            cache_bytes: 0,
            invalidations: Vec::new(),
        };
        if !self.commit(request, "CreateDistribution", |store| {
            store.save_distribution(
                &distribution,
                &distribution.config,
                distribution.etag,
                &distribution.updated_at,
            )
        }) {
            return error("InternalError", 500);
        }
        let xml = distribution_xml(&distribution);
        let domain = domain(&id);
        state.caller_refs.insert(
            (
                request.account_id.clone(),
                distribution.config.caller_reference.clone(),
            ),
            id.clone(),
        );
        state.distributions.insert(id.clone(), distribution);
        xml_response(
            201,
            &xml,
            Some("1"),
            Some(&format!("{API}/distribution/{id}")),
            Some(&domain),
        )
    }

    fn get(&self, request: &ServiceRequest, id: &str, config_only: bool) -> Response {
        let state = self.state.blocking_lock();
        let Some(dist) = state
            .distributions
            .get(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        let xml = if config_only {
            dist.config.xml.clone()
        } else {
            distribution_xml(dist)
        };
        xml_response(200, &xml, Some(&dist.etag.to_string()), None, None)
    }

    fn list(&self, request: &ServiceRequest) -> Response {
        if !self.authorize_control_plane(request, "cloudfront:ListDistributions", "*".into()) {
            return error("AccessDenied", 403);
        }
        let Some(ListPage { marker, max_items }) =
            ListPage::parse(request.uri.query(), MAX_DISTRIBUTION_PAGE_SIZE)
        else {
            return error("InvalidArgument", 400);
        };
        let state = self.state.blocking_lock();
        let mut distributions = state
            .distributions
            .range::<str, _>((Excluded(marker), Unbounded))
            .map(|(_, distribution)| distribution)
            .filter(|distribution| distribution.account == request.account_id);
        let page: Vec<_> = distributions
            .by_ref()
            .take(max_items.min(MAX_DISTRIBUTION_PAGE_SIZE))
            .collect();
        let truncated = distributions.next().is_some();
        let next_marker = page
            .last()
            .filter(|_| truncated)
            .map(|distribution| format!("<NextMarker>{}</NextMarker>", distribution.id))
            .unwrap_or_default();
        let items = page
            .iter()
            .map(|distribution| distribution_summary_xml(distribution))
            .collect::<String>();
        let items = if items.is_empty() {
            items
        } else {
            format!("<Items>{items}</Items>")
        };
        let xml = format!("<DistributionList xmlns=\"{NS}\"><Marker>{marker}</Marker><MaxItems>{max_items}</MaxItems><IsTruncated>{truncated}</IsTruncated><Quantity>{}</Quantity>{items}{next_marker}</DistributionList>", page.len());
        xml_response(200, &xml, None, None, None)
    }

    fn update(&self, request: &ServiceRequest, id: &str) -> Response {
        if !self.authorize_control_plane(
            request,
            "cloudfront:UpdateDistribution",
            distribution_arn(&request.account_id, id),
        ) {
            return error("AccessDenied", 403);
        }
        let config = match parse_config(&request.body) {
            Ok(config) => config,
            Err(code) => return config_error(code),
        };
        let Some(match_etag) = request
            .headers
            .get("if-match")
            .and_then(|h| h.to_str().ok())
        else {
            return error("PreconditionFailed", 412);
        };
        let mut state = self.state.blocking_lock();
        if !state.accepts_origin_access_control(&request.account_id, &config) {
            return error("InvalidOriginAccessControl", 400);
        }
        if !state.accepts_vpc_origin(&request.account_id, &config) {
            return error("InvalidArgument", 400);
        }
        let Some(dist) = state
            .distributions
            .get_mut(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        if match_etag != dist.etag.to_string() {
            return error("PreconditionFailed", 412);
        }
        if config.caller_reference != dist.config.caller_reference {
            return error("IllegalUpdate", 400);
        }
        let Some(etag) = dist.etag.checked_add(1) else {
            return error("InternalError", 500);
        };
        let updated_at = timestamp();
        if !self.commit(request, "UpdateDistribution", |store| {
            store.save_distribution(dist, &config, etag, &updated_at)
        }) {
            return error("InternalError", 500);
        }
        dist.config = config;
        dist.etag = etag;
        dist.updated_at = updated_at;
        dist.cache_generation += 1;
        dist.cache.clear();
        dist.cache_bytes = 0;
        xml_response(
            200,
            &distribution_xml(dist),
            Some(&dist.etag.to_string()),
            None,
            None,
        )
    }

    fn delete(&self, request: &ServiceRequest, id: &str) -> Response {
        if !self.authorize_control_plane(
            request,
            "cloudfront:DeleteDistribution",
            distribution_arn(&request.account_id, id),
        ) {
            return error("AccessDenied", 403);
        }
        let Some(match_etag) = request
            .headers
            .get("if-match")
            .and_then(|h| h.to_str().ok())
        else {
            return error("PreconditionFailed", 412);
        };
        let mut state = self.state.blocking_lock();
        let Some(dist) = state
            .distributions
            .get(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        if match_etag != dist.etag.to_string() {
            return error("PreconditionFailed", 412);
        }
        if dist.config.enabled {
            return error("DistributionNotDisabled", 409);
        }
        if !self.commit(request, "DeleteDistribution", |store| {
            store.delete_distribution(&request.account_id, id)
        }) {
            return error("InternalError", 500);
        }
        let caller = dist.config.caller_reference.clone();
        state.distributions.remove(id);
        state
            .caller_refs
            .remove(&(request.account_id.clone(), caller));
        Response::builder()
            .status(204)
            .body(Body::empty())
            .expect("valid response")
    }

    fn invalidate(&self, request: &ServiceRequest, id: &str) -> Response {
        let (caller_reference, paths) = match parse_invalidation(&request.body) {
            Ok(parsed) => parsed,
            Err(code) => return error(code, 400),
        };
        let mut state = self.state.blocking_lock();
        let Some(dist) = state
            .distributions
            .get_mut(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        if let Some(previous) = dist
            .invalidations
            .iter()
            .find(|i| i.caller_reference == caller_reference)
        {
            if previous.paths != paths {
                return error("InvalidationBatchAlreadyExists", 400);
            }
            return xml_response(
                201,
                &invalidation_xml(previous),
                None,
                Some(&format!(
                    "{API}/distribution/{id}/invalidation/{}",
                    previous.id
                )),
                None,
            );
        }
        let invalidation = Invalidation {
            id: format!(
                "I{}",
                Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase()
            ),
            caller_reference,
            paths,
            created_at: timestamp(),
        };
        if !self.commit(request, "CreateInvalidation", |store| {
            store.save_invalidation(&request.account_id, id, &invalidation)
        }) {
            return error("InternalError", 500);
        }
        dist.cache_generation += 1;
        if invalidation.paths.iter().any(|path| path == "/*") {
            dist.cache.clear();
            dist.cache_bytes = 0;
        } else {
            let mut removed_bytes = 0;
            dist.cache.retain(|key, entry| {
                let expired = invalidation
                    .paths
                    .iter()
                    .any(|path| key.matches_invalidation(path));
                if expired {
                    removed_bytes += entry.size();
                }
                !expired
            });
            dist.cache_bytes -= removed_bytes;
        }
        let xml = invalidation_xml(&invalidation);
        let location = format!("{API}/distribution/{id}/invalidation/{}", invalidation.id);
        dist.invalidations.insert(0, invalidation);
        xml_response(201, &xml, None, Some(&location), None)
    }

    fn get_invalidation(&self, request: &ServiceRequest, id: &str, inv_id: &str) -> Response {
        let state = self.state.blocking_lock();
        let Some(dist) = state
            .distributions
            .get(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        let Some(invalidation) = dist.invalidations.iter().find(|i| i.id == inv_id) else {
            return error("NoSuchInvalidation", 404);
        };
        xml_response(200, &invalidation_xml(invalidation), None, None, None)
    }

    fn list_invalidations(&self, request: &ServiceRequest, id: &str) -> Response {
        let mut marker = "";
        let mut max_items = 100usize;
        if let Some(query) = request.uri.query() {
            for pair in query.split('&') {
                let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                match key {
                    "Marker" => marker = value,
                    "MaxItems" => match value.parse::<usize>() {
                        Ok(value) if value > 0 => max_items = value,
                        _ => return error("InvalidArgument", 400),
                    },
                    _ => {}
                }
            }
        }
        let state = self.state.blocking_lock();
        let Some(dist) = state
            .distributions
            .get(id)
            .filter(|d| d.account == request.account_id)
        else {
            return error("NoSuchDistribution", 404);
        };
        let start = if marker.is_empty() {
            0
        } else {
            match dist.invalidations.iter().position(|i| i.id == marker) {
                Some(position) => position + 1,
                None => return error("InvalidArgument", 400),
            }
        };
        let end = start
            .saturating_add(max_items)
            .min(dist.invalidations.len());
        let page = &dist.invalidations[start..end];
        let items = page
            .iter()
            .map(|i| {
                format!("<InvalidationSummary><Id>{}</Id><CreateTime>{}</CreateTime><Status>Completed</Status></InvalidationSummary>", i.id, i.created_at)
            })
            .collect::<String>();
        let truncated = end < dist.invalidations.len();
        let next_marker = if truncated {
            format!(
                "<NextMarker>{}</NextMarker>",
                page.last().expect("nonempty page").id
            )
        } else {
            String::new()
        };
        let xml = format!("<InvalidationList xmlns=\"{NS}\"><Marker>{}</Marker><MaxItems>{max_items}</MaxItems><IsTruncated>{truncated}</IsTruncated><Quantity>{}</Quantity><Items>{items}</Items>{next_marker}</InvalidationList>", escape(marker), page.len());
        xml_response(200, &xml, None, None, None)
    }

    async fn viewer(&self, request: &ServiceRequest) -> Response {
        if request.method != Method::GET && request.method != Method::HEAD {
            return viewer_error(405);
        }
        let Some(authority) = request
            .headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .and_then(|host| host.parse::<Authority>().ok())
            .filter(|authority| !authority.as_str().contains('@'))
        else {
            return viewer_error(404);
        };
        let Some(label) = viewer_distribution_label(authority.host()) else {
            return viewer_error(404);
        };
        let distribution_id = label.to_ascii_uppercase();
        let id = distribution_id.as_str();
        let (
            origin,
            key,
            account,
            private_origin,
            cached,
            revision,
            cache_generation,
            cache_policy,
            custom_errors,
            vpc_endpoint,
        ) = {
            let state = self.state.lock().await;
            let Some(dist) = state
                .distributions
                .get(id)
                .filter(|d| d.account == request.account_id && d.config.enabled)
            else {
                return viewer_error(404);
            };
            if let Some(response) =
                viewer_protocol_response(request, &authority, dist.config.viewer_protocol)
            {
                return response;
            }
            let path = if request.uri.path() == "/" {
                match &dist.config.default_root_object {
                    Some(root) => format!("/{root}"),
                    None if dist.config.origin.default_path_is_available() => "/".to_owned(),
                    None => return viewer_error(404),
                }
            } else {
                request.uri.path().to_owned()
            };
            if path.contains("..")
                || path.len() > 1024
                || matches!(dist.config.cache_policy, CachePolicy::Legacy(_))
                    && request.uri.query().is_some()
            {
                return viewer_error(400);
            }
            let private_origin = dist.config.origin_access_control_id.is_some();
            let Ok(key) = CacheKey::new(
                path,
                request,
                dist.config.cache_policy.managed(),
                &self.viewer_countries,
            ) else {
                return viewer_error(400);
            };
            let cached = dist
                .cache
                .get(&key)
                .filter(|entry| !private_origin && entry.expires > Instant::now())
                .cloned();
            (
                dist.config.origin.clone(),
                key,
                dist.account.clone(),
                private_origin,
                cached,
                dist.etag,
                dist.cache_generation,
                dist.config.cache_policy,
                dist.config.custom_errors.clone(),
                dist.config
                    .origin
                    .vpc_origin_id()
                    .and_then(|id| state.vpc_origin(&dist.account, id))
                    .map(|origin| origin.config.clone()),
            )
        };
        if let Some(entry) = cached {
            return viewer_response(
                entry.status,
                entry.headers,
                entry.body,
                request.method == Method::HEAD,
                true,
            );
        }
        let Some(registry) = self.registry.upgrade() else {
            return viewer_error(503);
        };
        let Some(dispatcher) = registry.internal_dispatcher() else {
            return viewer_error(503);
        };
        let origin_headers = key.origin_headers(&request.headers, cache_policy.managed());
        let fetch = |uri: Uri| {
            let origin = &origin;
            let registry = &registry;
            let dispatcher = &dispatcher;
            let account = &account;
            let vpc_endpoint = vpc_endpoint.as_ref();
            let origin_headers = origin_headers.clone();
            async move {
                origin
                    .fetch(
                        registry,
                        dispatcher,
                        request,
                        account,
                        id,
                        private_origin,
                        uri,
                        origin_headers,
                        self.origin_dns.as_ref(),
                        self.amplify.as_deref(),
                        vpc_endpoint,
                    )
                    .await
            }
        };
        let mut response = match fetch(key.uri.clone()).await {
            Ok(response) => response,
            Err(status) => return viewer_error(status),
        };
        let origin_status = response.status();
        let custom_error = custom_errors.get(&origin_status);
        let error_ttl = cache_policy.error_ttl(origin_status, response.headers(), custom_error);
        let mut custom_page_available = true;
        if let Some((page, viewer_status)) = custom_error.and_then(|error| error.page.as_ref()) {
            response = match fetch(page.clone()).await {
                Ok(response) => response,
                Err(status) => viewer_error(status),
            };
            custom_page_available = response.status().is_success();
            if custom_page_available {
                *response.status_mut() = *viewer_status;
            }
        }
        let status = response.status();
        let origin_headers = response.headers().clone();
        let body = match to_bytes(response.into_body(), MAX_VIEWER_BYTES).await {
            Ok(body) => body,
            Err(_) => return viewer_error(502),
        };
        let mut viewer_headers = HeaderMap::new();
        for &name in VIEWER_RESPONSE_HEADERS {
            if let Some(value) = origin_headers.get(name) {
                viewer_headers.insert(name, value.clone());
            }
        }
        if cache_policy.forwards_cookies() {
            for value in origin_headers.get_all(header::SET_COOKIE) {
                viewer_headers.append(header::SET_COOKIE, value.clone());
            }
        }
        // Protected reads re-evaluate the bucket policy on every request.
        let ttl = if origin_status == StatusCode::OK {
            cache_policy.success_ttl(&origin_headers)
        } else if custom_page_available {
            error_ttl
        } else {
            Duration::ZERO
        };
        if !private_origin
            && !ttl.is_zero()
            && request.method == Method::GET
            && body.len() <= MAX_OBJECT_BYTES
            && key.is_retainable()
            && (cache_policy.forwards_cookies() || !origin_headers.contains_key(header::SET_COOKIE))
        {
            let mut entry = Cached {
                status,
                body: body.clone(),
                headers: viewer_headers.clone(),
                expires: Instant::now() + ttl,
            };
            if cache_directives(&origin_headers).any(excludes_set_cookie) {
                entry.headers.remove(header::SET_COOKIE);
            }
            let size = entry.size();
            if size > MAX_CACHE_BYTES {
                return viewer_response(status, viewer_headers, body, false, false);
            }
            let mut state = self.state.lock().await;
            if let Some(dist) = state.distributions.get_mut(id).filter(|d| {
                d.etag == revision && d.cache_generation == cache_generation && d.config.enabled
            }) {
                while dist.cache.len() >= MAX_CACHE_ENTRIES
                    || dist.cache_bytes + size > MAX_CACHE_BYTES
                {
                    let Some(first) = dist.cache.keys().next().cloned() else {
                        break;
                    };
                    if let Some(removed) = dist.cache.remove(&first) {
                        dist.cache_bytes -= removed.size();
                    }
                }
                if let Some(old) = dist.cache.remove(&key) {
                    dist.cache_bytes -= old.size();
                }
                dist.cache_bytes += size;
                dist.cache.insert(key, entry);
            }
        }
        viewer_response(
            status,
            viewer_headers,
            body,
            request.method == Method::HEAD,
            false,
        )
    }
}

#[async_trait]
impl NativeHandler for CloudFrontHandler {
    async fn has_global_resources(&self, account: &str) -> Result<bool, &'static str> {
        let state = self.state.lock().await;
        Ok(state.origin_access_controls.contains_key(account)
            || state.vpc_origins.contains_key(account)
            || state.distributions.values().any(|d| d.account == account))
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        self.process(&request).await
    }
}

pub fn register(registry: &Arc<ServiceRegistry>) -> Arc<CloudFrontHandler> {
    register_handler(registry, CloudFrontHandler::new(registry))
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    cipher: StateCipher,
) -> Result<Arc<CloudFrontHandler>, CloudFrontPersistenceError> {
    register_with_state_and_origin_dns(registry, database, cipher, None)
}

pub fn register_with_state_and_origin_dns(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    cipher: StateCipher,
    origin_dns: Option<Arc<OriginDnsResolver>>,
) -> Result<Arc<CloudFrontHandler>, CloudFrontPersistenceError> {
    register_with_state_and_origins(registry, database, cipher, origin_dns, None)
}

pub fn register_with_state_and_origins(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    cipher: StateCipher,
    origin_dns: Option<Arc<OriginDnsResolver>>,
    amplify: Option<Arc<dyn HostingOrigin>>,
) -> Result<Arc<CloudFrontHandler>, CloudFrontPersistenceError> {
    register_with_config(
        registry,
        database,
        cipher,
        origin_dns,
        amplify,
        ViewerCountries::default(),
    )
}

pub fn register_with_config(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    cipher: StateCipher,
    origin_dns: Option<Arc<OriginDnsResolver>>,
    amplify: Option<Arc<dyn HostingOrigin>>,
    viewer_countries: ViewerCountries,
) -> Result<Arc<CloudFrontHandler>, CloudFrontPersistenceError> {
    let persistence = Persistence::new(database, cipher)?;
    let state = persistence.restore()?;
    Ok(register_handler(
        registry,
        Arc::new(CloudFrontHandler {
            registry: Arc::downgrade(registry),
            state: Arc::new(Mutex::new(state)),
            persistence: Some(Arc::new(persistence)),
            origin_dns,
            amplify,
            viewer_countries,
        }),
    ))
}

fn register_handler(
    registry: &Arc<ServiceRegistry>,
    handler: Arc<CloudFrontHandler>,
) -> Arc<CloudFrontHandler> {
    registry.register_native(
        ServiceName::new("cloudfront"),
        ServiceMetadata::new(AwsProtocol::RestXml, None),
        handler.clone(),
    );
    handler
}

fn timestamp() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("RFC3339 timestamp")
}
fn distribution_arn(account: &str, id: &str) -> String {
    format!("arn:aws:cloudfront::{account}:distribution/{id}")
}
fn domain(id: &str) -> String {
    format!("{id}{VIEWER_DOMAIN_SUFFIX}")
}

/// Whether this DNS name belongs to the local distribution viewer namespace.
pub fn is_viewer_hostname(hostname: &str) -> bool {
    viewer_distribution_label(hostname).is_some()
}

fn viewer_distribution_label(hostname: &str) -> Option<&str> {
    let suffix_start = hostname.len().checked_sub(VIEWER_DOMAIN_SUFFIX.len())?;
    let (label, suffix) = hostname.split_at_checked(suffix_start)?;
    (suffix.eq_ignore_ascii_case(VIEWER_DOMAIN_SUFFIX)
        && !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    .then_some(label)
}
fn distribution_xml(dist: &Distribution) -> String {
    format!("<Distribution xmlns=\"{NS}\"><Id>{}</Id><ARN>arn:aws:cloudfront::{}:distribution/{}</ARN><Status>Deployed</Status><LastModifiedTime>{}</LastModifiedTime><DomainName>{}</DomainName><InProgressInvalidationBatches>0</InProgressInvalidationBatches>{}</Distribution>", dist.id, dist.account, dist.id, dist.updated_at, domain(&dist.id), dist.config.xml)
}
fn invalidation_xml(invalidation: &Invalidation) -> String {
    let items = invalidation
        .paths
        .iter()
        .map(|path| format!("<Path>{}</Path>", escape(path)))
        .collect::<String>();
    format!("<Invalidation xmlns=\"{NS}\"><Id>{}</Id><Status>Completed</Status><CreateTime>{}</CreateTime><InvalidationBatch><Paths><Quantity>{}</Quantity><Items>{items}</Items></Paths><CallerReference>{}</CallerReference></InvalidationBatch></Invalidation>", invalidation.id, invalidation.created_at, invalidation.paths.len(), escape(&invalidation.caller_reference))
}
fn distribution_summary_xml(dist: &Distribution) -> String {
    format!("<DistributionSummary><Id>{}</Id><ARN>arn:aws:cloudfront::{}:distribution/{}</ARN><Status>Deployed</Status><LastModifiedTime>{}</LastModifiedTime><DomainName>{}</DomainName><Enabled>{}</Enabled><Comment></Comment><Aliases><Quantity>0</Quantity></Aliases><Origins><Quantity>1</Quantity></Origins></DistributionSummary>", dist.id, dist.account, dist.id, dist.updated_at, domain(&dist.id), dist.config.enabled)
}
fn xml_response(
    status: u16,
    xml: &str,
    etag: Option<&str>,
    location: Option<&str>,
    _domain: Option<&str>,
) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/xml");
    if let Some(etag) = etag {
        builder = builder.header("etag", etag);
    }
    if let Some(location) = location {
        builder = builder.header("location", location);
    }
    builder
        .body(Body::from(xml.to_owned()))
        .expect("valid XML response")
}
fn config_error(code: &str) -> Response {
    match code {
        cache_policy::NOT_FOUND => error(code, 404),
        _ => error(code, 400),
    }
}

fn error(code: &str, status: u16) -> Response {
    let message = match code {
        cache_policy::NOT_FOUND => "The cache policy does not exist.",
        _ => code,
    };
    error_with_message(code, status, message)
}
fn error_with_message(code: &str, status: u16, message: &str) -> Response {
    let xml = format!("<ErrorResponse xmlns=\"{NS}\"><Error><Type>Sender</Type><Code>{code}</Code><Message>{}</Message></Error><RequestId>locallycloud</RequestId></ErrorResponse>", escape(message));
    xml_response(status, &xml, None, None, None)
}
fn viewer_error(status: u16) -> Response {
    let mut response = Response::builder()
        .status(status)
        .header("content-type", "text/plain");
    if matches!(status, 502 | 504) {
        response = response.header("x-cache", "Error from cloudfront");
    }
    response
        .body(Body::from("CloudFront request failed"))
        .expect("valid response")
}

fn viewer_protocol_response(
    request: &ServiceRequest,
    authority: &Authority,
    policy: ViewerProtocol,
) -> Option<Response> {
    match policy {
        ViewerProtocol::AllowAll => return None,
        ViewerProtocol::RedirectToHttps | ViewerProtocol::HttpsOnly => {}
    }
    let transport = verified_request_context(request);
    match (
        policy,
        transport
            .get("aws:securetransport")
            .and_then(|values| values.first())
            .map(String::as_str),
    ) {
        (_, Some("true")) => None,
        (ViewerProtocol::RedirectToHttps, Some("false")) => {
            let path = request
                .uri
                .path_and_query()
                .map_or("/", |path| path.as_str());
            Some(
                Response::builder()
                    .status(StatusCode::MOVED_PERMANENTLY)
                    .header("location", format!("https://{authority}{path}"))
                    .body(Body::empty())
                    .unwrap_or_else(|_| viewer_error(400)),
            )
        }
        _ => Some(viewer_error(403)),
    }
}

fn viewer_response(
    status: StatusCode,
    mut headers: HeaderMap,
    body: Bytes,
    head: bool,
    hit: bool,
) -> Response {
    headers.insert(
        "x-cache",
        http::HeaderValue::from_static(if hit {
            "Hit from cloudfront"
        } else {
            "Miss from cloudfront"
        }),
    );
    let mut response = Response::new(if head {
        Body::empty()
    } else {
        Body::from(body)
    });
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    response
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[derive(Default)]
struct Node {
    name: String,
    text: String,
    children: Vec<Node>,
}
impl Node {
    fn write_xml(&self, xml: &mut String, root: bool) {
        use std::fmt::Write;
        let _ = write!(xml, "<{}", self.name);
        if root {
            let _ = write!(xml, " xmlns=\"{NS}\"");
        }
        xml.push('>');
        xml.push_str(&escape(&self.text));
        for child in &self.children {
            child.write_xml(xml, false);
        }
        let _ = write!(xml, "</{}>", self.name);
    }

    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|n| n.name == name)
    }
    fn children(&self, name: &str) -> Vec<&Node> {
        self.children.iter().filter(|n| n.name == name).collect()
    }
    fn value(&self, name: &str) -> Result<&str, &'static str> {
        self.child(name)
            .map(|n| n.text.as_str())
            .ok_or("InvalidArgument")
    }
    fn quantity(&self) -> Result<usize, &'static str> {
        self.value("Quantity")?
            .parse()
            .map_err(|_| "InvalidArgument")
    }
}
fn parse_xml(body: &[u8]) -> Result<Node, &'static str> {
    parse_xml_with_text(body, true)
}
fn parse_xml_with_text(body: &[u8], trim_text: bool) -> Result<Node, &'static str> {
    parse_xml_document(body, trim_text, MAX_BODY, MAX_XML_NODES)
}

fn parse_xml_document(
    body: &[u8],
    trim_text: bool,
    max_bytes: usize,
    max_nodes: usize,
) -> Result<Node, &'static str> {
    if body.is_empty() || body.len() > max_bytes {
        return Err("InvalidArgument");
    }
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(trim_text);
    let mut stack: Vec<Node> = Vec::new();
    let mut result = None;
    let mut count = 0;
    loop {
        let event = reader.read_event().map_err(|_| "InvalidArgument")?;
        if matches!(event, Event::Start(_) | Event::Empty(_)) {
            count += 1;
            if count > max_nodes || stack.len() >= MAX_XML_DEPTH {
                return Err("InvalidArgument");
            }
        }
        match event {
            Event::Start(event) => {
                let name = event.local_name().as_ref().to_owned();
                stack.push(Node {
                    name,
                    ..Node::default()
                });
            }
            Event::Empty(event) => {
                let name = event.local_name().as_ref().to_owned();
                let node = Node {
                    name,
                    ..Node::default()
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if result.replace(node).is_some() {
                    return Err("InvalidArgument");
                }
            }
            Event::Text(event) => {
                let text =
                    quick_xml::escape::unescape(event.as_ref()).map_err(|_| "InvalidArgument")?;
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(&text);
                } else if !text.trim().is_empty() {
                    return Err("InvalidArgument");
                }
            }
            Event::GeneralRef(reference) => {
                let parent = stack.last_mut().ok_or("InvalidArgument")?;
                let character = match reference.as_ref() {
                    "amp" => '&',
                    "lt" => '<',
                    "gt" => '>',
                    "apos" => '\'',
                    "quot" => '"',
                    _ => reference
                        .resolve_char_ref()
                        .map_err(|_| "InvalidArgument")?
                        .ok_or("InvalidArgument")?,
                };
                parent.text.push(character);
            }
            Event::CData(event) => {
                let text = event.as_ref();
                if let Some(parent) = stack.last_mut() {
                    parent.text.push_str(text);
                } else {
                    return Err("InvalidArgument");
                }
            }
            Event::End(_) => {
                let node = stack.pop().ok_or("InvalidArgument")?;
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if result.replace(node).is_some() {
                    return Err("InvalidArgument");
                }
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) => {}
            _ => return Err("InvalidArgument"),
        }
    }
    if !stack.is_empty() {
        return Err("InvalidArgument");
    }
    result.ok_or("InvalidArgument")
}
fn empty_collection(node: Option<&Node>) -> Result<(), &'static str> {
    if let Some(node) = node {
        if node.quantity()? != 0
            || node
                .child("Items")
                .is_some_and(|items| !items.children.is_empty())
        {
            return Err("InvalidArgument");
        }
    }
    Ok(())
}
fn only_children(node: &Node, names: &[&str]) -> Result<(), &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    if node.children.iter().any(|child| {
        let name = child.name.as_str();
        !names.contains(&name) || !seen.insert(name)
    }) {
        return Err("InvalidArgument");
    }
    Ok(())
}
fn parse_config(body: &[u8]) -> Result<Config, &'static str> {
    let root = parse_xml(body)?;
    parse_distribution_config(root)
}

fn restore_config(body: &[u8]) -> Result<Config, &'static str> {
    let root = parse_xml_document(
        body,
        false,
        MAX_STORED_CONFIG_BYTES,
        MAX_STORED_CONFIG_NODES,
    )?;
    parse_distribution_config(root)
}

fn optional_default(node: &Node, name: &str, default: &str) -> Result<(), &'static str> {
    if node
        .child(name)
        .is_some_and(|child| child.text != default || !child.children.is_empty())
    {
        return Err("InvalidArgument");
    }
    Ok(())
}

fn validate_get_head_methods(node: &Node, fields: &[&str]) -> Result<(), &'static str> {
    only_children(node, fields)?;
    let items = node.child("Items").ok_or("InvalidArgument")?;
    if items
        .children
        .iter()
        .any(|child| child.name != "Method" || !child.children.is_empty())
    {
        return Err("InvalidArgument");
    }
    let mut methods = items
        .children
        .iter()
        .map(|n| n.text.as_str())
        .collect::<Vec<_>>();
    methods.sort_unstable();
    if node.quantity()? != 2 || methods != ["GET", "HEAD"] {
        return Err("InvalidArgument");
    }
    Ok(())
}

fn parse_distribution_config(mut root: Node) -> Result<Config, &'static str> {
    if root.name != "DistributionConfig" {
        return Err("InvalidArgument");
    }
    only_children(
        &root,
        &[
            "CallerReference",
            "Aliases",
            "DefaultRootObject",
            "Origins",
            "DefaultCacheBehavior",
            "Comment",
            "Enabled",
            "ViewerCertificate",
            "CustomErrorResponses",
            "CacheBehaviors",
            "ContinuousDeploymentPolicyId",
            "HttpVersion",
            "IsIPV6Enabled",
            "Logging",
            "OriginGroups",
            "PriceClass",
            "Restrictions",
            "Staging",
            "WebACLId",
        ],
    )?;
    if root.child("OriginGroups").is_none() {
        root.children.push(Node {
            name: "OriginGroups".into(),
            children: vec![Node {
                name: "Quantity".into(),
                text: "0".into(),
                ..Node::default()
            }],
            ..Node::default()
        });
    }
    let caller_reference = root.value("CallerReference")?;
    if caller_reference.is_empty() || caller_reference.len() > 128 {
        return Err("InvalidArgument");
    }
    if root.value("Comment")?.len() > 128 {
        return Err("InvalidArgument");
    }
    let enabled = match root.value("Enabled")? {
        "true" => true,
        "false" => false,
        _ => return Err("InvalidArgument"),
    };
    empty_collection(root.child("Aliases"))?;
    empty_collection(root.child("CacheBehaviors"))?;
    let custom_errors = parse_custom_errors(root.child("CustomErrorResponses"))?;
    empty_collection(root.child("OriginGroups"))?;
    for (name, default) in [
        ("WebACLId", ""),
        ("ContinuousDeploymentPolicyId", ""),
        ("HttpVersion", "http2"),
        ("IsIPV6Enabled", "false"),
        ("PriceClass", "PriceClass_All"),
        ("Staging", "false"),
    ] {
        optional_default(&root, name, default)?;
    }
    if let Some(logging) = root.child("Logging") {
        only_children(logging, &["Enabled", "IncludeCookies", "Bucket", "Prefix"])?;
        if logging.value("Enabled")? != "false" {
            return Err("InvalidArgument");
        }
        optional_default(logging, "IncludeCookies", "false")?;
        optional_default(logging, "Bucket", "")?;
        optional_default(logging, "Prefix", "")?;
    }
    if let Some(restrictions) = root.child("Restrictions") {
        only_children(restrictions, &["GeoRestriction"])?;
        let geo = restrictions
            .child("GeoRestriction")
            .ok_or("InvalidArgument")?;
        only_children(geo, &["RestrictionType", "Quantity", "Items"])?;
        if geo.value("RestrictionType")? != "none" {
            return Err("InvalidArgument");
        }
        empty_collection(Some(geo))?;
    }
    if let Some(cert) = root.child("ViewerCertificate") {
        only_children(
            cert,
            &["CloudFrontDefaultCertificate", "MinimumProtocolVersion"],
        )?;
        if cert.value("CloudFrontDefaultCertificate")? != "true" {
            return Err("InvalidArgument");
        }
        optional_default(cert, "MinimumProtocolVersion", "TLSv1")?;
    }
    let origins = root.child("Origins").ok_or("InvalidArgument")?;
    only_children(origins, &["Quantity", "Items"])?;
    if origins.quantity()? != 1 {
        return Err("InvalidArgument");
    }
    let items = origins.child("Items").ok_or("InvalidArgument")?;
    let [origin] = items.children.as_slice() else {
        return Err("InvalidArgument");
    };
    if origin.name != "Origin" {
        return Err("InvalidArgument");
    }
    only_children(
        origin,
        &[
            "Id",
            "DomainName",
            "S3OriginConfig",
            "CustomOriginConfig",
            "VpcOriginConfig",
            "OriginPath",
            "OriginAccessControlId",
            "ConnectionAttempts",
            "ConnectionTimeout",
            "CustomHeaders",
        ],
    )?;
    optional_default(origin, "ConnectionAttempts", "3")?;
    optional_default(origin, "ConnectionTimeout", "10")?;
    empty_collection(origin.child("CustomHeaders"))?;
    let origin_id = origin.value("Id")?;
    let target = Origin::parse(origin)?;
    let behavior = root
        .child("DefaultCacheBehavior")
        .ok_or("InvalidArgument")?;
    if behavior.value("TargetOriginId")? != origin_id {
        return Err("InvalidArgument");
    }
    let viewer_protocol = match behavior.value("ViewerProtocolPolicy")? {
        "allow-all" => ViewerProtocol::AllowAll,
        "redirect-to-https" => ViewerProtocol::RedirectToHttps,
        "https-only" => ViewerProtocol::HttpsOnly,
        _ => return Err("InvalidArgument"),
    };
    only_children(
        behavior,
        &[
            "TargetOriginId",
            "ViewerProtocolPolicy",
            "OriginRequestPolicyId",
            "ResponseHeadersPolicyId",
            "TrustedSigners",
            "TrustedKeyGroups",
            "LambdaFunctionAssociations",
            "FunctionAssociations",
            "FieldLevelEncryptionId",
            "AllowedMethods",
            "ForwardedValues",
            "DefaultTTL",
            "MinTTL",
            "MaxTTL",
            "CachePolicyId",
            "Compress",
            "SmoothStreaming",
        ],
    )?;
    for (name, default) in [
        ("OriginRequestPolicyId", ""),
        ("ResponseHeadersPolicyId", ""),
        ("Compress", "false"),
        ("SmoothStreaming", "false"),
    ] {
        optional_default(behavior, name, default)?;
    }
    for collection in ["TrustedSigners", "TrustedKeyGroups"] {
        let node = behavior.child(collection);
        if let Some(node) = node {
            optional_default(node, "Enabled", "false")?;
        }
        empty_collection(node)?;
    }
    empty_collection(behavior.child("LambdaFunctionAssociations"))?;
    empty_collection(behavior.child("FunctionAssociations"))?;
    if behavior
        .child("FieldLevelEncryptionId")
        .is_some_and(|n| !n.text.is_empty())
    {
        return Err("InvalidArgument");
    }
    if let Some(methods) = behavior.child("AllowedMethods") {
        validate_get_head_methods(methods, &["Quantity", "Items", "CachedMethods"])?;
        if let Some(cached) = methods.child("CachedMethods") {
            validate_get_head_methods(cached, &["Quantity", "Items"])?;
        }
    }
    if let Some(forwarded) = behavior.child("ForwardedValues") {
        only_children(
            forwarded,
            &["QueryString", "Cookies", "Headers", "QueryStringCacheKeys"],
        )?;
        if forwarded.value("QueryString")? != "false" {
            return Err("InvalidArgument");
        }
        if forwarded
            .child("Cookies")
            .ok_or("InvalidArgument")?
            .value("Forward")?
            != "none"
        {
            return Err("InvalidArgument");
        }
        empty_collection(forwarded.child("Headers"))?;
        empty_collection(forwarded.child("QueryStringCacheKeys"))?;
    }
    optional_default(behavior, "MinTTL", "0")?;
    let legacy_ttl = behavior
        .child("DefaultTTL")
        .map(|n| n.text.parse::<u64>().map_err(|_| "InvalidArgument"))
        .transpose()?
        .unwrap_or(MAX_CACHE_TTL_SECONDS)
        .min(MAX_CACHE_TTL_SECONDS);
    let max_ttl = behavior
        .child("MaxTTL")
        .map(|n| n.text.parse::<u64>().map_err(|_| "InvalidArgument"))
        .transpose()?
        .unwrap_or(MAX_CACHE_TTL_SECONDS);
    let cache_policy = match behavior
        .child("CachePolicyId")
        .map(|policy| policy.text.as_str())
        .filter(|policy| !policy.is_empty())
    {
        None => CachePolicy::Legacy(Duration::from_secs(legacy_ttl.min(max_ttl))),
        Some(_)
            if behavior.child("ForwardedValues").is_some()
                || ["DefaultTTL", "MinTTL", "MaxTTL"]
                    .iter()
                    .any(|name| behavior.child(name).is_some()) =>
        {
            return Err("InvalidArgument")
        }
        Some(id) => CachePolicy::Managed(cache_policy::managed(id).ok_or(cache_policy::NOT_FOUND)?),
    };
    if let Some(policy) = cache_policy.managed() {
        if (policy.requires_amplify() && !matches!(target, Origin::Amplify { .. }))
            || (policy.forwards_host()
                && matches!(target, Origin::S3 { .. } | Origin::ApiGateway { .. }))
        {
            return Err("InvalidArgument");
        }
    }
    let default_root_object = root
        .child("DefaultRootObject")
        .map(|n| n.text.clone())
        .filter(|n| !n.is_empty());
    if default_root_object
        .as_ref()
        .is_some_and(|n| n.starts_with('/') || n.contains("..") || n.len() > 1024)
    {
        return Err("InvalidArgument");
    }
    let mut xml = String::new();
    root.write_xml(&mut xml, true);
    Ok(Config {
        xml,
        caller_reference: caller_reference.to_owned(),
        origin: target,
        origin_access_control_id: origin
            .child("OriginAccessControlId")
            .map(|n| n.text.clone())
            .filter(|id| !id.is_empty()),
        enabled,
        default_root_object,
        viewer_protocol,
        cache_policy,
        custom_errors: Arc::new(custom_errors),
    })
}

fn parse_custom_errors(
    node: Option<&Node>,
) -> Result<BTreeMap<StatusCode, CustomError>, &'static str> {
    let mut errors = BTreeMap::new();
    let Some(node) = node else { return Ok(errors) };
    only_children(node, &["Quantity", "Items"])?;
    let items = node
        .child("Items")
        .map_or(&[][..], |items| items.children.as_slice());
    if node.quantity()? != items.len() {
        return Err("InvalidArgument");
    }
    for item in items {
        if item.name != "CustomErrorResponse" {
            return Err("InvalidArgument");
        }
        only_children(
            item,
            &[
                "ErrorCode",
                "ErrorCachingMinTTL",
                "ResponseCode",
                "ResponsePagePath",
            ],
        )?;
        let code = item
            .value("ErrorCode")?
            .parse::<u16>()
            .map_err(|_| "InvalidArgument")?;
        if !supported_error(code) {
            return Err("InvalidArgument");
        }
        let status = StatusCode::from_u16(code).map_err(|_| "InvalidArgument")?;
        let page = match (item.child("ResponsePagePath"), item.child("ResponseCode")) {
            (Some(path), Some(response_code)) => {
                let path = &path.text;
                let uri = path.parse::<Uri>().map_err(|_| "InvalidArgument")?;
                if !path.starts_with('/')
                    || path.starts_with("//")
                    || path.contains("..")
                    || path.contains('#')
                    || path.len() > 1024
                    || uri.query().is_some()
                {
                    return Err("InvalidArgument");
                }
                let response = response_code
                    .text
                    .parse::<u16>()
                    .map_err(|_| "InvalidArgument")?;
                if response != 200 && !supported_error(response) {
                    return Err("InvalidArgument");
                }
                Some((
                    uri,
                    StatusCode::from_u16(response).map_err(|_| "InvalidArgument")?,
                ))
            }
            (None, None) => None,
            _ => return Err("InvalidArgument"),
        };
        let ttl = item
            .child("ErrorCachingMinTTL")
            .map(|node| node.text.parse::<u64>().map_err(|_| "InvalidArgument"))
            .transpose()?
            .unwrap_or(DEFAULT_ERROR_CACHE_TTL_SECONDS)
            .min(MAX_CACHE_TTL_SECONDS);
        if errors
            .insert(
                status,
                CustomError {
                    page,
                    ttl: Duration::from_secs(ttl),
                },
            )
            .is_some()
        {
            return Err("InvalidArgument");
        }
    }
    Ok(errors)
}

fn supported_error(code: u16) -> bool {
    matches!(code, 400 | 403..=405 | 414 | 416 | 500..=504)
}
fn parse_invalidation(body: &[u8]) -> Result<(String, Vec<String>), &'static str> {
    let root = parse_xml(body)?;
    if root.name != "InvalidationBatch" || root.value("CallerReference")?.is_empty() {
        return Err("InvalidArgument");
    }
    let paths = root.child("Paths").ok_or("InvalidArgument")?;
    let quantity = paths.quantity()?;
    if quantity == 0 || quantity > 1000 {
        return Err("InvalidArgument");
    }
    let items = paths.child("Items").ok_or("InvalidArgument")?;
    let values: Vec<String> = items
        .children("Path")
        .iter()
        .map(|n| n.text.clone())
        .collect();
    if values.len() != quantity
        || values.iter().any(|p| {
            !p.starts_with('/') || p.len() > 1024 || p.strip_suffix('*').unwrap_or(p).contains('*')
        })
    {
        return Err("InvalidArgument");
    }
    Ok((root.value("CallerReference")?.to_owned(), values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use locallycloud_core::integration::alb::{AlbOriginApi, AlbOriginProtocol, AlbOriginTarget};
    use locallycloud_core::integration::InternalDispatcher;
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    #[test]
    fn canonical_distribution_round_trips_at_the_xml_depth_limit() {
        let config = |wrappers, leaf| {
            let comment = format!(
                "{}{leaf}{}",
                "<Node>".repeat(wrappers),
                "</Node>".repeat(wrappers)
            );
            format!("<DistributionConfig><CallerReference>depth</CallerReference><Comment>{comment}</Comment><Enabled>true</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig/></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig>")
        };
        // DistributionConfig, Comment and the leaf account for the other three levels.
        let wrappers = MAX_XML_DEPTH - 3;
        for leaf in ["<Node/>", "<Node></Node>"] {
            let accepted = parse_config(config(wrappers, leaf).as_bytes()).unwrap();
            let restored = restore_config(accepted.xml.as_bytes()).unwrap();
            assert_eq!(restored.xml, accepted.xml);
            assert!(parse_config(config(wrappers + 1, leaf).as_bytes()).is_err());
        }
    }

    struct PausedS3 {
        calls: AtomicUsize,
        entered: Notify,
        release: Notify,
    }

    #[async_trait]
    impl NativeHandler for PausedS3 {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
            Response::builder()
                .status(200)
                .header("content-type", "text/plain")
                .body(Body::from(if call == 0 { "old" } else { "new" }))
                .unwrap()
        }
    }

    pub(super) fn request(
        method: Method,
        path: &str,
        body: impl Into<Bytes>,
        host: Option<&str>,
    ) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        if let Some(host) = host {
            headers.insert("host", host.parse().unwrap());
        }
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers,
            body: body.into(),
            region: "us-east-1".into(),
            account_id: "000000000000".into(),
            request_id: "test".into(),
        }
    }

    struct ErrorPageOrigin;

    #[async_trait]
    impl NativeHandler for ErrorPageOrigin {
        async fn handle(&self, request: ServiceRequest) -> Response {
            match request.uri.path() {
                "/error.html" => Response::builder()
                    .header("content-type", "text/html")
                    .body(Body::from("custom page"))
                    .unwrap(),
                _ => viewer_error(404),
            }
        }
    }

    const API_ORIGIN_CONFIG: &str = r#"<DistributionConfig><CallerReference>api-origin</CallerReference><Comment/><Enabled>true</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>api</Id><DomainName>probe.execute-api.us-west-2.amazonaws.com</DomainName><OriginPath>/test</OriginPath><CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort><OriginProtocolPolicy>https-only</OriginProtocolPolicy><OriginSslProtocols><Quantity>1</Quantity><Items><SslProtocol>TLSv1.2</SslProtocol></Items></OriginSslProtocols></CustomOriginConfig></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>api</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig>"#;

    struct RegionalApiOrigin {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl NativeHandler for RegionalApiOrigin {
        async fn public_invoke_region(&self, _: &str, _: &str, _: &str) -> Option<String> {
            Some("us-west-2".into())
        }

        async fn handle(&self, request: ServiceRequest) -> Response {
            self.calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(
                request.headers["host"],
                "probe.execute-api.us-west-2.amazonaws.com"
            );
            assert_eq!(request.region, "us-west-2");
            assert!(!request.headers.contains_key("authorization"));
            if request.uri.path() == "/test/clip.m3u8" {
                let header = |name| {
                    request
                        .headers
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                };
                assert!(!request.headers.contains_key("cookie"));
                let query = request.uri.query().unwrap_or_default();
                let mut response = Response::new(Body::from(format!(
                    "{query}|{}|{}",
                    header("origin"),
                    header("accept-encoding"),
                )));
                if query == "start=0" {
                    response.headers_mut().insert(
                        "cache-control",
                        HeaderValue::from_static("private, no-store"),
                    );
                }
                return response;
            }
            assert_eq!(request.uri.path(), "/test/");
            Response::new(Body::from("origin response"))
        }
    }

    #[tokio::test]
    async fn regional_api_origin_uses_public_invocation_and_caches_get() {
        let registry = ServiceRegistry::with_known_services();
        let api = Arc::new(RegionalApiOrigin {
            calls: AtomicUsize::new(0),
        });
        registry.register_native(
            ServiceName::new("execute-api"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            api.clone(),
        );
        InternalDispatcher::ensure_standalone(&registry);
        let cloudfront = CloudFrontHandler::new(&registry);
        // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CustomOriginConfig.html
        let config = API_ORIGIN_CONFIG;
        let parsed = parse_config(config.as_bytes()).unwrap();
        assert!(matches!(
            restore_config(parsed.xml.as_bytes()).unwrap().origin,
            Origin::ApiGateway { .. }
        ));
        let other_host = config.replace("probe.execute-api.us-west-2.amazonaws.com", "127.0.0.1");
        assert!(parse_config(other_host.as_bytes()).is_err());
        let alb = other_host
            .replace("<HTTPPort>80</HTTPPort>", "<HTTPPort>18080</HTTPPort>")
            .replace("https-only", "http-only");
        assert!(matches!(
            parse_config(alb.as_bytes()).unwrap().origin,
            Origin::Alb { port: 18080, .. }
        ));
        let https_alb = other_host.replace("127.0.0.1", "origin.example.test");
        assert!(matches!(
            parse_config(https_alb.as_bytes()).unwrap().origin,
            Origin::Alb {
                endpoint: origin::AlbEndpoint::Https(ref hostname),
                port: 443,
                ..
            } if hostname == "origin.example.test"
        ));
        assert!(parse_config(alb.replace("127.0.0.1", "192.0.2.1").as_bytes()).is_err());
        let created = cloudfront
            .process(&request(
                Method::POST,
                &format!("{API}/distribution"),
                config,
                None,
            ))
            .await;
        assert_eq!(created.status(), 201);
        let location = created.headers()["location"].to_str().unwrap();
        let viewer_host = domain(location.rsplit('/').next().unwrap());
        let mut viewer = request(Method::GET, "/", "", Some(&viewer_host));
        viewer
            .headers
            .insert("authorization", HeaderValue::from_static("Bearer fixture"));
        for cached in ["Miss from cloudfront", "Hit from cloudfront"] {
            let served = cloudfront.process(&viewer).await;
            assert_eq!(served.status(), 200);
            assert_eq!(served.headers()["x-cache"], cached);
            assert_eq!(
                to_bytes(served.into_body(), MAX_BODY).await.unwrap(),
                "origin response"
            );
        }
        let management = request(Method::GET, "/@connections/id", "", Some(&viewer_host));
        assert_eq!(cloudfront.process(&management).await.status(), 400);
        assert_eq!(api.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn media_package_varies_cache_and_origin_on_the_same_fields() {
        let registry = ServiceRegistry::with_known_services();
        let api = Arc::new(RegionalApiOrigin {
            calls: AtomicUsize::new(0),
        });
        registry.register_native(
            ServiceName::new("execute-api"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            api.clone(),
        );
        InternalDispatcher::ensure_standalone(&registry);
        let cloudfront = CloudFrontHandler::new(&registry);
        let policy_id = cache_policy::MEDIA_PACKAGE_ID;
        let policy = cloudfront
            .process(&request(
                Method::GET,
                &format!("{API}/cache-policy/{policy_id}/config"),
                Bytes::new(),
                None,
            ))
            .await;
        assert_eq!(policy.status(), 200);
        let xml = to_bytes(policy.into_body(), MAX_BODY).await.unwrap();
        let policy = parse_xml(&xml).unwrap();
        let fields = policy
            .child("ParametersInCacheKeyAndForwardedToOrigin")
            .unwrap();
        assert_eq!(fields.value("EnableAcceptEncodingGzip").unwrap(), "true");
        assert_eq!(fields.value("EnableAcceptEncodingBrotli").unwrap(), "false");
        let queries = fields.child("QueryStringsConfig").unwrap();
        assert_eq!(queries.value("QueryStringBehavior").unwrap(), "whitelist");
        let query_list = queries.child("QueryStrings").unwrap();
        assert_eq!(query_list.quantity().unwrap(), 4);
        let items = query_list.child("Items").unwrap();
        let names: Vec<_> = items
            .children("Name")
            .iter()
            .map(|name| name.text.as_str())
            .collect();
        assert_eq!(names, ["aws.manifestfilter", "start", "end", "m"]);

        let config = API_ORIGIN_CONFIG.replace(
            "</DefaultCacheBehavior>",
            &format!("<CachePolicyId>{policy_id}</CachePolicyId></DefaultCacheBehavior>"),
        );
        let created = cloudfront
            .process(&request(
                Method::POST,
                &format!("{API}/distribution"),
                config,
                None,
            ))
            .await;
        assert_eq!(created.status(), 201);
        let location = created.headers()["location"].to_str().unwrap();
        let host = domain(location.rsplit('/').next().unwrap());

        let viewer = |query: &str, origin: &'static str, encoding: &'static str| {
            let mut viewer = request(Method::GET, &format!("/clip.m3u8?{query}"), "", Some(&host));
            viewer
                .headers
                .insert("origin", HeaderValue::from_static(origin));
            viewer
                .headers
                .insert("accept-encoding", HeaderValue::from_static(encoding));
            viewer
                .headers
                .insert("cookie", HeaderValue::from_static("session=fixture"));
            viewer
                .headers
                .insert("authorization", HeaderValue::from_static("Bearer fixture"));
            viewer
        };
        let get = |viewer| {
            let cloudfront = &cloudfront;
            async move {
                let response = cloudfront.process(&viewer).await;
                assert_eq!(response.status(), 200);
                let cache = response.headers()["x-cache"].clone();
                let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
                (cache, body)
            }
        };

        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
        let a = "https://one.example";
        let b = "https://two.example";
        let (cache, body) = get(viewer("ignored=one&start=12&m=1", a, "br,gzip")).await;
        assert_eq!(cache, "Miss from cloudfront");
        assert_eq!(body, "start=12&m=1|https://one.example|gzip");
        let (cache, body) = get(viewer("start=12&m=1&ignored=two", a, "gzip,deflate")).await;
        assert_eq!(cache, "Hit from cloudfront");
        assert_eq!(body, "start=12&m=1|https://one.example|gzip");
        for (query, origin, encoding, expected) in [
            (
                "start=13&m=1",
                a,
                "gzip",
                "start=13&m=1|https://one.example|gzip",
            ),
            (
                "start=12&m=1",
                b,
                "gzip",
                "start=12&m=1|https://two.example|gzip",
            ),
            (
                "start=12&m=1",
                a,
                "br,gzip;q=0",
                "start=12&m=1|https://one.example|identity",
            ),
        ] {
            let (cache, body) = get(viewer(query, origin, encoding)).await;
            assert_eq!(cache, "Miss from cloudfront");
            assert_eq!(body, expected);
        }
        assert_eq!(api.calls.load(Ordering::SeqCst), 4);
        for _ in 0..2 {
            assert_eq!(
                get(viewer("start=0", a, "gzip")).await.0,
                "Miss from cloudfront"
            );
        }

        for (index, pattern) in ["/clip.m3u8?start=12&amp;m=1", "/clip.m3u8*"]
            .iter()
            .enumerate()
        {
            let invalidation = format!("<InvalidationBatch><CallerReference>media-{index}</CallerReference><Paths><Quantity>1</Quantity><Items><Path>{pattern}</Path></Items></Paths></InvalidationBatch>");
            let invalidated = cloudfront
                .process(&request(
                    Method::POST,
                    &format!("{location}/invalidation"),
                    invalidation,
                    None,
                ))
                .await;
            assert_eq!(invalidated.status(), 201);
            assert_eq!(
                get(viewer("start=12&m=1", a, "gzip")).await.0,
                "Miss from cloudfront"
            );
            let cache = if index == 0 {
                "Hit from cloudfront"
            } else {
                "Miss from cloudfront"
            };
            assert_eq!(get(viewer("start=13&m=1", a, "gzip")).await.0, cache);
        }
    }

    struct CookieOrigin;

    #[async_trait]
    impl NativeHandler for CookieOrigin {
        async fn handle(&self, _: ServiceRequest) -> Response {
            panic!("CloudFront must invoke the ALB listener API")
        }
    }

    #[async_trait]
    impl AlbOriginApi for CookieOrigin {
        fn vpc_origin_available(&self, _: &str, _: &str) -> bool {
            false
        }

        async fn request(
            &self,
            account: &str,
            target: AlbOriginTarget,
            port: u16,
            protocol: AlbOriginProtocol<'_>,
            request: http::Request<Body>,
        ) -> Option<Response> {
            assert_eq!(account, "000000000000");
            assert!(matches!(target, AlbOriginTarget::Published(ip) if ip.is_loopback()));
            assert!(matches!(protocol, AlbOriginProtocol::Http));
            assert_eq!(port, 18080);
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
            let field = |name| {
                request
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
            };
            let mut response = Response::new(Body::from(format!(
                "{}|{}|{}|{}",
                request.uri(),
                field("host"),
                field("cookie"),
                field("x-http-method-override"),
            )));
            if request.uri().path() != "/test/uncached" {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(if field("x-http-method-override") == "HEAD" {
                        "s-maxage=60, no-cache=\"Set-Cookie\""
                    } else {
                        "s-maxage=60, max-age=0"
                    }),
                );
            }
            response
                .headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_static("theme=light"));
            response
                .headers_mut()
                .append(header::SET_COOKIE, HeaderValue::from_static("view=wide"));
            Some(response)
        }
    }

    #[tokio::test]
    async fn origin_cache_control_partitions_cookie_and_host_variants() {
        let registry = ServiceRegistry::with_known_services();
        let alb = Arc::new(CookieOrigin);
        registry.register_native_with_alb_origin_api(
            ServiceName::new("elasticloadbalancing"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            alb.clone(),
            alb,
        );
        InternalDispatcher::ensure_standalone(&registry);
        let cloudfront = CloudFrontHandler::new(&registry);
        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html#managed-cache-policy-use-origin-cache-control-headers
        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/Cookies.html
        for (policy, includes_query) in [
            (cache_policy::ORIGIN_CACHE_CONTROL_ID, false),
            (cache_policy::ORIGIN_CACHE_CONTROL_QUERY_ID, true),
        ] {
            let config = API_ORIGIN_CONFIG.replace("api-origin", policy).replace(
                "</DefaultCacheBehavior>",
                &format!("<CachePolicyId>{policy}</CachePolicyId></DefaultCacheBehavior>"),
            );
            assert!(parse_config(config.as_bytes()).is_err());
            let config = config
                .replace("probe.execute-api.us-west-2.amazonaws.com", "127.0.0.1")
                .replace("<HTTPPort>80</HTTPPort>", "<HTTPPort>18080</HTTPPort>")
                .replace("https-only", "http-only");
            let created = cloudfront
                .process(&request(
                    Method::POST,
                    &format!("{API}/distribution"),
                    config,
                    None,
                ))
                .await;
            assert_eq!(created.status(), 201);
            let location = created.headers()["location"].to_str().unwrap();
            let host = domain(location.rsplit('/').next().unwrap());
            let port_host = format!("{host}:8443");
            let visit =
                |path: &str, host: &str, cookies: &'static str, method_override: &'static str| {
                    let mut viewer = request(Method::GET, path, "", Some(host));
                    viewer
                        .headers
                        .insert(header::COOKIE, HeaderValue::from_static(cookies));
                    viewer.headers.insert(
                        header::AUTHORIZATION,
                        HeaderValue::from_static("Bearer fixture"),
                    );
                    viewer.headers.insert(
                        "x-http-method-override",
                        HeaderValue::from_static(method_override),
                    );
                    let cloudfront = &cloudfront;
                    async move {
                        let response = cloudfront.process(&viewer).await;
                        assert_eq!(response.status(), 200);
                        let cache = response.headers()["x-cache"].clone();
                        let cookies = response
                            .headers()
                            .get_all(header::SET_COOKIE)
                            .iter()
                            .count();
                        let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
                        (cache, cookies, body)
                    }
                };
            let (cache, cookies, body) =
                visit("/data?color=red", &host, "$Version=1; b=2; a=1", "GET").await;
            assert_eq!(cache, "Miss from cloudfront");
            assert_eq!(cookies, 2);
            let query = if includes_query { "?color=red" } else { "" };
            assert_eq!(body, format!("/test/data{query}|{host}|a=1; b=2|GET"));
            let (cache, cookies, _) = visit("/data?color=red", &host, "a=1; b=2", "GET").await;
            assert_eq!(cache, "Hit from cloudfront");
            assert_eq!(cookies, 2);
            let (cache, _, _) = visit("/data?color=blue", &host, "a=1; b=2", "GET").await;
            assert_eq!(
                cache,
                if includes_query {
                    "Miss from cloudfront"
                } else {
                    "Hit from cloudfront"
                }
            );
            for (host, cookie) in [(&host, "a=9; b=2"), (&port_host, "a=1; b=2")] {
                let (cache, _, body) = visit("/data?color=red", host, cookie, "GET").await;
                assert_eq!(cache, "Miss from cloudfront");
                assert_eq!(body, format!("/test/data{query}|{host}|{cookie}|GET"));
            }
            assert_eq!(visit("/data", &host, "a=1", "HEAD").await.1, 2);
            let (cache, cookies, _) = visit("/data", &host, "a=1", "HEAD").await;
            assert_eq!(cache, "Hit from cloudfront");
            assert_eq!(cookies, 0);
            for _ in 0..2 {
                assert_eq!(
                    visit("/uncached", &host, "a=1", "GET").await.0,
                    "Miss from cloudfront"
                );
            }
        }
    }

    #[test]
    fn origin_policy_uses_expires_only_without_cache_control_age() {
        let policy = CachePolicy::Managed(
            cache_policy::managed(cache_policy::ORIGIN_CACHE_CONTROL_ID).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::EXPIRES,
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        assert_eq!(policy.success_ttl(&headers), Duration::ZERO);
        headers.insert(
            header::EXPIRES,
            HeaderValue::from_str(&httpdate::fmt_http_date(
                SystemTime::now() + Duration::from_secs(3600),
            ))
            .unwrap(),
        );
        assert_eq!(
            policy.success_ttl(&headers),
            Duration::from_secs(MAX_CACHE_TTL_SECONDS)
        );
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=10, s-maxage=8"),
        );
        assert_eq!(policy.success_ttl(&headers), Duration::from_secs(8));
    }

    #[tokio::test]
    async fn viewer_enforces_https_and_serves_configured_origin_error() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            Arc::new(ErrorPageOrigin),
        );
        let account = "000000000000";
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            account.into(),
        )));
        let cloudfront = CloudFrontHandler::new(&registry);
        let disabled_id = cache_policy::CACHING_DISABLED_ID;
        let config = format!("<DistributionConfig><CallerReference>viewer-policy</CallerReference><Comment/><Enabled>true</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig/></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy><CachePolicyId>{disabled_id}</CachePolicyId></DefaultCacheBehavior><CustomErrorResponses><Quantity>1</Quantity><Items><CustomErrorResponse><ErrorCode>404</ErrorCode><ErrorCachingMinTTL>0</ErrorCachingMinTTL><ResponseCode>200</ResponseCode><ResponsePagePath>/error.html</ResponsePagePath></CustomErrorResponse></Items></CustomErrorResponses></DistributionConfig>");
        let optimized = config.replace(disabled_id, cache_policy::CACHING_OPTIMIZED_ID);
        assert!(parse_config(optimized.as_bytes()).is_ok());
        assert_eq!(
            cloudfront
                .process(&request(
                    Method::POST,
                    &format!("{API}/distribution"),
                    config,
                    None
                ))
                .await
                .status(),
            201
        );
        let id = cloudfront
            .state
            .lock()
            .await
            .distributions
            .keys()
            .next()
            .unwrap()
            .clone();
        let host = format!("{}:4566", domain(&id).to_ascii_lowercase());
        let mut viewer = request(
            Method::GET,
            "/not-found?original=1",
            Bytes::new(),
            Some(&host),
        );
        viewer
            .headers
            .insert("x-forwarded-proto", HeaderValue::from_static("https"));
        viewer.headers.insert(
            "x-locallycloud-verified-secure-transport",
            HeaderValue::from_static("false"),
        );
        let redirect = cloudfront.viewer(&viewer).await;
        assert_eq!(redirect.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            redirect.headers()["location"],
            format!("https://{host}/not-found?original=1")
        );
        viewer.headers.insert(
            "x-locallycloud-verified-secure-transport",
            HeaderValue::from_static("true"),
        );
        let page = cloudfront.viewer(&viewer).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert_eq!(page.headers()["content-type"], "text/html");
        assert_eq!(
            to_bytes(page.into_body(), 4096).await.unwrap(),
            "custom page"
        );
        assert!(cloudfront.state.lock().await.distributions[&id]
            .cache
            .is_empty());
        cloudfront
            .state
            .lock()
            .await
            .distributions
            .get_mut(&id)
            .unwrap()
            .config
            .viewer_protocol = ViewerProtocol::HttpsOnly;
        viewer.headers.insert(
            "x-locallycloud-verified-secure-transport",
            HeaderValue::from_static("false"),
        );
        assert_eq!(
            cloudfront.viewer(&viewer).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn managed_uncompressed_ttl_respects_shared_age_and_local_cap() {
        let policy = CachePolicy::Managed(
            cache_policy::managed(cache_policy::CACHING_UNCOMPRESSED_ID).unwrap(),
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "cache-control",
            HeaderValue::from_static("max-age=50, s-maxage=9"),
        );
        assert_eq!(policy.success_ttl(&headers), Duration::from_secs(9));
        headers.insert(
            "cache-control",
            HeaderValue::from_static("private, max-age=0"),
        );
        assert_eq!(policy.success_ttl(&headers), Duration::from_secs(1));
        headers.insert("cache-control", HeaderValue::from_static("max-age=600"));
        assert_eq!(
            policy.success_ttl(&headers),
            Duration::from_secs(MAX_CACHE_TTL_SECONDS)
        );
    }

    #[test]
    fn error_ttl_uses_origin_age_only_for_eligible_statuses_and_policies() {
        let policy = CachePolicy::Managed(
            cache_policy::managed(cache_policy::CACHING_UNCOMPRESSED_ID).unwrap(),
        );
        let custom = CustomError {
            page: None,
            ttl: Duration::from_secs(20),
        };
        let mut headers = HeaderMap::new();
        let not_found = StatusCode::NOT_FOUND;
        assert_eq!(
            policy.error_ttl(not_found, &headers, None),
            Duration::from_secs(DEFAULT_ERROR_CACHE_TTL_SECONDS)
        );
        assert_eq!(
            policy.error_ttl(StatusCode::FORBIDDEN, &headers, Some(&custom)),
            Duration::ZERO
        );
        headers.insert(
            "cache-control",
            HeaderValue::from_static("max-age=8, s-maxage=30"),
        );
        assert_eq!(
            policy.error_ttl(not_found, &headers, Some(&custom)),
            Duration::from_secs(30)
        );
        assert_eq!(
            policy.error_ttl(StatusCode::FORBIDDEN, &headers, Some(&custom)),
            Duration::from_secs(30)
        );
        assert_eq!(
            policy.error_ttl(StatusCode::RANGE_NOT_SATISFIABLE, &headers, Some(&custom)),
            Duration::ZERO
        );
        assert_eq!(
            CachePolicy::Managed(cache_policy::managed(cache_policy::CACHING_DISABLED_ID).unwrap())
                .error_ttl(not_found, &headers, Some(&custom)),
            Duration::ZERO
        );
        assert_eq!(
            CachePolicy::Legacy(Duration::from_secs(60)).error_ttl(not_found, &headers, None),
            Duration::ZERO
        );
        headers.insert(
            "cache-control",
            HeaderValue::from_static("max-age=30, no-store"),
        );
        assert_eq!(
            policy.error_ttl(not_found, &headers, Some(&custom)),
            Duration::ZERO
        );
    }

    #[tokio::test]
    async fn list_distributions_paginates_within_the_request_account() {
        let registry = ServiceRegistry::with_known_services();
        let cloudfront = CloudFrontHandler::new(&registry);
        let path = format!("{API}/distribution");
        for (reference, account) in [
            ("first", "000000000000"),
            ("second", "000000000000"),
            ("foreign", "111111111111"),
        ] {
            let config = format!(
                "<DistributionConfig><CallerReference>{reference}</CallerReference><Comment/><Enabled>true</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig/></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig>"
            );
            let mut create = request(Method::POST, &path, config, None);
            create.account_id = account.into();
            assert_eq!(cloudfront.process(&create).await.status(), 201);
        }

        // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ListDistributions.html
        let mut marker = String::new();
        let mut seen = Vec::new();
        for truncated in ["true", "false"] {
            let list = request(
                Method::GET,
                &format!("{path}?MaxItems=1&Marker={marker}"),
                Bytes::new(),
                None,
            );
            let response = cloudfront.process(&list).await;
            assert_eq!(response.status(), 200);
            let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
            let page = parse_xml_with_text(&body, false).unwrap();
            assert_eq!(page.child("Marker").unwrap().text, marker);
            assert_eq!(page.value("IsTruncated").unwrap(), truncated);
            assert_eq!(page.quantity().unwrap(), 1);
            assert_eq!(page.value("MaxItems").unwrap(), "1");
            let [entry] = page.child("Items").unwrap().children.as_slice() else {
                panic!("expected one distribution");
            };
            assert!(entry.value("ARN").unwrap().contains("::000000000000:"));
            let id = entry.value("Id").unwrap();
            if truncated == "true" {
                assert_eq!(page.value("NextMarker").unwrap(), id);
                marker = id.to_owned();
            } else {
                assert!(page.child("NextMarker").is_none());
            }
            seen.push(id.to_owned());
        }
        assert!(seen[0] < seen[1]);

        // DistributionList.Items is optional when no distributions match the page.
        // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_DistributionList.html
        let after_last = request(
            Method::GET,
            &format!("{path}?MaxItems=1&Marker={}", seen[1]),
            Bytes::new(),
            None,
        );
        let response = cloudfront.process(&after_last).await;
        assert_eq!(response.status(), 200);
        let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
        let empty_page = parse_xml_with_text(&body, false).unwrap();
        assert_eq!(empty_page.quantity().unwrap(), 0);
        assert_eq!(empty_page.value("IsTruncated").unwrap(), "false");
        assert!(empty_page.child("Items").is_none());
        assert!(empty_page.child("NextMarker").is_none());

        let zero = request(
            Method::GET,
            &format!("{path}?MaxItems=0"),
            Bytes::new(),
            None,
        );
        let empty = cloudfront.process(&zero).await;
        assert_eq!(empty.status(), 200);
        let body = to_bytes(empty.into_body(), MAX_BODY).await.unwrap();
        let page = parse_xml_with_text(&body, false).unwrap();
        assert_eq!(page.quantity().unwrap(), 0);
        assert_eq!(page.value("MaxItems").unwrap(), "0");
        assert!(page.child("NextMarker").is_none());
        let invalid = request(Method::GET, &format!("{path}?MaxItems=-1"), "", None);
        assert_eq!(cloudfront.process(&invalid).await.status(), 400);
    }

    #[tokio::test]
    async fn amplify_policy_uses_configured_site_and_selected_viewer_fields() {
        struct HostingFixture;

        #[async_trait]
        impl HostingOrigin for HostingFixture {
            async fn asset(&self, site_id: &str, request: http::Request<Body>) -> Response {
                assert_eq!(site_id, "0123456789abcdef0123456789abcdef");
                let field = |name| {
                    request
                        .headers()
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                };
                let mut response = Response::new(Body::from(format!(
                    "{}|{}|{}|{}|{}",
                    request.uri(),
                    field("host"),
                    field("cookie"),
                    field("authorization"),
                    field("cloudfront-viewer-country"),
                )));
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("s-maxage=60"),
                );
                response
            }
        }

        let registry = ServiceRegistry::with_known_services();
        InternalDispatcher::ensure_standalone(&registry);
        let mut cloudfront = CloudFrontHandler::new(&registry);
        let handler = Arc::get_mut(&mut cloudfront).unwrap();
        handler.amplify = Some(Arc::new(HostingFixture));
        let config: CloudFrontConfig = serde_json::from_str(
            r#"{"viewer_countries":{"127.0.0.2":"AR","::ffff:127.0.0.3":"GB"}}"#,
        )
        .unwrap();
        handler.viewer_countries = config.resolve().unwrap();
        register_handler(&registry, cloudfront.clone());

        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
        let policy = "4c02794c-7c81-4ba1-8b5d-e05fb0f95ed8";
        let config = API_ORIGIN_CONFIG.replace(
            "</DefaultCacheBehavior>",
            &format!("<CachePolicyId>{policy}</CachePolicyId></DefaultCacheBehavior>"),
        );
        let wrong_origin = config
            .replace("probe.execute-api.us-west-2.amazonaws.com", "127.0.0.1")
            .replace("https-only", "http-only");
        assert!(parse_config(wrong_origin.as_bytes()).is_err());
        let config = config.replace(
            "probe.execute-api.us-west-2.amazonaws.com",
            "amplify-site-0123456789abcdef0123456789abcdef.aws.localhost",
        );
        let created = cloudfront
            .process(&request(
                Method::POST,
                &format!("{API}/distribution"),
                config,
                None,
            ))
            .await;
        assert_eq!(created.status(), 201);
        let location = created.headers()["location"].to_str().unwrap();
        let host = domain(location.rsplit('/').next().unwrap());
        for (query, cookie, auth, country, expected_cache) in [
            (
                "dpl=42&extra=1",
                "session=1; __dpl=blue",
                "Bearer one",
                "US",
                "Miss from cloudfront",
            ),
            (
                "dpl=42&extra=2",
                "__dpl=blue; session=2",
                "Bearer one",
                "GB",
                "Hit from cloudfront",
            ),
            (
                "dpl=42",
                "__dpl=blue",
                "Bearer two",
                "GB",
                "Miss from cloudfront",
            ),
            (
                "dpl=42",
                "__dpl=green",
                "Bearer two",
                "GB",
                "Miss from cloudfront",
            ),
        ] {
            let mut read = request(
                Method::GET,
                &format!("/index.html?{query}"),
                "",
                Some(&host),
            );
            read.headers
                .insert(header::COOKIE, HeaderValue::from_static(cookie));
            read.headers
                .insert(header::AUTHORIZATION, HeaderValue::from_static(auth));
            read.headers.insert(
                "cloudfront-viewer-country",
                HeaderValue::from_static(country),
            );
            let response = cloudfront.process(&read).await;
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["x-cache"], expected_cache);
            let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
            let deployment = if cookie.contains("green") {
                "green"
            } else {
                "blue"
            };
            assert_eq!(
                body,
                format!("/test/index.html?dpl=42|{host}|__dpl={deployment}|{auth}|")
            );
        }

        // https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/header-caching.html
        let dispatcher = registry.internal_dispatcher().unwrap();
        let mut viewer = request(Method::GET, "/index.html?dpl=geo", "", Some(&host));
        viewer
            .headers
            .insert("forwarded", HeaderValue::from_static("for=127.0.0.2"));
        viewer
            .headers
            .insert("x-forwarded-for", HeaderValue::from_static("127.0.0.2"));
        viewer.headers.insert(
            "x-locallycloud-trusted-peer-ip",
            HeaderValue::from_static("127.0.0.2"),
        );
        viewer
            .headers
            .insert("cloudfront-viewer-country", HeaderValue::from_static("US"));
        for (peer, country, cache) in [
            ("127.0.0.2", "AR", "Miss from cloudfront"),
            ("::ffff:127.0.0.2", "AR", "Hit from cloudfront"),
            ("127.0.0.3", "GB", "Miss from cloudfront"),
            ("127.0.0.4", "", "Miss from cloudfront"),
        ] {
            let response = dispatcher
                .dispatch_verified_connection(
                    &viewer.method,
                    &viewer.uri,
                    &viewer.headers,
                    Bytes::new(),
                    &viewer.request_id,
                    peer.parse().unwrap(),
                    false,
                )
                .await;
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["x-cache"], cache);
            let body = to_bytes(response.into_body(), MAX_BODY).await.unwrap();
            assert_eq!(body, format!("/test/index.html?dpl=geo|{host}|||{country}"));
        }
    }

    #[tokio::test]
    async fn managed_cache_policy_is_readable_and_unknown_ids_use_the_cache_policy_error() {
        let registry = ServiceRegistry::with_known_services();
        let cloudfront = CloudFrontHandler::new(&registry);
        let id = cache_policy::CACHING_OPTIMIZED_ID;
        let list = cloudfront
            .process(&request(
                Method::GET,
                &format!("{API}/cache-policy?Type=managed"),
                Bytes::new(),
                None,
            ))
            .await;
        assert_eq!(list.status(), 200);
        let list = to_bytes(list.into_body(), MAX_BODY).await.unwrap();
        let list = std::str::from_utf8(&list).unwrap();
        assert!(list.contains(&format!("<Id>{id}</Id>")));
        assert!(list.contains("<Name>Managed-CachingOptimized</Name>"));

        let config = cloudfront
            .process(&request(
                Method::GET,
                &format!("{API}/cache-policy/{id}/config"),
                Bytes::new(),
                None,
            ))
            .await;
        assert_eq!(config.status(), 200);
        let config = to_bytes(config.into_body(), MAX_BODY).await.unwrap();
        let config = std::str::from_utf8(&config).unwrap();
        assert!(config.contains("<DefaultTTL>86400</DefaultTTL>"));
        assert!(config.contains("<EnableAcceptEncodingBrotli>true</EnableAcceptEncodingBrotli>"));

        // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_GetCachePolicy.html
        for suffix in ["", "/config"] {
            let missing = cloudfront
                .process(&request(
                    Method::GET,
                    &format!("{API}/cache-policy/missing{suffix}"),
                    Bytes::new(),
                    None,
                ))
                .await;
            assert_eq!(missing.status(), 404);
            let body = to_bytes(missing.into_body(), MAX_BODY).await.unwrap();
            let body = std::str::from_utf8(&body).unwrap();
            assert!(body.contains("<Code>NoSuchCachePolicy</Code>"));
            assert!(body.contains("<Message>The cache policy does not exist.</Message>"));
        }
    }

    #[tokio::test]
    async fn completed_invalidations_do_not_exhaust_creation_capacity() {
        let registry = ServiceRegistry::with_known_services();
        let cloudfront = CloudFrontHandler::new(&registry);
        let id = "EBOUNDARY";
        cloudfront.state.lock().await.distributions.insert(
            id.to_owned(),
            Distribution {
                id: id.to_owned(),
                account: "000000000000".to_owned(),
                etag: 1,
                cache_generation: 0,
                updated_at: timestamp(),
                config: Config {
                    xml: String::new(),
                    caller_reference: "boundary".to_owned(),
                    origin: Origin::S3 {
                        bucket: String::new(),
                        region: String::new(),
                    },
                    origin_access_control_id: None,
                    enabled: true,
                    default_root_object: None,
                    viewer_protocol: ViewerProtocol::AllowAll,
                    cache_policy: CachePolicy::Managed(
                        cache_policy::managed(cache_policy::CACHING_DISABLED_ID).unwrap(),
                    ),
                    custom_errors: Arc::new(BTreeMap::new()),
                },
                tags: Tags::new(),
                cache: HashMap::new(),
                cache_bytes: 0,
                invalidations: Vec::new(),
            },
        );
        for n in 0..1001 {
            let body = format!("<InvalidationBatch><CallerReference>boundary-{n}</CallerReference><Paths><Quantity>1</Quantity><Items><Path>/*</Path></Items></Paths></InvalidationBatch>");
            let response = cloudfront
                .process(&request(
                    Method::POST,
                    &format!("{API}/distribution/{id}/invalidation"),
                    body,
                    None,
                ))
                .await;
            assert_eq!(response.status(), 201, "invalidation {n} failed");
        }
        let list = cloudfront
            .process(&request(
                Method::GET,
                &format!("{API}/distribution/{id}/invalidation?MaxItems=1001"),
                Bytes::new(),
                None,
            ))
            .await;
        assert_eq!(list.status(), 200);
        let xml = to_bytes(list.into_body(), 1024 * 1024).await.unwrap();
        let xml = std::str::from_utf8(&xml).unwrap();
        assert!(xml.contains("<Quantity>1001</Quantity>"));
        let first_id = cloudfront.state.lock().await.distributions[id]
            .invalidations
            .last()
            .unwrap()
            .id
            .clone();
        let first = cloudfront
            .process(&request(
                Method::GET,
                &format!("{API}/distribution/{id}/invalidation/{first_id}"),
                Bytes::new(),
                None,
            ))
            .await;
        assert_eq!(first.status(), 200);
        let first_xml = to_bytes(first.into_body(), 4096).await.unwrap();
        assert!(std::str::from_utf8(&first_xml)
            .unwrap()
            .contains("<CallerReference>boundary-0</CallerReference>"));
    }

    #[tokio::test]
    async fn invalidation_during_origin_read_prevents_stale_cache_reinsert() {
        let registry = ServiceRegistry::with_known_services();
        let s3 = Arc::new(PausedS3 {
            calls: AtomicUsize::new(0),
            entered: Notify::new(),
            release: Notify::new(),
        });
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            s3.clone(),
        );
        let dispatcher = Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        ));
        registry.set_internal_dispatcher(dispatcher);
        let cloudfront = CloudFrontHandler::new(&registry);
        let config = format!("<DistributionConfig xmlns=\"{NS}\"><CallerReference>race</CallerReference><Aliases><Quantity>0</Quantity></Aliases><DefaultRootObject>key</DefaultRootObject><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig><OriginAccessIdentity></OriginAccessIdentity></S3OriginConfig></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy><TrustedSigners><Quantity>0</Quantity></TrustedSigners><ForwardedValues><QueryString>false</QueryString><Cookies><Forward>none</Forward></Cookies></ForwardedValues><DefaultTTL>60</DefaultTTL></DefaultCacheBehavior><Comment></Comment><Enabled>true</Enabled></DistributionConfig>");
        let created = cloudfront
            .process(&request(
                Method::POST,
                &format!("{API}/distribution"),
                config,
                None,
            ))
            .await;
        assert_eq!(created.status(), 201);
        let id = cloudfront
            .state
            .lock()
            .await
            .distributions
            .keys()
            .next()
            .unwrap()
            .clone();
        let host = domain(&id);
        let first = {
            let handler = cloudfront.clone();
            let host = host.clone();
            tokio::spawn(async move {
                handler
                    .viewer(&request(Method::GET, "/", Bytes::new(), Some(&host)))
                    .await
            })
        };
        tokio::time::timeout(Duration::from_secs(2), s3.entered.notified())
            .await
            .unwrap();
        let invalidation = format!("<InvalidationBatch xmlns=\"{NS}\"><CallerReference>race-invalidation</CallerReference><Paths><Quantity>1</Quantity><Items><Path>/*</Path></Items></Paths></InvalidationBatch>");
        let invalidated = cloudfront
            .process(&request(
                Method::POST,
                &format!("{API}/distribution/{id}/invalidation"),
                invalidation,
                None,
            ))
            .await;
        assert_eq!(invalidated.status(), 201);
        s3.release.notify_one();
        let stale = first.await.unwrap();
        assert_eq!(to_bytes(stale.into_body(), 64).await.unwrap(), "old");
        let fresh = cloudfront
            .viewer(&request(Method::GET, "/", Bytes::new(), Some(&host)))
            .await;
        assert_eq!(
            fresh.headers().get("x-cache").unwrap(),
            "Miss from cloudfront"
        );
        assert_eq!(to_bytes(fresh.into_body(), 64).await.unwrap(), "new");
        let hit = cloudfront
            .viewer(&request(Method::GET, "/", Bytes::new(), Some(&host)))
            .await;
        assert_eq!(hit.headers().get("x-cache").unwrap(), "Hit from cloudfront");
        assert_eq!(to_bytes(hit.into_body(), 64).await.unwrap(), "new");
        assert_eq!(s3.calls.load(Ordering::SeqCst), 2);
    }
}
