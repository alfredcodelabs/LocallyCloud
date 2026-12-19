use std::num::NonZeroU16;

use axum::response::{IntoResponse, Response};
use http::{header, uri::Authority, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use uuid::Uuid;

use crate::{deployment::public_origin, PublicOrigin};

use super::{forwarded_header, Handler, Route, API_KEY, PROFILE_HEADERS};

const MAX_ORIGIN_BYTES: usize = 512;
const MAX_REQUEST_HEADER_LIST_BYTES: usize = 512;
const HTTPS_DEFAULT_PORT: u16 = 443;
const EXPOSED_HEADERS: &str = concat!(
    "content-location, content-range, location, preference-applied, range-unit, ",
    "retry-after, x-request-id, x-retry-after, x-amplifygen3-set-session"
);
const PREFLIGHT_VARY: &str =
    "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";

#[derive(Debug, PartialEq, Eq)]
pub(super) struct BrowserRequest {
    origin: HeaderValue,
    preflight: Option<Preflight>,
}

#[derive(Debug, PartialEq, Eq)]
struct Preflight {
    method: HeaderValue,
    headers: Option<HeaderValue>,
}

pub(super) fn single(
    headers: &HeaderMap,
    name: HeaderName,
) -> Result<Option<&HeaderValue>, StatusCode> {
    let mut values = headers.get_all(name).iter();
    let value = values.next();
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value)
}

impl BrowserRequest {
    pub(super) fn parse(
        headers: &HeaderMap,
        request_method: Option<Method>,
        route: Route,
    ) -> Result<Option<Self>, StatusCode> {
        let Some(origin) = single(headers, header::ORIGIN)? else {
            return if request_method.is_some() {
                Err(StatusCode::BAD_REQUEST)
            } else {
                Ok(None)
            };
        };
        if origin.as_bytes().len() > MAX_ORIGIN_BYTES {
            return Err(StatusCode::FORBIDDEN);
        }
        let preflight = request_method
            .map(|method| Preflight::parse(headers, &method, route))
            .transpose()?;
        Ok(Some(Self {
            origin: origin.clone(),
            preflight,
        }))
    }

    pub(super) async fn authorize(
        &self,
        handler: &Handler,
        backend: Uuid,
    ) -> Result<(), StatusCode> {
        let port = handler.hosting.port.ok_or(StatusCode::NOT_FOUND)?;
        let authority = authority(&self.origin, port).ok_or(StatusCode::FORBIDDEN)?;
        match public_origin(authority.host()) {
            Some(PublicOrigin::Gen3Backend(id)) if id == backend => {
                handler.check_backend_membership(backend).await
            }
            Some(PublicOrigin::Gen3Site(site)) => {
                let trusted = handler
                    .trusted_release_origin(backend, site)
                    .await
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                if trusted {
                    Ok(())
                } else {
                    Err(StatusCode::FORBIDDEN)
                }
            }
            _ => Err(StatusCode::FORBIDDEN),
        }
    }

    pub(super) fn preflight(&self) -> Option<Response> {
        let preflight = self.preflight.as_ref()?;
        let mut response = StatusCode::NO_CONTENT.into_response();
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, self.origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            preflight.method.clone(),
        );
        if let Some(requested) = &preflight.headers {
            headers.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, requested.clone());
        }
        headers.insert(header::VARY, HeaderValue::from_static(PREFLIGHT_VARY));
        Some(response)
    }
}

impl Preflight {
    fn parse(headers: &HeaderMap, method: &Method, route: Route) -> Result<Self, StatusCode> {
        let requested = single(headers, header::ACCESS_CONTROL_REQUEST_HEADERS)?;
        if let Some(value) = requested {
            let list = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            if list.len() > MAX_REQUEST_HEADER_LIST_BYTES {
                return Err(StatusCode::BAD_REQUEST);
            }
            for header in list.split(',') {
                let name = HeaderName::from_bytes(header.trim().as_bytes())
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                let allowed = matches!(name.as_str(), API_KEY | "x-client-info" | "x-retry-count")
                    || (route == Route::Data && PROFILE_HEADERS.contains(&name.as_str()))
                    || forwarded_header(name.as_str(), route);
                if !allowed {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
        }
        Ok(Self {
            method: HeaderValue::from_str(method.as_str()).map_err(|_| StatusCode::BAD_REQUEST)?,
            headers: requested.cloned(),
        })
    }
}

fn authority(origin: &HeaderValue, port: NonZeroU16) -> Option<Authority> {
    let raw = origin.to_str().ok()?.strip_prefix("https://")?;
    let authority = raw.parse::<Authority>().ok()?;
    let canonical = format!("{}:{port}", authority.host());
    (raw == canonical || (port.get() == HTTPS_DEFAULT_PORT && raw == authority.host()))
        .then_some(authority)
}

pub(super) fn apply(headers: &mut HeaderMap, browser: Option<&BrowserRequest>) {
    // The public token-mode proxy owns origin admission. The local dev gateway
    // may emit its own CORS policy even when we don't forward an Origin header.
    for name in [
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        header::ACCESS_CONTROL_ALLOW_METHODS,
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::ACCESS_CONTROL_MAX_AGE,
    ] {
        headers.remove(name);
    }
    headers.remove("access-control-allow-private-network");
    headers.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(browser) = browser {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, browser.origin.clone());
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static(EXPOSED_HEADERS),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_and_authority_must_match_the_browser_origin() {
        let port = NonZeroU16::new(4566).unwrap();
        for invalid in [
            "null",
            "http://site.aws.localhost:4566",
            "https://site.aws.localhost",
            "https://site.aws.localhost:4567",
            "https://site.aws.localhost:4566/",
            "https://site.aws.localhost:4566?query=1",
            "https://user@site.aws.localhost:4566",
        ] {
            assert!(
                authority(&HeaderValue::from_static(invalid), port).is_none(),
                "{invalid}"
            );
        }
        assert!(authority(
            &HeaderValue::from_static("https://site.aws.localhost:4566"),
            port
        )
        .is_some());
        assert!(authority(
            &HeaderValue::from_static("https://site.aws.localhost"),
            NonZeroU16::new(443).unwrap()
        )
        .is_some());
    }

    #[test]
    fn preflight_uses_the_token_route_header_contract() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://site.aws.localhost:4566"),
        );
        headers.insert(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("ApiKey, content-type, X-AmplifyGen3-Session"),
        );
        let browser = BrowserRequest::parse(&headers, Some(Method::POST), Route::Auth)
            .unwrap()
            .unwrap();
        let response = browser.preflight().unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
            "POST"
        );
        assert!(!response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
        headers.insert(
            header::ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("apikey, x-unsupported-browser-header"),
        );
        assert_eq!(
            BrowserRequest::parse(&headers, Some(Method::GET), Route::Data),
            Err(StatusCode::FORBIDDEN)
        );
        headers.append(
            header::ORIGIN,
            HeaderValue::from_static("https://other.aws.localhost:4566"),
        );
        assert_eq!(
            BrowserRequest::parse(&headers, None, Route::Data),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn actual_responses_replace_guest_cors_and_expose_sdk_headers() {
        let mut response = HeaderMap::new();
        response.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        response.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        response.insert(header::VARY, HeaderValue::from_static("Accept"));
        let browser = BrowserRequest {
            origin: HeaderValue::from_static("https://site.aws.localhost:4566"),
            preflight: None,
        };
        apply(&mut response, Some(&browser));
        assert_eq!(
            response[header::ACCESS_CONTROL_ALLOW_ORIGIN],
            browser.origin
        );
        assert!(!response.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS));
        assert_eq!(response.get_all(header::VARY).iter().count(), 2);
        let exposed = response[header::ACCESS_CONTROL_EXPOSE_HEADERS]
            .to_str()
            .unwrap();
        assert!(exposed.contains("x-amplifygen3-set-session"));
        assert!(exposed.contains("range-unit"));
    }
}
