//! Public SDK routes for the private Gen 3 backend gateway.
use axum::{body::Body, response::Response};
use http::{header, HeaderMap, Method, Request, StatusCode};
use tokio::sync::oneshot;
use uuid::Uuid;

use super::{
    backend::{publishable_key, LOCAL_PUBLISHABLE_KEY},
    guest_http, Handler,
};

const API_KEY: &str = "apikey";
const AUTH_SESSION: &str = "x-amplifygen3-session";
const GATEWAY_HOST: &str = "localhost";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Auth,
    Data,
    Health,
}

fn route(method: &Method, path: &str) -> Option<Route> {
    match (method, path) {
        (&Method::GET, "/health") => Some(Route::Health),
        (&Method::GET, "/auth/get-session" | "/auth/token")
        | (&Method::POST, "/auth/sign-up/email" | "/auth/sign-in/email" | "/auth/sign-out") => {
            Some(Route::Auth)
        }
        (
            &(Method::GET
            | Method::HEAD
            | Method::POST
            | Method::PUT
            | Method::PATCH
            | Method::DELETE),
            path,
        ) if path.strip_prefix("/rest/").is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        }) =>
        {
            Some(Route::Data)
        }
        _ => None,
    }
}

fn constrain(request: &mut Request<Body>, id: Uuid) -> Result<(), StatusCode> {
    if request.headers().contains_key(header::UPGRADE) {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    let preflight = request.method() == Method::OPTIONS;
    let method = if preflight {
        request
            .headers()
            .get(header::ACCESS_CONTROL_REQUEST_METHOD)
            .and_then(|value| Method::from_bytes(value.as_bytes()).ok())
            .ok_or(StatusCode::BAD_REQUEST)?
    } else {
        request.method().clone()
    };
    let route = route(&method, request.uri().path()).ok_or(StatusCode::NOT_FOUND)?;
    if route == Route::Health && (preflight || request.uri().query().is_some()) {
        return Err(StatusCode::NOT_FOUND);
    }
    if request.uri().query().is_some_and(|query| {
        form_urlencoded::parse(query.as_bytes())
            .any(|(key, _)| key.to_ascii_lowercase().starts_with("x-amz-"))
    }) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let headers = request.headers_mut();
    let mut api_keys = headers.get_all(API_KEY).iter();
    let requires_key = !preflight && route != Route::Health;
    if requires_key
        && (api_keys
            .next()
            .is_none_or(|key| key.as_bytes() != publishable_key(id).as_bytes())
            || api_keys.next().is_some())
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut authorization = headers.get_all(header::AUTHORIZATION).iter();
    if let Some(value) = authorization.next() {
        // The AWS local gateway treats any SigV4 signature as service_role.
        let bearer = value
            .to_str()
            .ok()
            .and_then(|value| value.strip_prefix("Bearer "));
        if route != Route::Data
            || authorization.next().is_some()
            || bearer.is_none_or(|value| {
                value.is_empty()
                    || !value.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                    })
            })
        {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    let mut allowed = HeaderMap::new();
    if route != Route::Health {
        for (name, value) in headers.iter() {
            let known = match name.as_str() {
                "accept" | "content-type" | "origin" | "connection" => true,
                "access-control-request-method" | "access-control-request-headers" => preflight,
                "authorization" | "prefer" | "range" | "range-unit" => route == Route::Data,
                AUTH_SESSION => route == Route::Auth,
                _ => false,
            };
            if known {
                allowed.append(name, value.clone());
            }
        }
    }
    // The local gateway only accepts loopback Host values. Public TLS/SNI was
    // verified at ingress, and the workload has its public auth URL in config.
    allowed.insert(header::HOST, header::HeaderValue::from_static(GATEWAY_HOST));
    if requires_key {
        allowed.insert(
            API_KEY,
            header::HeaderValue::from_static(LOCAL_PUBLISHABLE_KEY),
        );
    }
    *headers = allowed;
    Ok(())
}

pub(super) async fn serve(
    handler: &Handler,
    id: Uuid,
    mut request: Request<Body>,
) -> Result<Response, StatusCode> {
    constrain(&mut request, id)?;
    let permit = handler.backend_request_permit()?;
    let request = guest_http::request_to_guest(request).await?;
    let socket = handler.backend_connection(id, permit).await?;
    let (headers, response) = oneshot::channel();
    tokio::spawn(guest_http::serve(
        async move { Ok(socket) },
        request,
        headers,
    ));
    response.await.map_err(|_| StatusCode::BAD_GATEWAY)?
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKEND: Uuid = Uuid::from_u128(1);

    fn request(uri: &str) -> Request<Body> {
        Request::get(uri)
            .header(API_KEY, publishable_key(BACKEND))
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn public_routes_cannot_reach_management_or_select_a_db_schema() {
        for uri in [
            "/mgmt/apply",
            "/auth/admin/create-user",
            "/rest/../mgmt",
            "/rest/%2e%2e%2fmgmt",
            "/rest/rpc/admin",
        ] {
            assert_eq!(
                constrain(&mut request(uri), BACKEND),
                Err(StatusCode::NOT_FOUND)
            );
        }
        let mut req = request("/rest/probe_notes");
        req.headers_mut()
            .insert("accept-profile", "auth".parse().unwrap());
        req.headers_mut()
            .insert("x-http-method-override", "DELETE".parse().unwrap());
        req.headers_mut().insert(
            header::AUTHORIZATION,
            "Bearer sample.jwt.signature".parse().unwrap(),
        );
        constrain(&mut req, BACKEND).unwrap();
        assert!(!req.headers().contains_key("accept-profile"));
        assert!(!req.headers().contains_key("x-http-method-override"));
        assert_eq!(
            req.headers()[header::AUTHORIZATION],
            "Bearer sample.jwt.signature"
        );
    }

    #[test]
    fn local_gateway_signatures_cannot_enter_the_public_proxy() {
        let mut signed = request("/rest/probe_notes");
        signed.headers_mut().insert(
            header::AUTHORIZATION,
            "AWS4-HMAC-SHA256 Credential=local".parse().unwrap(),
        );
        assert_eq!(
            constrain(&mut signed, BACKEND),
            Err(StatusCode::UNAUTHORIZED)
        );
        let mut presigned = request("/rest/probe_notes?%58-Amz-Algorithm=AWS4-HMAC-SHA256");
        assert_eq!(
            constrain(&mut presigned, BACKEND),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn publisher_keys_are_scoped_before_translation_to_the_private_gateway() {
        let mut wrong = request("/rest/probe_notes");
        assert_eq!(
            constrain(&mut wrong, Uuid::from_u128(2)),
            Err(StatusCode::UNAUTHORIZED)
        );
        wrong
            .headers_mut()
            .insert(API_KEY, LOCAL_PUBLISHABLE_KEY.parse().unwrap());
        assert_eq!(
            constrain(&mut wrong, BACKEND),
            Err(StatusCode::UNAUTHORIZED)
        );
        let mut right = request("/rest/probe_notes");
        right
            .headers_mut()
            .insert(header::HOST, "public.aws.localhost".parse().unwrap());
        constrain(&mut right, BACKEND).unwrap();
        assert_eq!(right.headers()[API_KEY], LOCAL_PUBLISHABLE_KEY);
        assert_eq!(right.headers()[header::HOST], GATEWAY_HOST);
    }

    #[test]
    fn cli_checks_gateway_health_without_credentials() {
        let mut probe = Request::get("/health").body(Body::empty()).unwrap();
        constrain(&mut probe, BACKEND).unwrap();
        assert_eq!(probe.headers().len(), 1);
        assert_eq!(probe.headers()[header::HOST], GATEWAY_HOST);
        for uri in ["/health?verbose=1", "/auth/health", "/mgmt/health"] {
            assert_eq!(
                constrain(&mut request(uri), BACKEND),
                Err(StatusCode::NOT_FOUND)
            );
        }
    }
}
