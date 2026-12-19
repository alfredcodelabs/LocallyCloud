//! SigV4 verification for AWS CLI/SDK requests and host-signed S3 query URLs.
//!
//! S3's unsigned checksum-trailer mode authenticates the canonical payload marker and
//! framing headers; the S3 handler validates the decoded payload checksum. Signed chunk
//! chains remain unsupported. S3 query authentication uses the same active IAM/STS keys.
mod asymmetric;
mod presign;
#[cfg(test)]
mod streaming_tests;
pub use presign::{presign_s3_put, query_access_key, query_security_token};

use hmac::{Hmac, Mac};
use http::{HeaderMap, Method, Uri};
use sha2::{Digest, Sha256};
use time::{format_description, OffsetDateTime};

use super::authorization::SigningCredentials;

type HmacSha256 = Hmac<Sha256>;

/// Maximum lifetime of an S3 SigV4 query signature (seven days).
pub const MAX_PRESIGN_EXPIRES: u32 = 604_800;

/// Sign local dashboard reads using server-held profile credentials and the verifier's
/// canonicalization. Secrets and signatures never enter browser responses.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    body: &[u8],
    region: &str,
    service: &str,
    access_key: &str,
    credentials: &SigningCredentials,
) -> Option<()> {
    let date = OffsetDateTime::now_utc()
        .format(
            &format_description::parse_borrowed::<3>("[year][month][day]T[hour][minute][second]Z")
                .ok()?,
        )
        .ok()?;
    headers.insert("x-amz-date", date.parse().ok()?);
    if let Some(token) = &credentials.session_token {
        headers.insert("x-amz-security-token", token.parse().ok()?);
    }
    let mut names: Vec<_> = headers.keys().map(|key| key.as_str()).collect();
    names.sort_unstable();
    let signed = names.join(";");
    let canonical_headers = names
        .iter()
        .map(|name| {
            Some(format!(
                "{}:{}\n",
                name,
                header(headers, name)?
                    .split_ascii_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            ))
        })
        .collect::<Option<Vec<_>>>()?
        .join("");
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{:x}",
        method,
        canonical_uri(uri.path(), service)?,
        canonical_query(uri.query())?,
        canonical_headers,
        signed,
        Sha256::digest(body)
    );
    let scope = format!("{}/{region}/{service}/aws4_request", &date[..8]);
    let message = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{:x}",
        Sha256::digest(canonical.as_bytes())
    );
    let key = hmac(
        format!("AWS4{}", credentials.secret_access_key).as_bytes(),
        &date.as_bytes()[..8],
    )?;
    let key = hmac(&key, region.as_bytes())?;
    let key = hmac(&key, service.as_bytes())?;
    let key = hmac(&key, b"aws4_request")?;
    let signature = hmac(&key, message.as_bytes())?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    headers.insert("authorization", format!("AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed}, Signature={signature}").parse().ok()?);
    Some(())
}

pub fn verify(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    expected_region: &str,
    expected_service: &str,
    credentials: impl FnOnce(&str) -> Option<SigningCredentials>,
) -> bool {
    if matches!(expected_service, "s3" | "execute-api") && !headers.contains_key("authorization") {
        return presign::verify_for_service(
            method,
            uri,
            headers,
            body,
            expected_region,
            expected_service,
            credentials,
        );
    }
    verify_at(
        method,
        uri,
        headers,
        body,
        expected_region,
        expected_service,
        credentials,
        OffsetDateTime::now_utc(),
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_at(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    expected_region: &str,
    expected_service: &str,
    credentials: impl FnOnce(&str) -> Option<SigningCredentials>,
    now: OffsetDateTime,
) -> bool {
    let Some(auth) = header(headers, "authorization") else {
        return false;
    };
    let (algorithm, attrs) = match auth.split_once(' ') {
        Some(("AWS4-HMAC-SHA256", attrs)) => ("AWS4-HMAC-SHA256", attrs),
        Some((asymmetric::ALGORITHM, attrs)) if matches!(expected_service, "s3" | "events") => {
            (asymmetric::ALGORITHM, attrs)
        }
        _ => return false,
    };
    let asymmetric = algorithm == asymmetric::ALGORITHM;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for field in attrs.split(',') {
        let Some((name, value)) = field.trim().split_once('=') else {
            return false;
        };
        match name {
            "Credential" if credential.replace(value).is_none() => {}
            "SignedHeaders" if signed_headers.replace(value).is_none() => {}
            "Signature" if signature.replace(value).is_none() => {}
            _ => return false,
        }
    }
    let (Some(credential), Some(signed_headers), Some(signature)) =
        (credential, signed_headers, signature)
    else {
        return false;
    };
    let parts: Vec<_> = credential.split('/').collect();
    let valid_scope = match parts.as_slice() {
        [key, date, service, "aws4_request"] if asymmetric => {
            !key.is_empty()
                && date.len() == 8
                && date.bytes().all(|b| b.is_ascii_digit())
                && *service == expected_service
        }
        [key, date, region, service, "aws4_request"] if !asymmetric => {
            !key.is_empty()
                && date.len() == 8
                && date.bytes().all(|b| b.is_ascii_digit())
                && *region == expected_region
                && *service == expected_service
        }
        _ => false,
    };
    if !valid_scope {
        return false;
    }
    let Some(credentials) = credentials(parts[0]) else {
        return false;
    };
    let Some(amz_date) = header(headers, "x-amz-date") else {
        return false;
    };
    if amz_date.len() != 16 || !amz_date.starts_with(parts[1]) {
        return false;
    }
    let Ok(date_format) =
        format_description::parse_borrowed::<3>("[year][month][day]T[hour][minute][second]Z")
    else {
        return false;
    };
    let Ok(request_time) = time::PrimitiveDateTime::parse(amz_date, &date_format) else {
        return false;
    };
    let skew = (now - request_time.assume_utc()).whole_seconds().abs();
    if skew > 900 {
        return false;
    }
    let names: Vec<_> = signed_headers.split(';').collect();
    if names.is_empty()
        || names.windows(2).any(|pair| pair[0] >= pair[1])
        || names.iter().any(|name| {
            *name != ":authority"
                && (name.is_empty()
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'-' || b.is_ascii_digit()))
        })
        || (!names.contains(&"host") && !names.contains(&":authority"))
        || !names.contains(&"x-amz-date")
        || (headers.contains_key("x-amz-target") && !names.contains(&"x-amz-target"))
    {
        return false;
    }
    if asymmetric
        && (!names.contains(&"x-amz-region-set")
            || headers.get_all("x-amz-region-set").iter().count() != 1
            || !header(headers, "x-amz-region-set").is_some_and(asymmetric::valid_region_set))
    {
        return false;
    }
    if let Some(token) = credentials.session_token.as_deref() {
        if !names.contains(&"x-amz-security-token")
            || header(headers, "x-amz-security-token") != Some(token)
        {
            return false;
        }
    } else if headers.contains_key("x-amz-security-token") {
        return false;
    }
    let mut canonical_headers = String::new();
    for name in &names {
        if *name == ":authority" {
            let Some(authority) = uri.authority() else {
                return false;
            };
            if headers.get_all(http::header::HOST).iter().any(|host| {
                host.to_str()
                    .map_or(true, |host| !host.eq_ignore_ascii_case(authority.as_str()))
            }) {
                return false;
            }
            canonical_headers.push_str(":authority:");
            canonical_headers.push_str(authority.as_str());
            canonical_headers.push('\n');
            continue;
        }
        let values = headers.get_all(*name);
        let mut iter = values.iter();
        let Some(first) = iter.next() else {
            return false;
        };
        let mut normalized = Vec::new();
        for value in std::iter::once(first).chain(iter) {
            let Ok(value) = value.to_str() else {
                return false;
            };
            normalized.push(value.split_ascii_whitespace().collect::<Vec<_>>().join(" "));
        }
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(&normalized.join(","));
        canonical_headers.push('\n');
    }
    let payload_hash = match header(headers, "x-amz-content-sha256") {
        Some("STREAMING-UNSIGNED-PAYLOAD-TRAILER") if expected_service == "s3" => {
            // The marker occupies the canonical request's payload-hash line, so it
            // remains authenticated even when S3 clients omit it from SignedHeaders.
            let framing = [
                "content-encoding",
                "x-amz-decoded-content-length",
                "x-amz-trailer",
            ];
            if *method != Method::PUT
                || headers.get_all("x-amz-content-sha256").iter().count() != 1
                || framing
                    .iter()
                    .any(|name| !names.contains(name) || headers.get_all(*name).iter().count() != 1)
                || !header(headers, "content-encoding").is_some_and(|value| {
                    value
                        .split(',')
                        .any(|encoding| encoding.trim().eq_ignore_ascii_case("aws-chunked"))
                })
                || header(headers, "x-amz-decoded-content-length")
                    .is_none_or(|value| value.parse::<usize>().is_err())
                || header(headers, "x-amz-trailer").is_none_or(|value| value.is_empty())
            {
                return false;
            }
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER".to_string()
        }
        Some("UNSIGNED-PAYLOAD") if expected_service == "s3" => {
            if headers.get_all("x-amz-content-sha256").iter().count() != 1 {
                return false;
            }
            "UNSIGNED-PAYLOAD".to_string()
        }
        declared => {
            let digest = format!("{:x}", Sha256::digest(body));
            if declared.is_some_and(|declared| {
                declared != digest || !names.contains(&"x-amz-content-sha256")
            }) {
                return false;
            }
            digest
        }
    };
    let Some(canonical_uri) = canonical_uri(uri.path(), expected_service) else {
        return false;
    };
    let Some(canonical_query) = canonical_query(uri.query()) else {
        return false;
    };
    // Keep the existing token-issuance surface exact while allowing Query and REST requests
    // for other services to use their normal paths and signed query parameters.
    if expected_service == "ecr"
        && header(headers, "x-amz-target")
            == Some("AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken")
        && (uri.path() != "/" || uri.query().is_some())
    {
        return false;
    }
    let canonical = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.as_str(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );
    let canonical_hash = Sha256::digest(canonical.as_bytes());
    let scope = parts[1..].join("/");
    let to_sign = format!("{algorithm}\n{amz_date}\n{scope}\n{canonical_hash:x}");
    let Ok(signature_bytes) = (if asymmetric {
        asymmetric::decode(signature)
    } else {
        hex_decode(signature)
    }) else {
        return false;
    };
    if asymmetric {
        return asymmetric::verify(
            parts[0],
            &credentials.secret_access_key,
            to_sign.as_bytes(),
            &signature_bytes,
        );
    }
    let Some(date_key) = hmac(
        format!("AWS4{}", credentials.secret_access_key).as_bytes(),
        parts[1].as_bytes(),
    ) else {
        return false;
    };
    let Some(region_key) = hmac(&date_key, parts[2].as_bytes()) else {
        return false;
    };
    let Some(service_key) = hmac(&region_key, parts[3].as_bytes()) else {
        return false;
    };
    let Some(signing_key) = hmac(&service_key, b"aws4_request") else {
        return false;
    };
    let Ok(mut verifier) = HmacSha256::new_from_slice(&signing_key) else {
        return false;
    };
    verifier.update(to_sign.as_bytes());
    verifier.verify_slice(&signature_bytes).is_ok()
}

/// Whether this request selects the region-independent asymmetric signing scheme.
pub fn is_asymmetric(headers: &HeaderMap) -> bool {
    header(headers, "authorization")
        .is_some_and(|value| value.starts_with("AWS4-ECDSA-P256-SHA256 "))
}

/// Check the authenticated region set after a global endpoint chooses its destination.
/// Native endpoint handlers must call this before producing effects.
pub fn region_permitted(headers: &HeaderMap, region: &str) -> bool {
    !is_asymmetric(headers)
        || header(headers, "x-amz-region-set")
            .is_some_and(|value| asymmetric::permits(value, region))
}

/// AWS SDKs escape the already encoded wire path again for ordinary SigV4 services.
/// S3 preserves its single encoding; encoded slashes must never become path separators.
fn canonical_uri(path: &str, service: &str) -> Option<String> {
    if path.is_empty() {
        return Some("/".to_string());
    }
    percent_encode(path.as_bytes(), true, service == "s3")
}

/// SigV4 sorts encoded query names and values separately. `+` is a literal plus in the URI,
/// not form-urlencoded whitespace. Presigned auth is intentionally outside this verifier.
fn canonical_query(query: Option<&str>) -> Option<String> {
    let Some(query) = query else {
        return Some(String::new());
    };
    if query.is_empty() {
        return Some(String::new());
    }
    let mut pairs = Vec::new();
    for field in query.split('&') {
        let (key, value) = field.split_once('=').unwrap_or((field, ""));
        if key.eq_ignore_ascii_case("X-Amz-Algorithm")
            || key.eq_ignore_ascii_case("X-Amz-Credential")
            || key.eq_ignore_ascii_case("X-Amz-Signature")
        {
            return None;
        }
        pairs.push((
            percent_encode(key.as_bytes(), false, true)?,
            percent_encode(value.as_bytes(), false, true)?,
        ));
    }
    pairs.sort_unstable();
    Some(
        pairs
            .into_iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&"),
    )
}

fn percent_encode(input: &[u8], keep_slash: bool, preserve_escape: bool) -> Option<String> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    let mut index = 0;
    while index < input.len() {
        let byte = input[index];
        if byte == b'%' {
            let hi = hex_nibble(*input.get(index + 1)?)?;
            let lo = hex_nibble(*input.get(index + 2)?)?;
            if preserve_escape {
                out.push('%');
                out.push(HEX[usize::from(hi)] as char);
                out.push(HEX[usize::from(lo)] as char);
                index += 3;
                continue;
            }
        }
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && byte == b'/')
        {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        index += 1;
    }
    Some(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn hmac(key: &[u8], message: &[u8]) -> Option<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).ok()?;
    mac.update(message);
    Some(mac.finalize().into_bytes().to_vec())
}

fn hex_decode(value: &str) -> Result<Vec<u8>, ()> {
    if value.len() != 64 {
        return Err(());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            fn nibble(b: u8) -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    _ => None,
                }
            }
            Ok((nibble(pair[0]).ok_or(())? << 4) | nibble(pair[1]).ok_or(())?)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn signed_request(token: Option<&str>) -> (HeaderMap, Vec<u8>) {
        signed_for_transport(token, false)
    }
    fn signed_for_transport(token: Option<&str>, http2: bool) -> (HeaderMap, Vec<u8>) {
        let date_format =
            format_description::parse_borrowed::<3>("[year][month][day]T[hour][minute][second]Z")
                .unwrap();
        let date = OffsetDateTime::now_utc().format(&date_format).unwrap();
        let day = &date[..8];
        let body = b"{}".to_vec();
        let payload = format!("{:x}", Sha256::digest(&body));
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:4566"));
        headers.insert("x-amz-date", HeaderValue::from_str(&date).unwrap());
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken"),
        );
        let host_name = if http2 { ":authority" } else { "host" };
        let mut canonical_headers = format!("{host_name}:localhost:4566\nx-amz-date:{date}\n");
        let mut signed_headers = format!("{host_name};x-amz-date;x-amz-target");
        if let Some(token) = token {
            headers.insert(
                "x-amz-security-token",
                HeaderValue::from_str(token).unwrap(),
            );
            canonical_headers.push_str(&format!("x-amz-security-token:{token}\n"));
            signed_headers = format!("{host_name};x-amz-date;x-amz-security-token;x-amz-target");
        }
        canonical_headers
            .push_str("x-amz-target:AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken\n");
        let canonical = format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload}");
        let scope = format!("{day}/us-east-1/ecr/aws4_request");
        let message = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{:x}",
            Sha256::digest(canonical)
        );
        let key = hmac(b"AWS4secret", day.as_bytes()).unwrap();
        let key = hmac(&key, b"us-east-1").unwrap();
        let key = hmac(&key, b"ecr").unwrap();
        let key = hmac(&key, b"aws4_request").unwrap();
        let signature = hmac(&key, message.as_bytes()).unwrap();
        let signature: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        headers.insert("authorization", HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential=AKID/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
        )).unwrap());
        (headers, body)
    }

    #[test]
    fn http2_authority_signatures_bind_the_actual_uri_authority() {
        for token in [None, Some("fixture-session")] {
            let (headers, body) = signed_for_transport(token, true);
            let verify_uri = |uri: &str, headers: &HeaderMap| {
                verify(
                    &Method::POST,
                    &uri.parse().unwrap(),
                    headers,
                    &body,
                    "us-east-1",
                    "ecr",
                    |_| {
                        Some(SigningCredentials {
                            secret_access_key: "secret".into(),
                            session_token: token.map(str::to_owned),
                        })
                    },
                )
            };
            assert!(verify_uri("http://localhost:4566/", &headers));
            assert!(!verify_uri("http://other.localhost:4566/", &headers));
            assert!(!verify_uri("/", &headers));
            let mut conflict = headers.clone();
            conflict.insert("host", "other.localhost:4566".parse().unwrap());
            assert!(!verify_uri("http://localhost:4566/", &conflict));
        }
    }

    fn check(headers: &HeaderMap, body: &[u8], token: Option<&str>) -> bool {
        verify(
            &Method::POST,
            &"/".parse().unwrap(),
            headers,
            body,
            "us-east-1",
            "ecr",
            |key| {
                (key == "AKID").then(|| SigningCredentials {
                    secret_access_key: "secret".into(),
                    session_token: token.map(str::to_string),
                })
            },
        )
    }

    fn signed_query_request(uri: &Uri, service: &str) -> HeaderMap {
        let date_format =
            format_description::parse_borrowed::<3>("[year][month][day]T[hour][minute][second]Z")
                .unwrap();
        let date = OffsetDateTime::now_utc().format(&date_format).unwrap();
        let day = &date[..8];
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:4566"));
        headers.insert("x-amz-date", HeaderValue::from_str(&date).unwrap());
        let canonical = format!(
            "GET\n{}\n{}\nhost:localhost:4566\nx-amz-date:{date}\n\nhost;x-amz-date\n{:x}",
            canonical_uri(uri.path(), service).unwrap(),
            canonical_query(uri.query()).unwrap(),
            Sha256::digest([]),
        );
        let scope = format!("{day}/us-east-1/{service}/aws4_request");
        let message = format!(
            "AWS4-HMAC-SHA256\n{date}\n{scope}\n{:x}",
            Sha256::digest(canonical),
        );
        let key = hmac(b"AWS4secret", day.as_bytes()).unwrap();
        let key = hmac(&key, b"us-east-1").unwrap();
        let key = hmac(&key, service.as_bytes()).unwrap();
        let key = hmac(&key, b"aws4_request").unwrap();
        let signature = hmac(&key, message.as_bytes()).unwrap();
        let signature: String = signature.iter().map(|b| format!("{b:02x}")).collect();
        headers.insert("authorization", HeaderValue::from_str(&format!(
            "AWS4-HMAC-SHA256 Credential=AKID/{scope}, SignedHeaders=host;x-amz-date, Signature={signature}"
        )).unwrap());
        headers
    }

    #[test]
    fn accepts_query_request_and_rejects_query_or_path_changes() {
        let uri: Uri = "/?Version=2010-05-08&Action=ListUsers".parse().unwrap();
        let headers = signed_query_request(&uri, "iam");
        let check = |uri: &Uri, headers: &HeaderMap| {
            verify(&Method::GET, uri, headers, b"", "us-east-1", "iam", |key| {
                (key == "AKID").then(|| SigningCredentials {
                    secret_access_key: "secret".into(),
                    session_token: None,
                })
            })
        };
        assert!(check(&uri, &headers));
        assert!(!check(
            &"/?Version=2010-05-08&Action=DeleteUser".parse().unwrap(),
            &headers
        ));
        assert!(!check(
            &"/different?Version=2010-05-08&Action=ListUsers"
                .parse()
                .unwrap(),
            &headers
        ));
        assert!(!check(
            &"/?X-Amz-Algorithm=AWS4-HMAC-SHA256".parse().unwrap(),
            &headers
        ));
        assert_eq!(
            canonical_query(Some("z=3&a=hello+world&a=%20")),
            Some("a=%20&a=hello%2Bworld&z=3".into())
        );
    }

    #[test]
    fn rejects_unsigned_target_and_invalid_percent_escape() {
        let uri: Uri = "/path%2Fitem?b=2&a=1".parse().unwrap();
        let mut headers = signed_query_request(&uri, "ecs");
        assert!(verify(
            &Method::GET,
            &uri,
            &headers,
            b"",
            "us-east-1",
            "ecs",
            |_| {
                Some(SigningCredentials {
                    secret_access_key: "secret".into(),
                    session_token: None,
                })
            }
        ));
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonECS.DescribeClusters"),
        );
        assert!(!verify(
            &Method::GET,
            &uri,
            &headers,
            b"",
            "us-east-1",
            "ecs",
            |_| {
                Some(SigningCredentials {
                    secret_access_key: "secret".into(),
                    session_token: None,
                })
            }
        ));
        assert_eq!(canonical_uri("/bad%XX", "lambda"), None);
        assert_eq!(canonical_query(Some("a=%XX")), None);
    }

    #[test]
    fn sdk_encoded_arn_signatures_reject_wrong_secret_tampered_path_and_expiry() {
        // Prepared by real boto3 Lambda/Pipes serializers and SigV4 signers, AKID/secret,
        // 2026-10-06T07:00:00Z. Go v2 signs these same escaped wire paths a second time.
        let date_format =
            format_description::parse_borrowed::<3>("[year][month][day]T[hour][minute][second]Z")
                .unwrap();
        let now = time::PrimitiveDateTime::parse("20261006T070000Z", &date_format)
            .unwrap()
            .assume_utc();
        for (service,path,signature) in [
            ("lambda","/2017-03-31/tags/arn%3Aaws%3Alambda%3Aus-east-1%3A000000000000%3Aevent-source-mapping%3A6c47c6c7-b7b5-4ddc-abdc-3e516305a4ef","3f232f4360f3aa5ecccc0c2c505f2a314b61fe579439bb6864fe735a39087531"),
            ("pipes","/tags/arn%3Aaws%3Apipes%3Aus-east-1%3A000000000000%3Apipe%2Forder-ledger-dev-pipe","d533f0d66d98b6674917c511d7a7bfe2ebe0bca36b9eccd132223929b81882bc"),
        ] {
            let uri=path.parse::<Uri>().unwrap();
            let mut headers=HeaderMap::new();
            headers.insert("host",HeaderValue::from_static("localhost:4566"));
            headers.insert("x-amz-date",HeaderValue::from_static("20261006T070000Z"));
            headers.insert("authorization",format!("AWS4-HMAC-SHA256 Credential=AKID/20261006/us-east-1/{service}/aws4_request, SignedHeaders=host;x-amz-date, Signature={signature}").parse().unwrap());
            let credentials=|secret:&str|SigningCredentials{secret_access_key:secret.into(),session_token:None};
            assert!(verify_at(&Method::GET,&uri,&headers,b"","us-east-1",service,|_|Some(credentials("secret")),now));
            assert!(!verify_at(&Method::GET,&uri,&headers,b"","us-east-1",service,|_|Some(credentials("wrong")),now));
            let changed=path.replace("000000000000","000000000001").parse::<Uri>().unwrap();
            assert!(!verify_at(&Method::GET,&changed,&headers,b"","us-east-1",service,|_|Some(credentials("secret")),now));
            assert!(!verify_at(&Method::GET,&uri,&headers,b"","us-east-1",service,|_|Some(credentials("secret")),now+time::Duration::minutes(16)));
        }
        assert_eq!(
            canonical_uri("/bucket/key%3Asegment%2Ffile", "s3").unwrap(),
            "/bucket/key%3Asegment%2Ffile"
        );
    }

    #[test]
    fn accepts_valid_signature_and_rejects_forged_or_changed_requests() {
        let (mut headers, body) = signed_request(None);
        assert!(check(&headers, &body, None));
        assert!(!check(&headers, b"{\"registryIds\":[]}", None));
        assert!(!verify(
            &Method::POST,
            &"/".parse().unwrap(),
            &headers,
            &body,
            "us-east-1",
            "ecr",
            |_| None
        ));
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AmazonEC2ContainerRegistry_V20150921.DescribeRepositories"),
        );
        assert!(!check(&headers, &body, None));
    }

    #[test]
    fn session_token_is_required_and_bound_to_signature() {
        let (mut headers, body) = signed_request(Some("session"));
        assert!(check(&headers, &body, Some("session")));
        assert!(!check(&headers, &body, Some("other")));
        headers.remove("x-amz-security-token");
        assert!(!check(&headers, &body, Some("session")));
    }
}

#[cfg(test)]
mod dashboard_signing_tests {
    use super::*;
    #[test]
    fn signed_local_reads_reject_payload_region_and_token_tampering() {
        let credentials = SigningCredentials {
            secret_access_key: "local-secret".into(),
            session_token: Some("local-token".into()),
        };
        for (service, uri, method, body) in [
            (
                "lambda",
                "/2017-03-31/tags/arn%3Aaws%3Alambda%3Aus-west-2%3A000000000000%3Afunction%3Ademo",
                Method::GET,
                b"".as_slice(),
            ),
            (
                "pipes",
                "/tags/arn%3Aaws%3Apipes%3Aus-west-2%3A000000000000%3Apipe%2Fdemo",
                Method::GET,
                b"".as_slice(),
            ),
            ("dynamodb", "/", Method::POST, b"{}".as_slice()),
            (
                "s3",
                "/orders?prefix=a%20b&list-type=2",
                Method::GET,
                b"".as_slice(),
            ),
            (
                "lambda",
                "/2015-03-31/functions/demo/configuration",
                Method::GET,
                b"".as_slice(),
            ),
        ] {
            let uri = uri.parse().unwrap();
            let mut headers = HeaderMap::new();
            headers.insert("host", "localhost".parse().unwrap());
            sign(
                &method,
                &uri,
                &mut headers,
                body,
                "us-west-2",
                service,
                "LOCAL",
                &credentials,
            )
            .unwrap();
            assert!(verify(
                &method,
                &uri,
                &headers,
                body,
                "us-west-2",
                service,
                |_| Some(credentials.clone())
            ));
            assert!(!verify(
                &method,
                &uri,
                &headers,
                b"changed",
                "us-west-2",
                service,
                |_| Some(credentials.clone())
            ));
            assert!(!verify(
                &method,
                &uri,
                &headers,
                body,
                "us-east-1",
                service,
                |_| Some(credentials.clone())
            ));
            headers.insert("x-amz-security-token", "changed".parse().unwrap());
            assert!(!verify(
                &method,
                &uri,
                &headers,
                body,
                "us-west-2",
                service,
                |_| Some(credentials.clone())
            ));
        }
    }
}
