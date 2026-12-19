//! SigV4a derives keys through the official AWS implementation and verifies with AWS-LC.
//! https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-signing-elements.html
use aws_lc_rs::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
    ECDSA_P256_SHA256_ASN1_SIGNING,
};
use zeroize::Zeroizing;

pub(super) const ALGORITHM: &str = "AWS4-ECDSA-P256-SHA256";
const PRIVATE_KEY_BYTES: usize = 32;
// RFC 5915 ECPrivateKey, version 1, prime256v1; the public point is derived by AWS-LC.
const PRIVATE_KEY_PREFIX: &[u8] = &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
const PRIVATE_KEY_SUFFIX: &[u8] = &[
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
];
const MAX_REGION_SET_BYTES: usize = 1024;

// DER-encoded P-256 ECDSA signatures are at most 72 bytes.
const MAX_SIGNATURE_BYTES: usize = 72;
pub(super) fn decode(value: &str) -> Result<Vec<u8>, ()> {
    if value.is_empty() || value.len() > MAX_SIGNATURE_BYTES * 2 || !value.len().is_multiple_of(2) {
        return Err(());
    }
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |c: u8| (c as char).to_digit(16).map(|v| v as u8).ok_or(());
            Ok((digit(pair[0])? << 4) | digit(pair[1])?)
        })
        .collect()
}

pub(super) fn verify(access_key: &str, secret: &str, message: &[u8], signature: &[u8]) -> bool {
    let scalar = aws_sigv4::sign::v4a::generate_signing_key(access_key, secret);
    if scalar.as_ref().len() != PRIVATE_KEY_BYTES {
        return false;
    }
    let mut der = Zeroizing::new(Vec::with_capacity(
        PRIVATE_KEY_PREFIX.len() + PRIVATE_KEY_BYTES + PRIVATE_KEY_SUFFIX.len(),
    ));
    der.extend_from_slice(PRIVATE_KEY_PREFIX);
    der.extend_from_slice(scalar.as_ref());
    der.extend_from_slice(PRIVATE_KEY_SUFFIX);
    let Ok(key) = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &der) else {
        return false;
    };
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, key.public_key().as_ref())
        .verify(message, signature)
        .is_ok()
}

pub(super) fn valid_region_set(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_REGION_SET_BYTES
        && value.split(',').all(|pattern| {
            !pattern.is_empty()
                && pattern.bytes().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'*')
                })
        })
}

/// Wildcard matching with bounded pattern and regional-name inputs.
fn pattern_matches(pattern: &str, region: &str) -> bool {
    let (mut pattern, mut region) = (pattern.as_bytes(), region.as_bytes());
    let (mut after_star, mut retry) = (None, None);
    while !region.is_empty() {
        if pattern.first() == Some(&b'*') {
            pattern = &pattern[1..];
            after_star = Some(pattern);
            retry = Some(region);
        } else if pattern.first() == region.first() {
            pattern = &pattern[1..];
            region = &region[1..];
        } else if let (Some(saved), Some(rest)) = (after_star, retry) {
            let Some(remaining) = rest.get(1..) else {
                return false;
            };
            pattern = saved;
            region = remaining;
            retry = Some(remaining);
        } else {
            return false;
        }
    }
    pattern.iter().all(|c| *c == b'*')
}

pub(super) fn permits(value: &str, region: &str) -> bool {
    valid_region_set(value)
        && region.len() <= MAX_REGION_SET_BYTES
        && value
            .split(',')
            .any(|pattern| pattern_matches(pattern, region))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_credential_types::Credentials;
    use aws_sigv4::http_request::{sign, SignableBody, SignableRequest, SigningSettings};
    use aws_sigv4::sign::v4a;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn upstream_mrap_signature_is_verified_and_tampering_is_rejected() {
        // AWS signing-suite public test credentials, used entirely offline.
        let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let identity = Credentials::new("AKIDEXAMPLE", secret, None, None, "test").into();
        let params = v4a::SigningParams::builder()
            .identity(&identity)
            .region_set("us-east-1,us-west-2")
            .name("s3")
            .time(UNIX_EPOCH + Duration::from_secs(1_767_225_600))
            .settings(SigningSettings::default())
            .build()
            .unwrap()
            .into();
        let url = "https://test.mrap.accesspoint.s3-global.amazonaws.com/object";
        let signable = SignableRequest::new(
            "PUT",
            url,
            std::iter::empty(),
            SignableBody::Bytes(b"payload"),
        )
        .unwrap();
        let (instructions, _) = sign(signable, &params).unwrap().into_parts();
        let mut request = http::Request::builder()
            .method("PUT")
            .uri(url)
            .body(())
            .unwrap();
        instructions.apply_to_request_http1x(&mut request);
        request.headers_mut().insert(
            "host",
            "test.mrap.accesspoint.s3-global.amazonaws.com"
                .parse()
                .unwrap(),
        );
        let now = time::OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap();
        let verify = |request: &http::Request<()>, body: &[u8]| {
            super::super::verify_at(
                request.method(),
                request.uri(),
                request.headers(),
                body,
                "us-east-1",
                "s3",
                |key| {
                    (key == "AKIDEXAMPLE").then(|| {
                        crate::integration::authorization::SigningCredentials {
                            secret_access_key: secret.into(),
                            session_token: None,
                        }
                    })
                },
                now,
            )
        };
        assert!(verify(&request, b"payload"));
        assert!(!verify(&request, b"changed"));
        request
            .headers_mut()
            .insert("x-amz-region-set", "eu-west-1".parse().unwrap());
        assert!(!verify(&request, b"payload"));
        request
            .headers_mut()
            .append("x-amz-region-set", "*".parse().unwrap());
        assert!(!verify(&request, b"payload"));
    }

    #[test]
    fn derived_public_key_verifies_upstream_signature() {
        let key =
            v4a::generate_signing_key("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        let signature = v4a::calculate_signature(key, b"independent message");
        let signature = decode(&signature).unwrap();
        assert!(super::verify(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            b"independent message",
            &signature
        ));
    }

    #[test]
    fn region_set_restricts_actual_destination() {
        for (set, region, expected) in [
            ("*", "us-west-2", true),
            ("us-east-1,us-west-*", "us-west-2", true),
            ("us-east-1,us-west-*", "eu-west-1", false),
            ("us-*-2", "us-west-2", true),
            ("us-*-2", "us-west-1", false),
            ("us-west-2,", "us-west-2", false),
            ("", "us-west-2", false),
            ("US-*", "us-west-2", false),
        ] {
            assert_eq!(permits(set, region), expected, "{set} / {region}");
        }
    }
}
