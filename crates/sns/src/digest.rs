//! SHA-256 of the message body for SNS content-based deduplication.

use sha2::{Digest, Sha256};

/// Lowercase-hex SHA-256 of the UTF-8 body (content-based deduplication id).
pub fn sha256_hex(body: &str) -> String {
    let digest = Sha256::digest(body.as_bytes());
    to_hex(&digest)
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_deterministic() {
        assert_eq!(sha256_hex("a"), sha256_hex("a"));
        assert_ne!(sha256_hex("a"), sha256_hex("b"));
        assert_eq!(sha256_hex("a").len(), 64);
    }
}
