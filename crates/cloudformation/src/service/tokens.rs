//! Durable lifecycle request identity; retries cannot silently change the operation payload.
use super::*;
use sha2::{Digest, Sha256};

const MAX_TOKEN_BYTES: usize = 128;

pub(super) fn token(q: &Query) -> Result<Option<String>, CfnError> {
    q.params
        .get("ClientRequestToken")
        .map(|token| {
            if token.is_empty()
                || token.len() > MAX_TOKEN_BYTES
                || !token
                    .bytes()
                    .next()
                    .is_some_and(|byte| byte.is_ascii_alphanumeric())
                || !token
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            {
                return Err(CfnError::Validation("Invalid ClientRequestToken".into()));
            }
            Ok(token.clone())
        })
        .transpose()
}
pub(super) fn fingerprint(q: &Query) -> Result<String, CfnError> {
    let fields = q
        .params
        .iter()
        .filter(|(key, _)| key.as_str() != "ClientRequestToken")
        .collect::<BTreeMap<_, _>>();
    let bytes = serde_json::to_vec(&fields).map_err(|_| CfnError::Internal)?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
pub(super) fn replay(
    stack: Option<&Stack>,
    token: Option<&str>,
    operation: &str,
    fingerprint: &str,
) -> Result<Option<String>, CfnError> {
    let Some(receipt) = stack
        .zip(token)
        .and_then(|(stack, token)| stack.request_tokens.get(token))
    else {
        return Ok(None);
    };
    if receipt.operation != operation || receipt.fingerprint != fingerprint {
        return Err(CfnError::TokenAlreadyExists(
            "ClientRequestToken already identifies a different request".into(),
        ));
    }
    Ok(Some(receipt.response.clone()))
}
