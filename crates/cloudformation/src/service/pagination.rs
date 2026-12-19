//! Bounded deterministic Query pages. Cursors identify an operation and scoped inventory.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

pub(super) const PAGE_BYTES: usize = 1024 * 1024 - 2048;
const MAX_TOKEN_BYTES: usize = 1024;

#[allow(clippy::too_many_arguments)]
pub(super) fn page(
    q: &Query,
    account: &str,
    region: &str,
    operation: &str,
    scope: &str,
    entries: impl IntoIterator<Item = (String, String)>,
    field: &str,
) -> Result<String, CfnError> {
    page_with_limit(
        q, account, region, operation, scope, entries, field, PAGE_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn page_with_limit(
    q: &Query,
    account: &str,
    region: &str,
    operation: &str,
    scope: &str,
    entries: impl IntoIterator<Item = (String, String)>,
    field: &str,
    limit: usize,
) -> Result<String, CfnError> {
    let invalid = || CfnError::Validation("Invalid NextToken".into());
    let after = q
        .params
        .get("NextToken")
        .map(|token| {
            if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
                return Err(invalid());
            }
            let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| invalid())?;
            let (owner, area, op, target, after): (String, String, String, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if owner != account
                || area != region
                || op != operation
                || target != scope
                || after.is_empty()
            {
                return Err(invalid());
            }
            Ok(after)
        })
        .transpose()?;
    let mut values = BTreeMap::new();
    let mut size = 0;
    let mut cutoff = None;
    for (key, xml) in entries {
        if after.as_ref().is_some_and(|after| key <= *after)
            || cutoff.as_ref().is_some_and(|last| key >= *last)
        {
            continue;
        }
        if values.contains_key(&key) {
            return Err(CfnError::Internal);
        }
        size += xml.len();
        values.insert(key, xml);
        while size > limit {
            let (key, xml) = values.pop_last().ok_or(CfnError::Internal)?;
            size -= xml.len();
            cutoff = Some(key);
        }
    }
    let next = match (cutoff, values.last_key_value()) {
        (Some(_), Some((key, _))) => {
            let bytes = serde_json::to_vec(&(account, region, operation, scope, key))
                .map_err(|_| CfnError::Internal)?;
            let token = URL_SAFE_NO_PAD.encode(bytes);
            if token.len() > MAX_TOKEN_BYTES {
                return Err(CfnError::Internal);
            }
            text_el("NextToken", &token)
        }
        (Some(_), None) => {
            return Err(CfnError::LimitExceeded(
                "A response entry exceeds the page size limit".into(),
            ))
        }
        (None, _) => String::new(),
    };
    Ok(format!(
        "<{field}>{}</{field}>{next}",
        values.into_values().collect::<String>()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pages_keep_a_contiguous_prefix_and_reject_cross_scope_tokens() {
        let mut q = Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: Default::default(),
        };
        let rows = || ["c", "a", "b"].map(|key| (key.to_owned(), format!("<{key}/>")));
        let first =
            page_with_limit(&q, "owner", "region", "Read", "stack", rows(), "Items", 8).unwrap();
        assert!(first.contains("<a/><b/>"));
        assert!(!first.contains("<c/>"));
        let token = first
            .split("<NextToken>")
            .nth(1)
            .unwrap()
            .split("</NextToken>")
            .next()
            .unwrap();
        q.params.insert("NextToken".into(), token.into());
        let second =
            page_with_limit(&q, "owner", "region", "Read", "stack", rows(), "Items", 8).unwrap();
        assert!(second.contains("<c/>"));
        assert!(!second.contains("<a/>"));
        assert!(!second.contains("NextToken"));
        assert!(page(&q, "foreign", "region", "Read", "stack", rows(), "Items").is_err());
        assert!(page(&q, "owner", "region", "Other", "stack", rows(), "Items").is_err());
        assert!(page(&q, "owner", "region", "Read", "other", rows(), "Items").is_err());
        q.params.insert("NextToken".into(), "invalid".into());
        assert!(page(&q, "owner", "region", "Read", "stack", rows(), "Items").is_err());
    }
}
