//! Bounded request documents, snapshotted before background execution.
use super::*;

pub(super) const INLINE_TEMPLATE_LIMIT: usize = 51_200;
/// Measured on AWS: `GetTemplateSummary` has no body limit of its own; only the
/// 251,904-byte HTTP request ceiling of the endpoint bounds it.
pub(super) const SUMMARY_TEMPLATE_BYTES: usize = 251_904;
const URL_TEMPLATE_BYTES: usize = 1024 * 1024;
const POLICY_BYTES: usize = 16 * 1024;
const DOCUMENT_URL_BYTES: usize = 5120;

enum InlineLimit {
    Bytes(usize),
    Characters(usize),
}
impl InlineLimit {
    fn validate(&self, body: &str, name: &str) -> Result<(), CfnError> {
        match *self {
            Self::Bytes(maximum) => document_size(body.as_bytes(), maximum, name),
            Self::Characters(maximum) => {
                if body.is_empty() || body.chars().count() > maximum {
                    return Err(CfnError::Validation(format!(
                        "{name} must contain 1 to {maximum} characters"
                    )));
                }
                Ok(())
            }
        }
    }
}

pub(super) fn boolean(q: &Query, key: &str, default: bool) -> Result<bool, CfnError> {
    match q.params.get(key).map(String::as_str) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(CfnError::Validation(format!("{key} must be true or false"))),
    }
}

#[derive(Clone, Copy)]
pub(super) enum PolicySlot {
    Permanent,
    DuringUpdate,
}
impl PolicySlot {
    pub(super) fn fields(self) -> (&'static str, &'static str) {
        match self {
            Self::Permanent => ("StackPolicyBody", "StackPolicyURL"),
            Self::DuringUpdate => ("StackPolicyDuringUpdateBody", "StackPolicyDuringUpdateURL"),
        }
    }
}

impl CfnHandler {
    pub(super) async fn resolve_template_body(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        if let Some(body) = q.documents.get("TemplateBody") {
            return Ok(body.clone());
        }
        let previous = boolean(q, "UsePreviousTemplate", false)?;
        if previous {
            if q.params.contains_key("TemplateBody") || q.params.contains_key("TemplateURL") {
                return Err(CfnError::Validation(
                    "UsePreviousTemplate cannot be combined with TemplateBody or TemplateURL"
                        .into(),
                ));
            }
            let name = q
                .get("StackName")
                .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
            return self
                .store
                .find(account, region, &name)
                .filter(|stack| stack.status != StackStatus::DeleteComplete)
                .map(|stack| stack.template_body)
                .ok_or_else(|| {
                    CfnError::Validation(format!("Stack [{name}] has no previous template"))
                });
        }
        self.document(
            q,
            region,
            account,
            "TemplateBody",
            "TemplateURL",
            match q.action().as_deref() {
                Some("ValidateTemplate") => InlineLimit::Characters(INLINE_TEMPLATE_LIMIT),
                Some("GetTemplateSummary") => InlineLimit::Bytes(SUMMARY_TEMPLATE_BYTES),
                _ => InlineLimit::Bytes(INLINE_TEMPLATE_LIMIT),
            },
            URL_TEMPLATE_BYTES,
        )
        .await?
        .ok_or_else(|| {
            CfnError::Validation("Either TemplateBody or TemplateURL must be specified".into())
        })
    }

    pub(super) async fn policy_document(
        &self,
        q: &Query,
        region: &str,
        account: &str,
        slot: PolicySlot,
    ) -> Result<Option<Value>, CfnError> {
        let (body, url) = slot.fields();
        self.document(
            q,
            region,
            account,
            body,
            url,
            InlineLimit::Bytes(POLICY_BYTES),
            POLICY_BYTES,
        )
        .await?
        .map(|body| {
            let value = serde_json::from_str(&body)
                .map_err(|_| CfnError::Validation("Stack policy must be valid JSON".into()))?;
            protection::Policy::parse(&value)?;
            Ok(value)
        })
        .transpose()
    }

    #[allow(clippy::too_many_arguments)]
    async fn document(
        &self,
        q: &Query,
        region: &str,
        account: &str,
        body_key: &str,
        url_key: &str,
        inline_limit: InlineLimit,
        url_limit: usize,
    ) -> Result<Option<String>, CfnError> {
        if let Some(body) = q.documents.get(body_key) {
            return Ok(Some(body.clone()));
        }
        match (q.params.get(body_key), q.params.get(url_key)) {
            (Some(_), Some(_)) => Err(CfnError::Validation(format!(
                "Specify only one of {body_key} or {url_key}"
            ))),
            (Some(body), None) => {
                inline_limit.validate(body, body_key)?;
                Ok(Some(body.clone()))
            }
            (None, Some(url)) => {
                document_size(url.as_bytes(), DOCUMENT_URL_BYTES, url_key)?;
                let (bucket, key) = parse_s3_url(url)
                    .ok_or_else(|| CfnError::Validation(format!("Unsupported {url_key}")))?;
                let mut headers = http::HeaderMap::new();
                headers.insert("host", http::HeaderValue::from_static("localhost:4566"));
                headers.insert(
                    "range",
                    http::HeaderValue::from_str(&format!("bytes=0-{url_limit}"))
                        .map_err(|_| CfnError::Internal)?,
                );
                let (status, bytes) = self
                    .provisioner(region, account)
                    .call(
                        "s3",
                        Method::GET,
                        &format!("/{bucket}/{key}"),
                        headers,
                        Bytes::new(),
                    )
                    .await?;
                if !matches!(status, 200 | 206) {
                    return Err(CfnError::Validation(format!(
                        "Could not fetch {url_key} ({status})"
                    )));
                }
                document_size(&bytes, url_limit, url_key)?;
                String::from_utf8(bytes.to_vec())
                    .map(Some)
                    .map_err(|_| CfnError::Validation(format!("{url_key} must contain UTF-8 text")))
            }
            (None, None) => Ok(None),
        }
    }
}

fn document_size(body: &[u8], maximum: usize, name: &str) -> Result<(), CfnError> {
    if body.is_empty() || body.len() > maximum {
        return Err(CfnError::Validation(format!(
            "{name} must contain 1 to {maximum} bytes"
        )));
    }
    Ok(())
}
