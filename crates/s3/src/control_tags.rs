//! S3 Control access to the same tag set used by the bucket data plane.

use super::*;
use crate::xml::{parse_with_limits, text_el};

const CONTROL_XMLNS: &str = "http://awss3control.amazonaws.com/doc/2018-08-20/";
const TAGGING_BODY_LIMIT: usize = 128 * 1024;
const MAX_TAGGING_NODES: usize = 2 + 3 * ops::MAX_BUCKET_TAGS;
const MAX_TAG_KEY_CHARS: usize = 128;

pub(super) fn resource_arn(path: &str) -> Option<&str> {
    let path = path.strip_prefix('/')?;
    let path = match path.split_once('/') {
        Some((account, rest)) if is_account_id(account) => rest,
        _ => path,
    };
    path.strip_prefix("v20180820/tags/")
}

enum Operation {
    List,
    Add(BTreeMap<String, String>),
    Remove(Vec<String>),
}

pub(super) fn request_tag_context(
    tags: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<String>> {
    let mut context = BTreeMap::from([(
        "aws:tagkeys".into(),
        tags.keys().cloned().collect::<Vec<_>>(),
    )]);
    for (key, value) in tags {
        context
            .entry(format!("aws:requesttag/{}", key.to_ascii_lowercase()))
            .or_default()
            .push(value.clone());
    }
    context
}

impl Operation {
    fn parse(req: &ServiceRequest, query: &QueryParams) -> Result<Self, S3Error> {
        match req.method {
            Method::GET if query.only_keys(&[]) && req.body.is_empty() => Ok(Self::List),
            Method::POST if query.only_keys(&[]) => {
                let root = parse_with_limits(&req.body, TAGGING_BODY_LIMIT, MAX_TAGGING_NODES)?;
                match (root.name.as_str(), root.children.as_slice()) {
                    ("TagResourceRequest", [set])
                        if set.name == "Tags" && root.text.trim().is_empty() =>
                    {
                        Ok(Self::Add(ops::parse_tag_elements(
                            set,
                            ops::MAX_BUCKET_TAGS,
                        )?))
                    }
                    _ => Err(S3Error::MalformedXML),
                }
            }
            Method::DELETE if query.only_keys(&["tagKeys"]) && req.body.is_empty() => {
                let keys: Vec<_> = query
                    .values("tagKeys")
                    .take(ops::MAX_BUCKET_TAGS + 1)
                    .collect();
                if keys.is_empty()
                    || keys.len() > ops::MAX_BUCKET_TAGS
                    || keys
                        .iter()
                        .any(|key| key.is_empty() || key.chars().count() > MAX_TAG_KEY_CHARS)
                {
                    return Err(S3Error::InvalidTag);
                }
                Ok(Self::Remove(keys.into_iter().map(str::to_owned).collect()))
            }
            Method::GET | Method::POST | Method::DELETE => {
                Err(S3Error::InvalidRequest("Unexpected tag parameters".into()))
            }
            _ => Err(S3Error::NotImplemented("Unsupported tag operation".into())),
        }
    }

    fn action(&self) -> (&'static str, BTreeMap<String, Vec<String>>) {
        match self {
            Self::List => ("s3:ListTagsForResource", BTreeMap::new()),
            Self::Add(tags) => ("s3:TagResource", request_tag_context(tags)),
            Self::Remove(keys) => (
                "s3:UntagResource",
                BTreeMap::from([("aws:tagkeys".into(), keys.clone())]),
            ),
        }
    }
}

impl S3Handler {
    pub(super) async fn control_tags(
        &self,
        req: &ServiceRequest,
        arn: &str,
        query: &QueryParams,
        host: Option<&str>,
    ) -> Result<Response, S3Error> {
        let operation = Operation::parse(req, query)?;
        let arn = crate::addr::percent_decode(arn);
        let bucket = arn.strip_prefix("arn:aws:s3:::").ok_or_else(|| {
            S3Error::NotImplemented("S3 Control tags support general purpose buckets".into())
        })?;
        crate::addr::validate_bucket_name(bucket)?;
        let account = control_account(req, host);
        if !is_account_id(&account) || account != req.account_id {
            return Err(S3Error::AccessDenied);
        }
        // Read IAM resource tags and the response under the same bucket admission.
        let gate = matches!(operation, Operation::List)
            .then(|| self.store.transaction_gate(&account, bucket))
            .flatten();
        let _bucket_read = match gate.as_ref() {
            Some(gate) => Some(gate.read().await),
            None => None,
        };
        let (action, context) = operation.action();
        self.authorize_action_with_context(req, action, &arn, context)
            .await?;
        let state = self
            .store
            .get(&account, bucket)
            .ok_or(S3Error::NoSuchBucket)?;

        if matches!(operation, Operation::List) {
            let state = state.read().await;
            let tags = state
                .bucket_tags
                .iter()
                .flat_map(|tags| tags.iter())
                .map(|(key, value)| {
                    format!(
                        "<Tag>{}{}</Tag>",
                        text_el("Key", key),
                        text_el("Value", value)
                    )
                })
                .collect::<String>();
            return Response::builder()
                .status(200)
                .header("content-type", "application/xml")
                .header("x-amz-request-id", &req.request_id)
                .body(Body::from(format!("<ListTagsForResourceResult xmlns=\"{CONTROL_XMLNS}\"><Tags>{tags}</Tags></ListTagsForResourceResult>")))
                .map_err(|_| S3Error::InternalError);
        }

        // The outer S3 route holds mutation admission and the namespace write gate.
        let mut state = state.write().await;
        let mut tags = state.bucket_tags.clone().unwrap_or_default();
        match operation {
            Operation::Add(new_tags) => {
                tags.extend(new_tags);
                ops::validate_tag_set(&tags, ops::MAX_BUCKET_TAGS)?;
            }
            Operation::Remove(keys) => {
                for key in keys {
                    tags.remove(&key);
                }
            }
            Operation::List => return Err(S3Error::InternalError),
        }
        state.bucket_tags = (!tags.is_empty()).then_some(tags);
        drop(state);
        self.persist_bucket(&account, Some(bucket), Vec::new())?;
        Ok(ops::status_only(204, &req.request_id))
    }
}
