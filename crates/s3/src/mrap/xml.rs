use super::model::{AccessPoint, Operation, OperationResult};
use crate::error::S3Error;
use crate::xml::{escape, text_el, XmlNode};
use axum::{body::Body, response::Response};

const CONTROL_XMLNS: &str = "http://awss3control.amazonaws.com/doc/2018-08-20/";
pub(super) const MAX_CONTROL_BODY_BYTES: usize = 256 * 1024;

pub(super) fn only(node: &XmlNode, allowed: &[&str]) -> Result<(), S3Error> {
    if !node.text.trim().is_empty() {
        return Err(S3Error::MalformedXML);
    }
    for (index, child) in node.children.iter().enumerate() {
        if !allowed.contains(&child.name.as_str()) {
            return Err(S3Error::NotImplemented(format!(
                "{}.{} is unsupported",
                node.name, child.name
            )));
        }
        if node
            .children
            .iter()
            .take(index)
            .any(|previous| previous.name == child.name)
        {
            return Err(S3Error::MalformedXML);
        }
    }
    Ok(())
}

pub(super) fn child<'a>(node: &'a XmlNode, name: &str) -> Result<&'a XmlNode, S3Error> {
    node.children
        .iter()
        .find(|child| child.name == name)
        .ok_or(S3Error::MalformedXML)
}

pub(super) fn optional<'a>(node: &'a XmlNode, name: &str) -> Result<Option<&'a str>, S3Error> {
    let Some(value) = node.children.iter().find(|child| child.name == name) else {
        return Ok(None);
    };
    if !value.children.is_empty() {
        return Err(S3Error::MalformedXML);
    }
    Ok(Some(value.text.as_str()))
}

pub(super) fn text<'a>(node: &'a XmlNode, name: &str) -> Result<&'a str, S3Error> {
    optional(node, name)?.ok_or(S3Error::MalformedXML)
}

pub(super) fn boolean(node: &XmlNode, name: &str, default: bool) -> Result<bool, S3Error> {
    match optional(node, name)? {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        _ => Err(S3Error::MalformedXML),
    }
}

pub(super) fn response(root: &str, body: String, request_id: &str) -> Result<Response, S3Error> {
    Response::builder().status(200).header("content-type","application/xml").header("x-amz-request-id",request_id)
        .body(Body::from(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><{root} xmlns=\"{CONTROL_XMLNS}\">{body}</{root}>")))
        .map_err(|_| S3Error::InternalError)
}

pub(super) fn point(point: &AccessPoint) -> String {
    let block = &point.public_access_block;
    let regions = point
        .members
        .iter()
        .map(|member| {
            format!(
                "<Region>{}{}{}</Region>",
                text_el("Bucket", &member.bucket),
                text_el("Region", &member.region),
                text_el("BucketAccountId", &member.account)
            )
        })
        .collect::<String>();
    format!("{}{}{}<Status>READY</Status><PublicAccessBlock><BlockPublicAcls>{}</BlockPublicAcls><BlockPublicPolicy>{}</BlockPublicPolicy><IgnorePublicAcls>{}</IgnorePublicAcls><RestrictPublicBuckets>{}</RestrictPublicBuckets></PublicAccessBlock><Regions>{regions}</Regions>",text_el("Name",&point.name),text_el("Alias",&point.alias),text_el("CreatedAt",&point.created_at),block.block_public_acls,block.block_public_policy,block.ignore_public_acls,block.restrict_public_buckets)
}

pub(super) fn operation(value: &Operation) -> String {
    let result = match &value.result {
        OperationResult::Succeeded { regions } => {
            let regions = regions.iter().map(|region| format!("<Region>{}<RequestStatus>SUCCEEDED</RequestStatus></Region>",text_el("Name",region))).collect::<String>();
            format!("<RequestStatus>SUCCEEDED</RequestStatus><ResponseDetails><MultiRegionAccessPointDetails><Regions>{regions}</Regions></MultiRegionAccessPointDetails></ResponseDetails>")
        }
        OperationResult::Failed(error) => format!("<RequestStatus>FAILED</RequestStatus><ResponseDetails><ErrorDetails>{}{}</ErrorDetails></ResponseDetails>",text_el("Code",error.code()),text_el("Message",error.code())),
    };
    let action = value.action.api();
    format!("<AsyncOperation>{}{}{}<RequestParameters><{action}Request>{}</{action}Request></RequestParameters>{result}</AsyncOperation>",text_el("CreationTime",&value.created_at),text_el("Operation",action),text_el("RequestTokenARN",&value.token_arn),value.parameters_xml)
}

pub(super) fn serialize(node: &XmlNode) -> String {
    format!(
        "<{}>{}{}</{}>",
        node.name,
        if node.children.is_empty() {
            escape(&node.text)
        } else {
            String::new()
        },
        children(node),
        node.name
    )
}

/// XML member order is not a request parameter; list order is preserved.
pub(super) fn children(node: &XmlNode) -> String {
    let mut children: Vec<_> = node.children.iter().collect();
    children.sort_by(|a, b| a.name.cmp(&b.name));
    children.into_iter().map(serialize).collect()
}
