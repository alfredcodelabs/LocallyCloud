use super::*;

// https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketDefaultStorageClass.html
pub(crate) async fn put(
    ctx: &Ctx<'_>,
    name: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response, S3Error> {
    let (body, _) = prepare_put_body(headers, body)?;
    if let Some(md5) = headers.get("content-md5") {
        validate_content_md5(md5.to_str().map_err(|_| S3Error::InvalidDigest)?, &body)?;
    }
    let root = parse_xml(&body)?;
    if root.name != "DefaultStorageClassConfiguration"
        || !root.text.is_empty()
        || root.children.len() != 1
    {
        return Err(S3Error::MalformedXML);
    }
    let child = root.children.first().ok_or(S3Error::MalformedXML)?;
    if child.name != "DefaultStorageClass" || !child.children.is_empty() {
        return Err(S3Error::MalformedXML);
    }
    let class = match child.text.as_str() {
        "STANDARD" => DefaultStorageClass::Standard,
        "INTELLIGENT_TIERING" => DefaultStorageClass::IntelligentTiering,
        _ => {
            return Err(S3Error::InvalidArgument(
                "Invalid default storage class".into(),
            ))
        }
    };
    bucket(ctx, name).await?.write().await.default_storage_class = class;
    Ok(status_only(200, ctx.request_id))
}

pub(crate) async fn get(ctx: &Ctx<'_>, name: &str) -> Result<Response, S3Error> {
    let class = bucket(ctx, name).await?.read().await.default_storage_class;
    Ok(xml_ok(
        format!(
            "{DECL}<DefaultStorageClassConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">{}</DefaultStorageClassConfiguration>",
            text_el("DefaultStorageClass", class.as_str()),
        ),
        ctx.request_id,
    ))
}
