//! Resolve the standard MRAP DNS name without changing the verified caller.
use super::{model::AccessPoint, Store};
use crate::{
    addr::{percent_decode, Shape},
    error::S3Error,
};
use http::uri::Authority;

pub(crate) fn alias(host: Option<&str>) -> Option<String> {
    let authority: Authority = host?.parse().ok()?;
    if authority.as_str().contains('@') {
        return None;
    }
    authority
        .host()
        .to_ascii_lowercase()
        .strip_suffix(".accesspoint.s3-global.amazonaws.com")
        .filter(|alias| alias.ends_with(".mrap"))
        .map(str::to_owned)
}

pub(crate) fn resolve(
    store: &Store,
    host: Option<&str>,
    path: &str,
) -> Result<Option<(AccessPoint, Shape, String)>, S3Error> {
    let Some(alias) = alias(host) else {
        return Ok(None);
    };
    let authority: Authority = host
        .ok_or(S3Error::AccessDenied)?
        .parse()
        .map_err(|_| S3Error::AccessDenied)?;
    if authority.as_str().contains('@') {
        return Err(S3Error::AccessDenied);
    }
    let point = store.alias(&alias)?;
    // A workstation has no geographic proximity: choose the first active Region.
    let member = point
        .members
        .iter()
        .filter(|member| member.active)
        .min_by(|a, b| a.region.cmp(&b.region))
        .ok_or(S3Error::InternalError)?;
    let key = path.strip_prefix('/').unwrap_or(path);
    let shape = if key.is_empty() {
        Shape::Bucket(member.bucket.clone())
    } else {
        Shape::Object(member.bucket.clone(), percent_decode(key))
    };
    let region = member.region.clone();
    Ok(Some((point, shape, region)))
}

// MRAP exposes data access rather than regional bucket administration.
pub(crate) fn validate_operation(
    method: &http::Method,
    shape: &Shape,
    query: &crate::query::QueryParams,
) -> Result<(), S3Error> {
    if !matches!(shape, Shape::Bucket(_)) {
        return Ok(());
    }
    let allowed = match *method {
        http::Method::GET => query.only_keys(&[
            "list-type",
            "prefix",
            "delimiter",
            "max-keys",
            "marker",
            "continuation-token",
            "start-after",
            "encoding-type",
            "versions",
            "key-marker",
            "version-id-marker",
            "uploads",
            "max-uploads",
            "upload-id-marker",
        ]),
        http::Method::HEAD => query.only_keys(&[]),
        http::Method::POST => query.has("delete") && query.only_keys(&["delete"]),
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(S3Error::NotImplemented(
            "Bucket configuration through MRAP is unsupported".into(),
        ))
    }
}
