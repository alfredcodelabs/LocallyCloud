use super::*;

// https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPart.html
const GET_PART_SUPPORTED_FROM: i64 = 1_795_910_400; // 2026-11-29T00:00:00Z

pub(crate) struct PartRead {
    body: StoredBody,
    offset: usize,
    size: usize,
    etag: String,
    checksums: BTreeMap<ChecksumAlgorithm, String>,
    encryption: ServerSideEncryption,
    storage_class: String,
    version_id: Option<String>,
    pub(crate) in_progress: bool,
}

pub(crate) async fn authorize_scope(
    ctx: &Ctx<'_>,
    bucket_name: &str,
    key: &str,
    upload_id: &str,
) -> (&'static str, bool) {
    let Some(bucket) = ctx.store.get(ctx.storage_account, bucket_name) else {
        return ("s3:GetObject", false);
    };
    let guard = bucket.read().await;
    let action = if guard.versioning == VersioningState::NeverEnabled {
        "s3:GetObject"
    } else {
        "s3:GetObjectVersion"
    };
    let incomplete = guard
        .uploads
        .get(upload_id)
        .is_some_and(|upload| upload.key == key);
    (action, incomplete)
}

pub(crate) async fn prepare(
    ctx: &Ctx<'_>,
    bucket_name: &str,
    key: &str,
    upload_id: &str,
    part_number: Option<&str>,
    headers: &HeaderMap,
) -> Result<PartRead, S3Error> {
    if headers
        .keys()
        .any(|name| name.as_str().starts_with("x-amz-server-side-encryption"))
    {
        return Err(S3Error::InvalidRequest(
            "Encryption request headers are not supported for GetPart".into(),
        ));
    }
    if let Some(mode) = headers.get("x-amz-checksum-mode") {
        if mode != "ENABLED" {
            return Err(S3Error::InvalidArgument("Invalid checksum mode".into()));
        }
    }
    let number = checked_part_number(part_number)?;
    let b = bucket(ctx, bucket_name).await?;
    let guard = b.read().await;
    if let Some(upload) = guard
        .uploads
        .get(upload_id)
        .filter(|upload| upload.key == key)
    {
        supported(upload.initiated)?;
        let part = upload.parts.get(&number).ok_or(S3Error::NoSuchPart)?;
        return Ok(PartRead {
            body: part.body.clone(),
            offset: 0,
            size: part.body.len(),
            etag: part.etag.clone(),
            checksums: part.checksums.clone(),
            encryption: upload.encryption.clone(),
            storage_class: upload.storage_class.clone(),
            version_id: None,
            in_progress: true,
        });
    }
    let matches_upload = |object: &StoredObject| {
        object
            .multipart_upload
            .as_ref()
            .is_some_and(|upload| upload.id == upload_id)
    };
    let version = guard.versions.get(key).and_then(|chain| {
        chain.iter().find_map(|version| match &version.value {
            VersionValue::Object(object) if matches_upload(object) => {
                Some((object.as_ref(), Some(version.id.clone())))
            }
            _ => None,
        })
    });
    let (object, version_id) = version
        .or_else(|| {
            guard
                .objects
                .get(key)
                .filter(|object| matches_upload(object))
                .map(|object| (object, None))
        })
        .ok_or(S3Error::NoSuchUpload)?;
    let upload = object
        .multipart_upload
        .as_ref()
        .ok_or(S3Error::NoSuchUpload)?;
    supported(upload.initiated)?;
    if matches!(
        object.storage_class.as_str(),
        "GLACIER" | "DEEP_ARCHIVE" | "INTELLIGENT_TIERING"
    ) {
        return Err(S3Error::InvalidObjectState);
    }
    if object
        .parts
        .iter()
        .enumerate()
        .any(|(index, part)| usize::from(part.number) != index + 1)
    {
        return Err(S3Error::NotImplemented(
            "GetPart does not support uploads completed with non-consecutive part numbers".into(),
        ));
    }
    let mut offset = 0usize;
    for part in &object.parts {
        if part.number == number {
            return Ok(PartRead {
                body: object.body.clone(),
                offset,
                size: part.size,
                etag: part.etag.clone(),
                checksums: part.checksums.clone(),
                encryption: object.encryption.clone(),
                storage_class: object.storage_class.clone(),
                version_id: version_id
                    .filter(|_| guard.versioning != VersioningState::NeverEnabled),
                in_progress: false,
            });
        }
        offset = offset
            .checked_add(part.size)
            .ok_or(S3Error::InternalError)?;
    }
    Err(S3Error::NoSuchPart)
}

fn supported(initiated: OffsetDateTime) -> Result<(), S3Error> {
    if initiated.unix_timestamp() < GET_PART_SUPPORTED_FROM {
        return Err(S3Error::NotImplemented(
            "GetPart does not support multipart uploads initiated before November 29, 2026".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn read(
    ctx: &Ctx<'_>,
    bucket_name: &str,
    key: &str,
    part: PartRead,
    headers: &HeaderMap,
) -> Result<Response, S3Error> {
    let opened = open_body(ctx, bucket_name, key, &part.body, &part.encryption).await?;
    let range = headers
        .get("range")
        .map(|value| {
            value
                .to_str()
                .map_err(|_| S3Error::InvalidRange)
                .and_then(|value| parse_range(value, part.size))
        })
        .transpose()?;
    let (start, len, status) = match range {
        Some((start, end)) => (start, end - start + 1, StatusCode::PARTIAL_CONTENT),
        None => (0, part.size, StatusCode::OK),
    };
    let offset = part
        .offset
        .checked_add(start)
        .ok_or(S3Error::InternalError)?;
    let body = opened.response_body(offset, len).await?;
    let mut response = with_sse_headers(
        Response::builder()
            .status(status)
            .header("x-amz-request-id", ctx.request_id)
            .header("accept-ranges", "bytes")
            .header("Content-Length", len.to_string())
            .header("ETag", part.etag)
            .header("x-amz-storage-class", part.storage_class)
            .header(
                "x-amz-multipart-upload-status",
                if part.in_progress {
                    "IN_PROGRESS"
                } else {
                    "COMPLETED"
                },
            ),
        &part.encryption,
    );
    if let Some((start, end)) = range {
        response = response.header(
            "Content-Range",
            format!("bytes {start}-{end}/{}", part.size),
        );
    }
    if let Some(version) = part.version_id {
        response = response.header("x-amz-version-id", version);
    }
    if header(headers, "x-amz-checksum-mode") == Some("ENABLED") {
        for (algorithm, checksum) in part.checksums {
            response = response.header(algorithm.header_name(), checksum);
        }
    }
    response.body(body).map_err(|_| S3Error::InternalError)
}
