//! Contract sources: S3 API_GetPart, API_PutBucketDefaultStorageClass, and
//! userguide/notification-content-structure.html. Exercises the service boundary.
use super::*;
use axum::body::to_bytes;
use bytes::Bytes;
use serde_json::Value;
use std::os::unix::fs::PermissionsExt;

async fn call(
    h: &S3Handler,
    method: Method,
    uri: &str,
    body: &[u8],
    headers: &[(&str, &str)],
) -> Response {
    let mut map = http::HeaderMap::new();
    map.insert("host", HeaderValue::from_static("localhost:4566"));
    for (name, value) in headers {
        map.insert(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    h.handle(ServiceRequest {
        method,
        uri: uri.parse().unwrap(),
        headers: map,
        body: Bytes::copy_from_slice(body),
        region: "us-east-1".into(),
        account_id: "000000000000".into(),
        request_id: "reinvent-s3".into(),
    })
    .await
}

async fn bytes(response: Response) -> Bytes {
    to_bytes(response.into_body(), 6 * 1024 * 1024)
        .await
        .unwrap()
}

fn xml_value(body: &[u8], name: &str) -> String {
    let body = std::str::from_utf8(body).unwrap();
    body.split_once(&format!("<{name}>"))
        .unwrap()
        .1
        .split_once(&format!("</{name}>"))
        .unwrap()
        .0
        .to_string()
}

async fn configure(h: &S3Handler, class: &str) {
    let xml = format!("<DefaultStorageClassConfiguration><DefaultStorageClass>{class}</DefaultStorageClass></DefaultStorageClassConfiguration>");
    assert_eq!(
        call(
            h,
            Method::PUT,
            "/reinvent?default-storage-class",
            xml.as_bytes(),
            &[]
        )
        .await
        .status(),
        200
    );
}

async fn initiate(h: &S3Handler, key: &str, headers: &[(&str, &str)]) -> String {
    let response = call(
        h,
        Method::POST,
        &format!("/reinvent/{key}?uploads"),
        b"",
        headers,
    )
    .await;
    assert_eq!(response.status(), 200);
    xml_value(&bytes(response).await, "UploadId")
}

async fn upload(h: &S3Handler, key: &str, id: &str, number: u16, body: &[u8]) -> String {
    let response = call(
        h,
        Method::PUT,
        &format!("/reinvent/{key}?uploadId={id}&partNumber={number}"),
        body,
        &[("x-amz-sdk-checksum-algorithm", "SHA256")],
    )
    .await;
    assert_eq!(response.status(), 200);
    response.headers()["etag"].to_str().unwrap().to_string()
}

async fn complete(h: &S3Handler, key: &str, id: &str, parts: &[(u16, &str)]) -> Response {
    let mut xml = "<CompleteMultipartUpload>".to_string();
    for (number, etag) in parts {
        xml.push_str(&format!(
            "<Part><PartNumber>{number}</PartNumber><ETag>{etag}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    call(
        h,
        Method::POST,
        &format!("/reinvent/{key}?uploadId={id}"),
        xml.as_bytes(),
        &[],
    )
    .await
}

fn get_uri(key: &str, id: &str, number: u16) -> String {
    format!("/reinvent/{key}?part&uploadId={id}&partNumber={number}")
}

#[tokio::test]
async fn bucket_default_applies_only_to_new_writes_and_explicit_headers_win() {
    let h = S3Handler::new();
    assert_eq!(
        call(&h, Method::PUT, "/reinvent", b"", &[]).await.status(),
        200
    );
    assert_eq!(
        xml_value(
            &bytes(call(&h, Method::GET, "/reinvent?default-storage-class", b"", &[]).await).await,
            "DefaultStorageClass"
        ),
        "STANDARD"
    );
    call(&h, Method::PUT, "/reinvent/old", b"old", &[]).await;
    configure(&h, "INTELLIGENT_TIERING").await;
    call(&h, Method::PUT, "/reinvent/new", b"new", &[]).await;
    call(
        &h,
        Method::PUT,
        "/reinvent/explicit",
        b"explicit",
        &[("x-amz-storage-class", "STANDARD_IA")],
    )
    .await;
    call(
        &h,
        Method::PUT,
        "/reinvent/copy",
        b"",
        &[("x-amz-copy-source", "/reinvent/old")],
    )
    .await;
    let upload_id = initiate(&h, "multi", &[]).await;
    configure(&h, "STANDARD").await;
    let etag = upload(&h, "multi", &upload_id, 1, b"body").await;
    assert_eq!(
        complete(&h, "multi", &upload_id, &[(1, &etag)])
            .await
            .status(),
        200
    );
    for (key, expected) in [
        ("old", Some("STANDARD")),
        ("new", Some("INTELLIGENT_TIERING")),
        ("explicit", Some("STANDARD_IA")),
        ("copy", Some("INTELLIGENT_TIERING")),
        ("multi", Some("INTELLIGENT_TIERING")),
    ] {
        let response = call(&h, Method::HEAD, &format!("/reinvent/{key}"), b"", &[]).await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get("x-amz-storage-class")
                .map(|v| v.to_str().unwrap()),
            expected,
            "{key}"
        );
    }
}

#[tokio::test]
async fn invalid_bucket_defaults_have_no_effect_and_delete_does_not_delete_bucket() {
    let h = S3Handler::new();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    configure(&h, "INTELLIGENT_TIERING").await;
    for xml in ["<DefaultStorageClassConfiguration/>", "<DefaultStorageClassConfiguration><DefaultStorageClass>GLACIER</DefaultStorageClass></DefaultStorageClassConfiguration>", "<DefaultStorageClassConfiguration><DefaultStorageClass>STANDARD</DefaultStorageClass><DefaultStorageClass>STANDARD</DefaultStorageClass></DefaultStorageClassConfiguration>"] {
        assert_eq!(call(&h, Method::PUT, "/reinvent?default-storage-class", xml.as_bytes(), &[]).await.status(), 400);
    }
    assert_eq!(
        call(
            &h,
            Method::DELETE,
            "/reinvent?default-storage-class",
            b"",
            &[]
        )
        .await
        .status(),
        405
    );
    assert_eq!(
        xml_value(
            &bytes(call(&h, Method::GET, "/reinvent?default-storage-class", b"", &[]).await).await,
            "DefaultStorageClass"
        ),
        "INTELLIGENT_TIERING"
    );
    assert_eq!(
        call(&h, Method::HEAD, "/reinvent", b"", &[]).await.status(),
        200
    );
}

#[tokio::test]
async fn get_part_reads_mutable_upload_then_immutable_completed_bytes_and_checksums() {
    let h = S3Handler::new();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    let id = initiate(&h, "multi", &[]).await;
    let uri = get_uri("multi", &id, 1);
    assert_eq!(call(&h, Method::GET, &uri, b"", &[]).await.status(), 404);
    upload(&h, "multi", &id, 1, b"first").await;
    let response = call(&h, Method::GET, &uri, b"", &[]).await;
    assert_eq!(
        response.headers()["x-amz-multipart-upload-status"],
        "IN_PROGRESS"
    );
    assert!(!response.headers().contains_key("x-amz-checksum-sha256"));
    assert_eq!(bytes(response).await, "first");
    let etag = upload(&h, "multi", &id, 1, b"replacement").await;
    for headers in [vec![("range", "bytes=2-5")], vec![("range", "bytes=-3")]] {
        let response = call(&h, Method::GET, &uri, b"", &headers).await;
        assert_eq!(response.status(), 206);
        let expected = if headers[0].1 == "bytes=-3" {
            "ent"
        } else {
            "plac"
        };
        assert_eq!(bytes(response).await, expected);
    }
    let checksum = call(
        &h,
        Method::GET,
        &uri,
        b"",
        &[("x-amz-checksum-mode", "ENABLED")],
    )
    .await
    .headers()["x-amz-checksum-sha256"]
        .clone();
    assert_eq!(
        complete(&h, "multi", &id, &[(1, &etag)]).await.status(),
        200
    );
    let response = call(
        &h,
        Method::GET,
        &uri,
        b"",
        &[("x-amz-checksum-mode", "ENABLED")],
    )
    .await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()["x-amz-multipart-upload-status"],
        "COMPLETED"
    );
    assert_eq!(response.headers()["etag"], etag);
    assert_eq!(response.headers()["x-amz-checksum-sha256"], checksum);
    assert_eq!(bytes(response).await, "replacement");
    assert_eq!(
        call(
            &h,
            Method::GET,
            &format!("/reinvent/multi?uploadId={id}"),
            b"",
            &[]
        )
        .await
        .status(),
        404
    );
    call(&h, Method::PUT, "/reinvent/multi", b"overwritten", &[]).await;
    assert_eq!(call(&h, Method::GET, &uri, b"", &[]).await.status(), 404);
}

#[tokio::test]
async fn get_part_bounds_abort_and_nonconsecutive_completion_are_explicit() {
    let h = S3Handler::new();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    let id = initiate(&h, "multi", &[]).await;
    let etag = upload(&h, "multi", &id, 2, b"part two").await;
    let uri = get_uri("multi", &id, 2);
    for range in ["bytes=99-", "bytes=0-0,2-2", "bytes=-0"] {
        assert_eq!(
            call(&h, Method::GET, &uri, b"", &[("range", range)])
                .await
                .status(),
            416
        );
    }
    assert_eq!(
        call(
            &h,
            Method::GET,
            &uri,
            b"",
            &[("x-amz-server-side-encryption", "AES256")]
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        call(&h, Method::GET, &get_uri("multi", &id, 0), b"", &[])
            .await
            .status(),
        400
    );
    assert_eq!(
        call(&h, Method::GET, &get_uri("other", &id, 2), b"", &[])
            .await
            .status(),
        404
    );
    assert_eq!(
        complete(&h, "multi", &id, &[(2, &etag)]).await.status(),
        200
    );
    assert_eq!(call(&h, Method::GET, &uri, b"", &[]).await.status(), 501);
    let id = initiate(&h, "aborted", &[]).await;
    upload(&h, "aborted", &id, 1, b"gone").await;
    assert_eq!(
        call(
            &h,
            Method::DELETE,
            &format!("/reinvent/aborted?uploadId={id}"),
            b"",
            &[]
        )
        .await
        .status(),
        204
    );
    assert_eq!(
        call(&h, Method::GET, &get_uri("aborted", &id, 1), b"", &[])
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn get_part_uses_part_offsets_and_retains_versioned_upload_identity() {
    let h = S3Handler::new();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    call(
        &h,
        Method::PUT,
        "/reinvent?versioning",
        b"<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
        &[],
    )
    .await;
    let id = initiate(&h, "multi", &[]).await;
    let first = upload(&h, "multi", &id, 1, &vec![b'a'; 5 * 1024 * 1024]).await;
    let second = upload(&h, "multi", &id, 2, b"final-part").await;
    let completed = complete(&h, "multi", &id, &[(1, &first), (2, &second)]).await;
    assert_eq!(completed.status(), 200);
    let version = completed.headers()["x-amz-version-id"].clone();
    call(&h, Method::PUT, "/reinvent/multi", b"latest", &[]).await;
    let response = call(
        &h,
        Method::GET,
        &get_uri("multi", &id, 2),
        b"",
        &[("range", "bytes=1-4")],
    )
    .await;
    assert_eq!(response.status(), 206);
    assert_eq!(response.headers()["x-amz-version-id"], version);
    assert_eq!(response.headers()["content-range"], "bytes 1-4/10");
    assert_eq!(bytes(response).await, "inal");
    call(
        &h,
        Method::DELETE,
        &format!("/reinvent/multi?versionId={}", version.to_str().unwrap()),
        b"",
        &[],
    )
    .await;
    assert_eq!(
        call(&h, Method::GET, &get_uri("multi", &id, 2), b"", &[])
            .await
            .status(),
        404
    );
}

#[tokio::test]
async fn get_part_rejects_completed_intelligent_tiering_but_reads_it_in_progress() {
    let h = S3Handler::new();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    configure(&h, "INTELLIGENT_TIERING").await;
    let id = initiate(&h, "multi", &[]).await;
    let etag = upload(&h, "multi", &id, 1, b"data").await;
    assert_eq!(
        call(&h, Method::GET, &get_uri("multi", &id, 1), b"", &[])
            .await
            .status(),
        200
    );
    assert_eq!(
        complete(&h, "multi", &id, &[(1, &etag)]).await.status(),
        200
    );
    let response = call(&h, Method::GET, &get_uri("multi", &id, 1), b"", &[]).await;
    assert_eq!(response.status(), 403);
    assert!(bytes(response)
        .await
        .windows(b"InvalidObjectState".len())
        .any(|v| v == b"InvalidObjectState"));
}

#[tokio::test]
async fn defaults_and_both_upload_states_survive_reopen_without_duplicate_part_bodies() {
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
    let h = super::tests::test_state_handler(Weak::new(), db.clone()).unwrap();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    configure(&h, "INTELLIGENT_TIERING").await;
    let pending = initiate(&h, "pending", &[("x-amz-storage-class", "STANDARD")]).await;
    upload(&h, "pending", &pending, 1, b"pending data").await;
    let completed = initiate(&h, "completed", &[("x-amz-storage-class", "STANDARD")]).await;
    let etag = upload(&h, "completed", &completed, 1, b"completed data").await;
    assert_eq!(
        complete(&h, "completed", &completed, &[(1, &etag)])
            .await
            .status(),
        200
    );
    drop(h);
    let h = super::tests::test_state_handler(Weak::new(), db).unwrap();
    assert_eq!(
        xml_value(
            &bytes(call(&h, Method::GET, "/reinvent?default-storage-class", b"", &[]).await).await,
            "DefaultStorageClass"
        ),
        "INTELLIGENT_TIERING"
    );
    for (key, id, expected, status) in [
        ("pending", pending, "pending data", "IN_PROGRESS"),
        ("completed", completed, "completed data", "COMPLETED"),
    ] {
        let response = call(&h, Method::GET, &get_uri(key, &id, 1), b"", &[]).await;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers()["x-amz-multipart-upload-status"], status);
        assert_eq!(bytes(response).await, expected);
    }
}

#[test]
fn multipart_notification_payloads_include_upload_identity_and_part_data() {
    use crate::notifications::{self, EventType, MultipartUploadEventData, ObjectEvent};
    let configuration = notifications::parse_configuration(br#"<NotificationConfiguration><QueueConfiguration><Id>parts</Id><Queue>arn:aws:sqs:us-east-1:000000000000:parts</Queue><Event>s3:MultipartUpload:*</Event></QueueConfiguration><EventBridgeConfiguration/></NotificationConfiguration>"#).unwrap();
    let event = ObjectEvent {
        bucket: "reinvent".into(),
        key: "key with space".into(),
        event_type: EventType::MultipartUploadPartUploaded,
        reason: "UploadPart",
        time: time::OffsetDateTime::now_utc(),
        size: Some(4),
        etag: Some("\"etag\"".into()),
        version_id: None,
        sequencer: "123".into(),
        configuration,
        multipart_upload: Some(MultipartUploadEventData {
            upload_id: "upload".into(),
            part_number: Some(2),
            part_size: Some(4),
            part_etag: Some("\"etag\"".into()),
        }),
    };
    let deliveries = notifications::delivery_requests(
        &event,
        "000000000000",
        "000000000000",
        "us-east-1",
        "request",
        "127.0.0.1",
    );
    assert_eq!(deliveries.len(), 2);
    let sqs: Value = serde_json::from_slice(&deliveries[0].body).unwrap();
    let payload: Value = serde_json::from_str(sqs["MessageBody"].as_str().unwrap()).unwrap();
    let record = &payload["Records"][0];
    assert_eq!(record["eventName"], "MultipartUpload:PartUploaded");
    assert_eq!(record["multipartUploadEventData"]["uploadId"], "upload");
    assert_eq!(record["multipartUploadEventData"]["partNumber"], 2);
    assert_eq!(record["multipartUploadEventData"]["partSize"], 4);
    assert_eq!(record["multipartUploadEventData"]["partETag"], "\"etag\"");
    let bridge: Value = serde_json::from_slice(&deliveries[1].body).unwrap();
    assert_eq!(
        bridge["Entries"][0]["DetailType"],
        "Object Multipart Upload Part Created"
    );
    let detail: Value =
        serde_json::from_str(bridge["Entries"][0]["Detail"].as_str().unwrap()).unwrap();
    assert_eq!(detail["multipart-upload-event-data"]["part-number"], 2);
}

struct PartDelivery {
    records: Arc<std::sync::Mutex<Vec<Value>>>,
    failing: Arc<AtomicBool>,
}

#[async_trait]
impl NativeHandler for PartDelivery {
    async fn handle(&self, request: ServiceRequest) -> Response {
        if self.failing.load(Ordering::Acquire) {
            return Response::builder()
                .status(500)
                .body(Body::from("{}"))
                .unwrap();
        }
        self.records
            .lock()
            .unwrap()
            .push(serde_json::from_slice(&request.body).unwrap());
        Response::builder()
            .status(200)
            .body(Body::from("{}"))
            .unwrap()
    }
}

#[tokio::test]
async fn part_uploaded_uses_internal_dispatch_and_durable_outbox_after_restart() {
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    let registry = ServiceRegistry::with_known_services();
    let records = Arc::new(std::sync::Mutex::new(Vec::new()));
    let failing = Arc::new(AtomicBool::new(true));
    registry.register_native(
        ServiceName::new("sqs"),
        ServiceMetadata::new(AwsProtocol::Json10, Some("AmazonSQS")),
        Arc::new(PartDelivery {
            records: records.clone(),
            failing: failing.clone(),
        }),
    );
    registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
        &registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: std::time::Duration::from_millis(10),
        },
        LegacyHealth::new(false),
        "us-east-1".into(),
        "000000000000".into(),
    )));
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let db = Arc::new(StateDb::open(root.path().join("state.sqlite3")).unwrap());
    let h = super::tests::test_state_handler(Arc::downgrade(&registry), db.clone()).unwrap();
    call(&h, Method::PUT, "/reinvent", b"", &[]).await;
    let configuration = br#"<NotificationConfiguration><QueueConfiguration><Id>parts</Id><Queue>arn:aws:sqs:us-east-1:000000000000:parts</Queue><Event>s3:MultipartUpload:PartUploaded</Event></QueueConfiguration></NotificationConfiguration>"#;
    assert_eq!(
        call(
            &h,
            Method::PUT,
            "/reinvent?notification",
            configuration,
            &[]
        )
        .await
        .status(),
        200
    );
    let id = initiate(&h, "multi", &[]).await;
    let uri = format!("/reinvent/multi?uploadId={id}&partNumber=1");
    assert_eq!(
        call(
            &h,
            Method::PUT,
            &uri,
            b"bad",
            &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")]
        )
        .await
        .status(),
        400
    );
    assert_eq!(
        db.connection()
            .unwrap()
            .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
    upload(&h, "multi", &id, 1, b"part-data").await;
    assert_eq!(
        db.connection()
            .unwrap()
            .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(h);
    failing.store(false, Ordering::Release);
    let h = super::tests::test_state_handler(Arc::downgrade(&registry), db.clone()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if db
                .connection()
                .unwrap()
                .query_row("SELECT count(*) FROM s3_notification_outbox", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
                == 0
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    {
        let calls = records.lock().unwrap();
        assert!(!calls.is_empty());
        for call in calls.iter() {
            let payload: Value =
                serde_json::from_str(call["MessageBody"].as_str().unwrap()).unwrap();
            assert_eq!(
                payload["Records"][0]["eventName"],
                "MultipartUpload:PartUploaded"
            );
            assert_eq!(
                payload["Records"][0]["multipartUploadEventData"]["uploadId"],
                id
            );
            assert_eq!(
                payload["Records"][0]["multipartUploadEventData"]["partNumber"],
                1
            );
        }
    }
    assert_eq!(
        bytes(call(&h, Method::GET, &get_uri("multi", &id, 1), b"", &[]).await).await,
        "part-data"
    );
}

#[test]
fn notification_filters_decode_entities_preserve_spaces_and_reject_unsafe_xml() {
    let xml = br#"<NotificationConfiguration><QueueConfiguration><Id>q</Id><Queue>arn:aws:sqs:us-east-1:000000000000:parts</Queue><Event>s3:MultipartUpload:PartUploaded</Event><Filter><S3Key><FilterRule><Name>prefix</Name><Value> incoming/&amp; &#x26;&#38; </Value></FilterRule></S3Key></Filter></QueueConfiguration></NotificationConfiguration>"#;
    let configuration = notifications::parse_configuration(xml).unwrap();
    assert_eq!(
        configuration.queues[0].filter_rules[0].value,
        " incoming/& && "
    );
    let serialized = format!(
        "<NotificationConfiguration>{}</NotificationConfiguration>",
        notifications::configuration_xml(&configuration)
    );
    assert_eq!(
        notifications::parse_configuration(serialized.as_bytes()).unwrap(),
        configuration
    );
    let invalid = std::str::from_utf8(xml)
        .unwrap()
        .replace("&amp;", "&unknown;");
    assert!(matches!(
        notifications::parse_configuration(invalid.as_bytes()),
        Err(S3Error::MalformedXML)
    ));
    let nested = format!("{}{}", "<a>".repeat(40), "</a>".repeat(40));
    assert!(matches!(
        notifications::parse_configuration(nested.as_bytes()),
        Err(S3Error::MalformedXML)
    ));
    assert!(notifications::parse_configuration(
        b"<NotificationConfiguration> \n </NotificationConfiguration>"
    )
    .unwrap()
    .is_empty());
    assert!(notifications::parse_configuration(b"<!DOCTYPE a [<!ENTITY x 'unsafe'>]><NotificationConfiguration>&x;</NotificationConfiguration>").is_err());
}
