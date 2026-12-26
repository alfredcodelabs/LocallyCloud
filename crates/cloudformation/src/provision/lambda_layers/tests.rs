use super::*;
use std::sync::Arc;

const OWNER: &str = "135791357913";
const REGION: &str = "us-east-1";
const PARTICIPANT: &str = "246802468024";
const OTHER: &str = "314159265358";
const BUCKET: &str = "layer-artifacts";

fn archive(content: &[u8]) -> Vec<u8> {
    use std::io::{Cursor, Write};
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    zip.start_file("layer.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    zip.write_all(content).unwrap();
    zip.finish().unwrap().into_inner()
}

async fn native(
    registry: &Arc<ServiceRegistry>,
    service: &str,
    method: Method,
    path: &str,
    body: impl Into<Bytes>,
) -> (u16, HeaderMap, Bytes) {
    let response = registry
        .native_handler(&ServiceName::new(service))
        .unwrap()
        .handle(ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: json_host(),
            body: body.into(),
            region: REGION.into(),
            account_id: OWNER.into(),
            request_id: "layer-cfn-test".into(),
        })
        .await;
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, headers, body)
}

async fn lambda(
    registry: &Arc<ServiceRegistry>,
    method: Method,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let (status, _, bytes) = native(registry, "lambda", method, path, body.to_string()).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn fixture() -> (Arc<ServiceRegistry>, Provisioner, String, Vec<u8>) {
    let registry = ServiceRegistry::with_known_services();
    locallycloud_lambda::register(&registry);
    locallycloud_s3::register(&registry);
    assert_eq!(
        native(
            &registry,
            "s3",
            Method::PUT,
            &format!("/{BUCKET}"),
            Bytes::new()
        )
        .await
        .0,
        200
    );
    assert_eq!(native(&registry, "s3", Method::PUT, &format!("/{BUCKET}?versioning"),
        "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>Enabled</Status></VersioningConfiguration>").await.0, 200);
    let original = archive(b"original");
    let (status, headers, _) = native(
        &registry,
        "s3",
        Method::PUT,
        &format!("/{BUCKET}/layers/shared.zip"),
        original.clone(),
    )
    .await;
    assert_eq!(status, 200);
    let version = headers
        .get("x-amz-version-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        native(
            &registry,
            "s3",
            Method::PUT,
            &format!("/{BUCKET}/layers/shared.zip"),
            archive(b"latest")
        )
        .await
        .0,
        200
    );
    let provisioner = Provisioner::new(Arc::downgrade(&registry), REGION.into(), OWNER.into());
    (registry, provisioner, version, original)
}

#[tokio::test]
async fn s3_deployment_package_rejects_oversized_response_before_publishing() {
    use locallycloud_core::handler::NativeHandler;
    use locallycloud_core::integration::lambda::MAX_S3_DEPLOYMENT_PACKAGE_BYTES;
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata};

    struct OversizedArtifact;

    #[async_trait::async_trait]
    impl NativeHandler for OversizedArtifact {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            assert_eq!(request.method, Method::GET);
            assert_eq!(request.uri.query(), Some("versionId=original"));
            http::Response::builder()
                .header(
                    http::header::CONTENT_LENGTH,
                    MAX_S3_DEPLOYMENT_PACKAGE_BYTES + 1,
                )
                .body(axum::body::Body::from(archive(b"valid zip")))
                .unwrap()
        }
    }

    let registry = ServiceRegistry::with_known_services();
    locallycloud_lambda::register(&registry);
    registry.register_native(
        ServiceName::new("s3"),
        ServiceMetadata::new(AwsProtocol::RestXml, None),
        Arc::new(OversizedArtifact),
    );
    let provisioner = Provisioner::new(Arc::downgrade(&registry), REGION.into(), OWNER.into());
    let props = json!({"LayerName":"shared", "Content":{
        "S3Bucket":BUCKET, "S3Key":"layers/shared.zip", "S3ObjectVersion":"original"
    }});
    assert!(matches!(
        provisioner.provision("Layer", "stack", LAYER, &props).await,
        Err(CfnError::ResourceFailed(message)) if message.contains("package download limit")
    ));
    let (status, _) = lambda(
        &registry,
        Method::GET,
        &version_path("shared", 1),
        Value::Null,
    )
    .await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn native_layers_use_versioned_artifacts_and_deferred_replacement() {
    use sha2::{Digest, Sha256};
    let (registry, p, artifact_version, original) = fixture().await;
    let props = json!({"LayerName":"shared", "Content":{"S3Bucket":BUCKET,
        "S3Key":"layers/shared.zip", "S3ObjectVersion":artifact_version},
        "CompatibleRuntimes":["python3.12"], "CompatibleArchitectures":["x86_64"], "Description":"original", "LicenseInfo":"MIT"});
    let first = p.provision("Layer", "stack", LAYER, &props).await.unwrap();
    assert_eq!(first.attributes["LayerVersionArn"], first.ref_value);
    let original_path = version_path("shared", 1);
    let (status, body) = lambda(&registry, Method::GET, &original_path, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(
        body["Content"]["CodeSha256"],
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(original))
    );
    assert_eq!(body["Description"], "original");
    assert_eq!(body["LicenseInfo"], "MIT");
    let mut changed = props.clone();
    changed["LicenseInfo"] = json!("Apache-2.0");
    let second = p
        .update(
            "Layer",
            LAYER,
            &first,
            &props,
            &changed,
            Replacement::Update(ResourcePolicy::Retain),
        )
        .await
        .unwrap();
    assert_ne!(first.ref_value, second.ref_value);
    assert!(second.ref_value.ends_with(":2"));
    let (status, body) = lambda(
        &registry,
        Method::GET,
        &version_path("shared", 2),
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["LicenseInfo"], "Apache-2.0");
    assert_eq!(
        lambda(&registry, Method::GET, &original_path, Value::Null)
            .await
            .1["LicenseInfo"],
        "MIT"
    );
    assert_eq!(
        lambda(&registry, Method::GET, &original_path, Value::Null)
            .await
            .0,
        200
    );
    let mut missing = changed.clone();
    missing["Content"]["S3Key"] = json!("missing.zip");
    assert!(p
        .update(
            "Layer",
            LAYER,
            &second,
            &changed,
            &missing,
            Replacement::Update(ResourcePolicy::Delete)
        )
        .await
        .is_err());
    assert_eq!(
        lambda(
            &registry,
            Method::GET,
            &version_path("shared", 2),
            Value::Null
        )
        .await
        .0,
        200
    );
    let permission = json!({"LayerVersionArn":first.ref_value,"Action":"lambda:GetLayerVersion","Principal":PARTICIPANT});
    let grant = p
        .provision("Grant", "stack", PERMISSION, &permission)
        .await
        .unwrap();
    assert!(grant
        .ref_value
        .starts_with(&format!("{}#cfn-", first.ref_value)));
    assert!(grant.attributes.is_empty());
    assert_eq!(
        lambda(
            &registry,
            Method::POST,
            &format!("{original_path}/policy"),
            json!({"StatementId":"manual", "Action":"lambda:GetLayerVersion", "Principal":OTHER})
        )
        .await
        .0,
        201
    );
    let mut changed_permission = permission.clone();
    changed_permission["Principal"] = json!(OTHER);
    let next_grant = p
        .update(
            "Grant",
            PERMISSION,
            &grant,
            &permission,
            &changed_permission,
            Replacement::Update(ResourcePolicy::Delete),
        )
        .await
        .unwrap();
    assert_ne!(next_grant.ref_value, grant.ref_value);
    let (_, policy) = lambda(
        &registry,
        Method::GET,
        &format!("{original_path}/policy"),
        Value::Null,
    )
    .await;
    let statements: Value = serde_json::from_str(policy["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(statements["Statement"].as_array().unwrap().len(), 3);
    let restored = p
        .update(
            "Grant",
            PERMISSION,
            &grant,
            &changed_permission,
            &permission,
            Replacement::Rollback,
        )
        .await
        .unwrap();
    assert_eq!(restored.ref_value, grant.ref_value);
    p.deprovision(PERMISSION, &next_grant.ref_value, &changed_permission)
        .await
        .unwrap();
    p.deprovision(PERMISSION, &grant.ref_value, &permission)
        .await
        .unwrap();
    p.deprovision(PERMISSION, &grant.ref_value, &permission)
        .await
        .unwrap();
    let (_, policy) = lambda(
        &registry,
        Method::GET,
        &format!("{original_path}/policy"),
        Value::Null,
    )
    .await;
    let statements: Value = serde_json::from_str(policy["Policy"].as_str().unwrap()).unwrap();
    assert_eq!(statements["Statement"].as_array().unwrap().len(), 1);
    assert_eq!(statements["Statement"][0]["Sid"], "manual");
    p.deprovision(LAYER, &second.ref_value, &changed)
        .await
        .unwrap();
    p.deprovision(LAYER, &second.ref_value, &changed)
        .await
        .unwrap();
    assert_eq!(
        lambda(&registry, Method::GET, &original_path, Value::Null)
            .await
            .0,
        200
    );
    p.deprovision(LAYER, &first.ref_value, &props)
        .await
        .unwrap();
    assert_eq!(
        lambda(&registry, Method::GET, &original_path, Value::Null)
            .await
            .0,
        404
    );
}

#[tokio::test]
async fn properties_are_validated_before_native_layer_mutation() {
    let (registry, p, _, _) = fixture().await;
    let good = json!({"LayerName":"invalid-control", "Content":{"S3Bucket":BUCKET,"S3Key":"layers/shared.zip"}});
    for (field, value) in [
        ("CompatibleRuntimes", json!([true])),
        ("CompatibleArchitectures", json!(["unsupported"])),
        ("LicenseInfo", json!("x".repeat(LICENSE_INFO_MAX_CHARS + 1))),
        ("LicenseInfo", json!(123)),
        ("Description", json!("x".repeat(DESCRIPTION_MAX + 1))),
        ("Unexpected", json!(true)),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        assert!(
            p.provision("Bad", "stack", LAYER, &bad).await.is_err(),
            "{field}"
        );
    }
    assert_eq!(
        lambda(
            &registry,
            Method::GET,
            &version_path("invalid-control", 1),
            Value::Null
        )
        .await
        .0,
        404
    );
    let raw = json!({"LayerVersionArn":{"Ref":"Layer"}, "Principal":"*", "OrganizationId":{"Ref":"Org"}, "Action":"lambda:GetLayerVersion"});
    validate_lambda_layer_properties("Permission", PERMISSION, &raw).unwrap();
    let raw_license = json!({"Content":{"S3Bucket":BUCKET,"S3Key":"layers/shared.zip"},"LicenseInfo":{"Ref":"License"}});
    validate_lambda_layer_properties("Layer", LAYER, &raw_license).unwrap();
    let mut invalid_before_s3 = good.clone();
    invalid_before_s3["Content"]["S3Key"] = json!("missing.zip");
    invalid_before_s3["LicenseInfo"] = json!("x".repeat(LICENSE_INFO_MAX_CHARS + 1));
    assert!(matches!(
        p.provision("Bad", "stack", LAYER, &invalid_before_s3).await,
        Err(CfnError::Validation(_))
    ));
    let mut boundary = good;
    boundary["LayerName"] = json!("license-boundary");
    let license = "é".repeat(LICENSE_INFO_MAX_CHARS);
    boundary["LicenseInfo"] = json!(license);
    p.provision("Boundary", "stack", LAYER, &boundary)
        .await
        .unwrap();
    let (status, body) = lambda(
        &registry,
        Method::GET,
        &version_path("license-boundary", 1),
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["LicenseInfo"], license);
}
