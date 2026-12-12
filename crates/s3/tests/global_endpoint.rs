//! Legacy path-style routing and bucket-region discovery contracts:
//! https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html#VirtualHostingBackwardsCompatibility
//! https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html
use locallycloud::server::LocallyCloudServer;
use locallycloud_core::{config::LocallyCloudConfig, registry::ServiceRegistry};
use std::time::Duration;

struct Fixture {
    endpoint: String,
    client: reqwest::Client,
    task: tokio::task::JoinHandle<Result<(), locallycloud::server::ServerError>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn new() -> Self {
        Self::with_strict(false).await
    }
    async fn with_strict(strict: bool) -> Self {
        let registry = ServiceRegistry::with_known_services();
        if strict {
            let config = locallycloud_iam_sts::IamConfig::from_lookup(|key| {
                (key == "LOCALLYCLOUD_IAM_ENFORCEMENT").then(|| "strict".into())
            })
            .unwrap();
            let credentials =
                locallycloud_iam_sts::IamCredentials::from_lookup("000000000000", config, |name| {
                    match name {
                        "LOCALLYCLOUD_BOOTSTRAP_ACCESS_KEY_ID" => {
                            Some("AKIAABCDEFGHIJKLMNOP".into())
                        }
                        "LOCALLYCLOUD_BOOTSTRAP_SECRET_ACCESS_KEY" => {
                            Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into())
                        }
                        _ => None,
                    }
                })
                .unwrap();
            locallycloud_iam_sts::service::register_with_account_and_inputs(
                &registry,
                "000000000000",
                config,
                credentials,
            )
            .unwrap();
        } else {
            locallycloud_iam_sts::register(&registry);
        }
        locallycloud_s3::service::register(&registry);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let config = LocallyCloudConfig::resolve(&|name| match name {
            "LOCALLYCLOUD_ALLOW_HTTP" => Some("true".into()),
            "LOCALLYCLOUD_UI" => Some("off".into()),
            "LOCALLYCLOUD_LEGACY_BACKEND_URL" => Some("http://127.0.0.1:1".into()),
            _ => None,
        })
        .unwrap();
        let (ready, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(LocallyCloudServer::new(config, registry).run_on_listener(
            listener,
            std::future::pending(),
            move || {
                let _ = ready.send(());
            },
        ));
        tokio::time::timeout(Duration::from_secs(10), started)
            .await
            .unwrap()
            .unwrap();
        Self {
            endpoint,
            task,
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        }
    }
    fn request(&self, method: reqwest::Method, host: &str, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}{path}", self.endpoint))
            .header("host", host)
            .header(
                "authorization",
                "AWS4-HMAC-SHA256 Credential=test/20261212/us-east-1/s3/aws4_request",
            )
    }
    fn signed(
        &self,
        method: reqwest::Method,
        host: &str,
        path: &str,
        body: &str,
        region_set: Option<&str>,
        control: bool,
    ) -> reqwest::RequestBuilder {
        use aws_credential_types::Credentials;
        use aws_sigv4::{
            http_request::{sign, SignableBody, SignableRequest, SigningSettings},
            sign::v4a,
        };
        let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let uri: http::Uri = format!("http://{host}{path}").parse().unwrap();
        let mut headers = http::HeaderMap::new();
        headers.insert("host", host.parse().unwrap());
        if control {
            headers.insert("x-amz-account-id", "000000000000".parse().unwrap());
        }
        if let Some(region_set) = region_set {
            let identity =
                Credentials::new("AKIAABCDEFGHIJKLMNOP", secret, None, None, "test").into();
            let params = v4a::SigningParams::builder()
                .identity(&identity)
                .region_set(region_set)
                .name("s3")
                .time(std::time::SystemTime::now())
                .settings(SigningSettings::default())
                .build()
                .unwrap()
                .into();
            let signable = SignableRequest::new(
                method.as_str(),
                uri.to_string(),
                headers
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.to_str().unwrap())),
                SignableBody::Bytes(body.as_bytes()),
            )
            .unwrap();
            let (instructions, _) = sign(signable, &params).unwrap().into_parts();
            let mut request = http::Request::builder()
                .method(method.clone())
                .uri(uri.clone())
                .body(())
                .unwrap();
            *request.headers_mut() = headers;
            instructions.apply_to_request_http1x(&mut request);
            headers = request.into_parts().0.headers;
        } else {
            locallycloud_core::integration::sigv4::sign(
                &method,
                &uri,
                &mut headers,
                body.as_bytes(),
                "us-east-1",
                "s3",
                "AKIAABCDEFGHIJKLMNOP",
                &locallycloud_core::integration::authorization::SigningCredentials {
                    secret_access_key: secret.into(),
                    session_token: None,
                },
            )
            .unwrap();
        }
        self.client
            .request(method, format!("{}{path}", self.endpoint))
            .headers(headers)
            .body(body.to_owned())
    }

    async fn west_bucket(&self) {
        let response = self.request(reqwest::Method::PUT, "localhost", "/west-bucket")
            .body("<CreateBucketConfiguration><LocationConstraint>us-west-2</LocationConstraint></CreateBucketConfiguration>")
            .send().await.unwrap();
        assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    }

    fn control(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.request(method, "localhost", path)
            .header("x-amz-account-id", "000000000000")
    }
}

#[tokio::test]
async fn global_path_style_redirects_without_creating_an_object() {
    let f = Fixture::new().await;
    f.west_bucket().await;
    let response = f
        .request(
            reqwest::Method::PUT,
            "s3.amazonaws.com",
            "/west-bucket/rejected",
        )
        .body("must-not-exist")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 301);
    assert_eq!(response.headers()["x-amz-bucket-region"], "us-west-2");
    let body = response.text().await.unwrap();
    assert!(body.contains("<Code>PermanentRedirect</Code>"));
    assert!(body.contains("<Endpoint>s3.us-west-2.amazonaws.com</Endpoint>"));
    assert_eq!(
        f.request(reqwest::Method::GET, "localhost", "/west-bucket/rejected")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        f.request(
            reqwest::Method::PUT,
            "s3.us-west-2.amazonaws.com",
            "/west-bucket/accepted"
        )
        .body("accepted")
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        f.request(
            reqwest::Method::GET,
            "west-bucket.s3.amazonaws.com",
            "/accepted"
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
        "accepted"
    );
}

#[tokio::test]
async fn bucket_head_reports_its_region_and_has_no_error_body() {
    let f = Fixture::new().await;
    f.west_bucket().await;
    let response = f
        .request(reqwest::Method::HEAD, "localhost", "/west-bucket")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get("x-amz-bucket-region")
            .and_then(|v| v.to_str().ok()),
        Some("us-west-2")
    );
    let response = f
        .request(reqwest::Method::HEAD, "s3.amazonaws.com", "/west-bucket")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 301);
    assert_eq!(response.headers()["x-amz-bucket-region"], "us-west-2");
    assert!(response.bytes().await.unwrap().is_empty());
}

fn field(body: &str, name: &str) -> String {
    body.split_once(&format!("<{name}>"))
        .and_then(|(_, value)| value.split_once(&format!("</{name}>")))
        .map(|(value, _)| value.into())
        .unwrap_or_else(|| panic!("Missing {name}: {body}"))
}

#[tokio::test]
async fn mrap_control_has_real_members_idempotency_route_atomicity_and_failure_status() {
    let f = Fixture::new().await;
    f.west_bucket().await;
    assert_eq!(
        f.request(reqwest::Method::PUT, "localhost", "/east-bucket")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let create = "<CreateMultiRegionAccessPointRequest><ClientToken>create-geo</ClientToken><Details><Name>geo-test</Name><Regions><Region><Bucket>east-bucket</Bucket></Region><Region><Bucket>west-bucket</Bucket></Region></Regions></Details></CreateMultiRegionAccessPointRequest>";
    let create_path = "/v20180820/async-requests/mrap/create";
    let response = f
        .control(reqwest::Method::POST, create_path)
        .body(create)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let token = field(&response.text().await.unwrap(), "RequestTokenARN");
    let repeated = f
        .control(reqwest::Method::POST, create_path)
        .body(create)
        .send()
        .await
        .unwrap();
    assert_eq!(
        field(&repeated.text().await.unwrap(), "RequestTokenARN"),
        token
    );
    let reordered = create
        .replace("<Name>geo-test</Name>", "")
        .replace("</Details>", "<Name>geo-test</Name></Details>");
    let equivalent = f
        .control(reqwest::Method::POST, create_path)
        .body(reordered)
        .send()
        .await
        .unwrap();
    assert_eq!(equivalent.status(), 200);
    assert_eq!(
        field(&equivalent.text().await.unwrap(), "RequestTokenARN"),
        token
    );
    let conflict = f
        .control(reqwest::Method::POST, create_path)
        .body(create.replace("geo-test", "other-name"))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict.status(), 409);
    assert!(conflict
        .text()
        .await
        .unwrap()
        .contains("<Code>ClientTokenConflict</Code>"));
    let operation = f
        .control(
            reqwest::Method::GET,
            &format!("/v20180820/async-requests/mrap/{token}"),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        field(&operation.text().await.unwrap(), "RequestStatus"),
        "SUCCEEDED"
    );
    let point_path = "/v20180820/mrap/instances/geo-test";
    let point = f
        .control(reqwest::Method::GET, point_path)
        .send()
        .await
        .unwrap();
    assert_eq!(point.status(), 200);
    let point = point.text().await.unwrap();
    assert!(point.contains("<Region>us-west-2</Region>"));
    assert!(point.contains("<Region>us-east-1</Region>"));
    let alias = field(&point, "Alias");
    assert!(alias.ends_with(".mrap"));
    let routes_path =
        format!("/v20180820/mrap/instances/arn:aws:s3::000000000000:accesspoint/{alias}/routes");
    let data_host = format!("{alias}.accesspoint.s3-global.amazonaws.com");
    // This fixture runs permissive IAM. Cryptographic interoperability is independently
    // exercised by core's upstream AWS signer tests.
    let data = |method: reqwest::Method, key: &str, regions: &str| {
        f.client
            .request(method, format!("{}/{key}", f.endpoint))
            .header("host", &data_host)
            .header(
                "authorization",
                "AWS4-ECDSA-P256-SHA256 Credential=test/20261212/s3/aws4_request",
            )
            .header("x-amz-region-set", regions)
    };
    assert_eq!(
        data(reqwest::Method::PUT, "east-object", "*")
            .body("east-data")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        f.request(
            reqwest::Method::GET,
            "localhost",
            "/east-bucket/east-object"
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
        "east-data"
    );
    assert_eq!(
        f.request(
            reqwest::Method::GET,
            "localhost",
            "/west-bucket/east-object"
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    assert_eq!(
        data(reqwest::Method::PUT, "forbidden", "eu-west-1")
            .body("forbidden")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        f.request(reqwest::Method::HEAD, "localhost", "/east-bucket/forbidden")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        f.request(reqwest::Method::DELETE, "localhost", "/east-bucket")
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    let routes = "<SubmitMultiRegionAccessPointRoutesRequest><RouteUpdates><Route><Region>us-east-1</Region><TrafficDialPercentage>0</TrafficDialPercentage></Route></RouteUpdates></SubmitMultiRegionAccessPointRoutesRequest>";
    assert_eq!(
        f.control(reqwest::Method::PATCH, &routes_path)
            .body(routes)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        data(reqwest::Method::PUT, "west-object", "*")
            .body("west-data")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        f.request(
            reqwest::Method::GET,
            "localhost",
            "/west-bucket/west-object"
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
        "west-data"
    );
    assert_eq!(
        data(reqwest::Method::GET, "east-object", "*")
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let before = f
        .control(reqwest::Method::GET, &routes_path)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(before
        .contains("<Region>us-east-1</Region><TrafficDialPercentage>0</TrafficDialPercentage>"));
    assert_eq!(
        f.control(reqwest::Method::PATCH, &routes_path)
            .body(routes.replace("us-east-1", "us-west-2"))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    assert_eq!(
        f.control(reqwest::Method::GET, &routes_path)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        before
    );
    let missing = create
        .replace("create-geo", "missing-token")
        .replace("geo-test", "missing-test")
        .replace("west-bucket", "absent-bucket");
    let response = f
        .control(reqwest::Method::POST, create_path)
        .body(missing)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let missing_token = field(&response.text().await.unwrap(), "RequestTokenARN");
    let status = f
        .control(
            reqwest::Method::GET,
            &format!("/v20180820/async-requests/mrap/{missing_token}"),
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(status.contains("<RequestStatus>FAILED</RequestStatus>"));
    assert!(status.contains("<Code>NoSuchBucket</Code>"));
    assert_eq!(
        f.control(
            reqwest::Method::GET,
            "/v20180820/mrap/instances/missing-test"
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    assert_eq!(
        f.request(reqwest::Method::GET, "localhost", point_path)
            .header("x-amz-account-id", "111111111111")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let delete = "<DeleteMultiRegionAccessPointRequest><ClientToken>delete-geo</ClientToken><Details><Name>geo-test</Name></Details></DeleteMultiRegionAccessPointRequest>";
    assert_eq!(
        f.control(
            reqwest::Method::POST,
            "/v20180820/async-requests/mrap/delete"
        )
        .body(delete)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        f.control(reqwest::Method::GET, point_path)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        f.request(reqwest::Method::HEAD, "localhost", "/west-bucket")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[tokio::test]
async fn strict_mrap_accepts_upstream_signatures_and_enforces_both_policies_before_effects() {
    let f = Fixture::with_strict(true).await;
    assert_eq!(
        f.signed(
            reqwest::Method::PUT,
            "localhost",
            "/strict-member",
            "",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let create="<CreateMultiRegionAccessPointRequest><ClientToken>strict-create</ClientToken><Details><Name>strict-point</Name><Regions><Region><Bucket>strict-member</Bucket></Region></Regions></Details></CreateMultiRegionAccessPointRequest>";
    let response = f
        .signed(
            reqwest::Method::POST,
            "localhost",
            "/v20180820/async-requests/mrap/create",
            create,
            None,
            true,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{}", response.text().await.unwrap());
    let point = f
        .signed(
            reqwest::Method::GET,
            "localhost",
            "/v20180820/mrap/instances/strict-point",
            "",
            None,
            true,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(point.status(), 200);
    let point = point.text().await.unwrap();
    let alias = point
        .split("<Alias>")
        .nth(1)
        .unwrap()
        .split("</Alias>")
        .next()
        .unwrap();
    let host = format!("{alias}.accesspoint.s3-global.amazonaws.com");
    assert_eq!(
        f.signed(
            reqwest::Method::PUT,
            &host,
            "/allowed",
            "payload",
            Some("*"),
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    assert_eq!(
        f.signed(
            reqwest::Method::GET,
            "localhost",
            "/strict-member/allowed",
            "",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap(),
        "payload"
    );
    let response = f
        .signed(
            reqwest::Method::PUT,
            &host,
            "/wrong-region",
            "no",
            Some("us-west-2"),
            false,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        f.signed(
            reqwest::Method::HEAD,
            "localhost",
            "/strict-member/wrong-region",
            "",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    let mut tampered = f
        .signed(
            reqwest::Method::PUT,
            &host,
            "/tampered",
            "original",
            Some("*"),
            false,
        )
        .build()
        .unwrap();
    *tampered.body_mut() = Some("changed".into());
    assert_eq!(f.client.execute(tampered).await.unwrap().status(), 403);
    assert_eq!(
        f.signed(
            reqwest::Method::HEAD,
            "localhost",
            "/strict-member/tampered",
            "",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    let arn = format!("arn:aws:s3::000000000000:accesspoint/{alias}/object/*");
    let deny=serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:PutObject","Resource":arn}]}).to_string();
    let escaped = deny
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let policy=format!("<PutMultiRegionAccessPointPolicyRequest><ClientToken>strict-deny</ClientToken><Details><Name>strict-point</Name><Policy>{escaped}</Policy></Details></PutMultiRegionAccessPointPolicyRequest>");
    let response = f
        .signed(
            reqwest::Method::POST,
            "localhost",
            "/v20180820/async-requests/mrap/put-policy",
            &policy,
            None,
            true,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        f.signed(
            reqwest::Method::PUT,
            &host,
            "/denied",
            "no",
            Some("*"),
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        403
    );
    assert_eq!(
        f.signed(
            reqwest::Method::HEAD,
            "localhost",
            "/strict-member/denied",
            "",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        404
    );
    // An MRAP policy applies to the access point, not direct bucket access.
    assert_eq!(
        f.signed(
            reqwest::Method::PUT,
            "localhost",
            "/strict-member/direct",
            "yes",
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let bucket_deny=serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::strict-member/*"}]}).to_string();
    assert_eq!(
        f.signed(
            reqwest::Method::PUT,
            "localhost",
            "/strict-member?policy",
            &bucket_deny,
            None,
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        204
    );
    assert_eq!(
        f.signed(
            reqwest::Method::GET,
            &host,
            "/allowed",
            "",
            Some("*"),
            false
        )
        .send()
        .await
        .unwrap()
        .status(),
        403
    );
}

#[tokio::test]
async fn unsupported_public_policy_shape_preserves_policy_and_does_not_reserve_client_token() {
    let f = Fixture::new().await;
    assert_eq!(
        f.request(reqwest::Method::PUT, "localhost", "/policy-member")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let create="<CreateMultiRegionAccessPointRequest><ClientToken>policy-create</ClientToken><Details><Name>policy-point</Name><PublicAccessBlock><BlockPublicAcls>false</BlockPublicAcls><IgnorePublicAcls>false</IgnorePublicAcls><BlockPublicPolicy>false</BlockPublicPolicy><RestrictPublicBuckets>false</RestrictPublicBuckets></PublicAccessBlock><Regions><Region><Bucket>policy-member</Bucket></Region></Regions></Details></CreateMultiRegionAccessPointRequest>";
    assert_eq!(
        f.control(
            reqwest::Method::POST,
            "/v20180820/async-requests/mrap/create"
        )
        .body(create)
        .send()
        .await
        .unwrap()
        .status(),
        200
    );
    let report = f
        .control(
            reqwest::Method::GET,
            "/v20180820/mrap/instances/policy-point",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let alias = report
        .split("<Alias>")
        .nth(1)
        .unwrap()
        .split("</Alias>")
        .next()
        .unwrap();
    let policy = serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":format!("arn:aws:s3::000000000000:accesspoint/{alias}/object/*")} ]});
    let put = |token: &str, policy: &serde_json::Value| {
        f.control(reqwest::Method::POST,"/v20180820/async-requests/mrap/put-policy").body(format!("<PutMultiRegionAccessPointPolicyRequest><ClientToken>{token}</ClientToken><Details><Name>policy-point</Name><Policy>{}</Policy></Details></PutMultiRegionAccessPointPolicyRequest>",policy.to_string().replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;")))
    };
    assert_eq!(
        put("public-policy", &policy).send().await.unwrap().status(),
        200
    );
    let status = f
        .control(
            reqwest::Method::GET,
            "/v20180820/mrap/instances/policy-point/policystatus",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(status.contains("<IsPublic>true</IsPublic>"));
    let before = f
        .control(
            reqwest::Method::GET,
            "/v20180820/mrap/instances/policy-point/policy",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let mut conditional = policy.clone();
    conditional["Statement"][0]["Condition"] = serde_json::json!({"StringEquals":{"aws:PrincipalArn":"arn:aws:iam::000000000000:user/application"}});
    assert_eq!(
        put("unsupported-policy", &conditional)
            .send()
            .await
            .unwrap()
            .status(),
        501
    );
    let after = f
        .control(
            reqwest::Method::GET,
            "/v20180820/mrap/instances/policy-point/policy",
        )
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(
        put("unsupported-policy", &policy)
            .send()
            .await
            .unwrap()
            .status(),
        200,
        "A rejected request must not reserve its idempotency token"
    );
}
