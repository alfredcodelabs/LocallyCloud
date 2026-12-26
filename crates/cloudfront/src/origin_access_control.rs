//! CloudFront OriginAccessControl REST/XML control plane.

use super::{error, escape, only_children, parse_xml_with_text, xml_response};
use super::{CloudFrontHandler, Config, Method, Response, ServiceRequest, State, Uuid, NS};

const COLLECTION: &str = "/2020-05-31/origin-access-control";
const ACCOUNT_QUOTA: usize = 100;
const MAX_LIST_ITEMS: usize = 200;
const MAX_NAME_CHARS: usize = 64;
const MAX_DESCRIPTION_CHARS: usize = 256;

#[derive(serde::Deserialize, serde::Serialize)]
pub(super) struct OriginAccessControl {
    config: AccessConfig,
    etag: String,
}

#[derive(serde::Deserialize, serde::Serialize)]
struct AccessConfig {
    name: String,
    description: String,
    origin_type: String,
    signing_behavior: String,
    signing_protocol: String,
}

impl AccessConfig {
    fn supports_private_s3(&self) -> bool {
        self.origin_type == "s3"
            && self.signing_behavior == "always"
            && self.signing_protocol == "sigv4"
    }

    fn parse(body: &[u8]) -> Result<Self, &'static str> {
        let root = parse_xml_with_text(body, false)?;
        if root.name != "OriginAccessControlConfig" {
            return Err("InvalidArgument");
        }
        only_children(
            &root,
            &[
                "Name",
                "Description",
                "OriginAccessControlOriginType",
                "SigningBehavior",
                "SigningProtocol",
            ],
        )?;
        let mut fields = std::collections::BTreeMap::new();
        for child in &root.children {
            if !child.children.is_empty()
                || fields
                    .insert(child.name.as_str(), child.text.as_str())
                    .is_some()
            {
                return Err("InvalidArgument");
            }
        }
        let name = root.value("Name")?;
        let description = fields.get("Description").copied().unwrap_or_default();
        let origin_type = root.value("OriginAccessControlOriginType")?;
        let signing_behavior = root.value("SigningBehavior")?;
        let signing_protocol = root.value("SigningProtocol")?;
        if name.trim().is_empty()
            || name.chars().count() > MAX_NAME_CHARS
            || description.chars().count() > MAX_DESCRIPTION_CHARS
            || !matches!(
                origin_type,
                "s3" | "mediastore" | "mediapackagev2" | "lambda"
            )
            || !matches!(signing_behavior, "always" | "never" | "no-override")
            || !matches!(signing_protocol, "sigv4" | "sigv4a")
        {
            return Err("InvalidArgument");
        }
        Ok(Self {
            name: name.into(),
            description: description.into(),
            origin_type: origin_type.into(),
            signing_behavior: signing_behavior.into(),
            signing_protocol: signing_protocol.into(),
        })
    }

    fn fields_xml(&self) -> String {
        format!(
            "<Description>{}</Description><Name>{}</Name><OriginAccessControlOriginType>{}</OriginAccessControlOriginType><SigningBehavior>{}</SigningBehavior><SigningProtocol>{}</SigningProtocol>",
            escape(&self.description), escape(&self.name), self.origin_type, self.signing_behavior, self.signing_protocol
        )
    }

    fn xml(&self) -> String {
        format!(
            "<OriginAccessControlConfig xmlns=\"{NS}\">{}</OriginAccessControlConfig>",
            self.fields_xml()
        )
    }
}

impl OriginAccessControl {
    fn response(&self, id: &str, location: Option<&str>) -> Response {
        let xml = format!(
            "<OriginAccessControl xmlns=\"{NS}\"><Id>{id}</Id>{}</OriginAccessControl>",
            self.config.xml()
        );
        xml_response(
            if location.is_some() { 201 } else { 200 },
            &xml,
            Some(&self.etag),
            location,
            None,
        )
    }
}

impl State {
    pub(super) fn accepts_origin_access_control(&self, account: &str, config: &Config) -> bool {
        config.origin_access_control_id.as_ref().is_none_or(|id| {
            self.origin_access_controls
                .get(account)
                .and_then(|controls| controls.get(id))
                .is_some_and(|control| control.config.supports_private_s3())
        })
    }

    fn uses_origin_access_control(&self, account: &str, id: &str) -> bool {
        self.distributions.values().any(|distribution| {
            distribution.account == account
                && distribution.config.origin_access_control_id.as_deref() == Some(id)
        })
    }
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Create,
    List,
    Get(&'a str),
    GetConfig(&'a str),
    Update(&'a str),
    Delete(&'a str),
}

impl Operation<'_> {
    fn action(self) -> &'static str {
        match self {
            Self::Create => "cloudfront:CreateOriginAccessControl",
            Self::List => "cloudfront:ListOriginAccessControls",
            Self::Get(_) => "cloudfront:GetOriginAccessControl",
            Self::GetConfig(_) => "cloudfront:GetOriginAccessControlConfig",
            Self::Update(_) => "cloudfront:UpdateOriginAccessControl",
            Self::Delete(_) => "cloudfront:DeleteOriginAccessControl",
        }
    }

    fn resource(self, account: &str) -> String {
        match self {
            Self::Create | Self::List => "*".into(),
            Self::Get(id) | Self::GetConfig(id) | Self::Update(id) | Self::Delete(id) => {
                format!("arn:aws:cloudfront::{account}:origin-access-control/{id}")
            }
        }
    }
}

impl CloudFrontHandler {
    pub(super) fn origin_access_control(
        &self,
        request: &ServiceRequest,
        path: &str,
    ) -> Option<Response> {
        let resource = path.strip_prefix(COLLECTION)?;
        let operation = match (resource, &request.method) {
            ("", &Method::POST) => Operation::Create,
            ("", &Method::GET) => Operation::List,
            ("", _) => return Some(error("InvalidArgument", 400)),
            _ => {
                let suffix = resource.strip_prefix('/')?;
                match (suffix.split_once('/'), &request.method) {
                    (Some((id, "config")), &Method::GET) => Operation::GetConfig(id),
                    (Some((id, "config")), &Method::PUT) => Operation::Update(id),
                    (None, &Method::GET) => Operation::Get(suffix),
                    (None, &Method::DELETE) => Operation::Delete(suffix),
                    _ => return Some(error("NoSuchOriginAccessControl", 404)),
                }
            }
        };
        if !self.authorize_control_plane(
            request,
            operation.action(),
            operation.resource(&request.account_id),
        ) {
            return Some(error("AccessDenied", 403));
        }
        Some(match operation {
            Operation::Create => self.create_origin_access_control(request),
            Operation::List => self.list_origin_access_controls(request),
            Operation::Get(id) => self.get_origin_access_control(request, id, false),
            Operation::GetConfig(id) => self.get_origin_access_control(request, id, true),
            Operation::Update(id) => self.update_origin_access_control(request, id),
            Operation::Delete(id) => self.delete_origin_access_control(request, id),
        })
    }

    fn create_origin_access_control(&self, request: &ServiceRequest) -> Response {
        let config = match AccessConfig::parse(&request.body) {
            Ok(config) => config,
            Err(code) => return error(code, 400),
        };
        let mut state = self.state.blocking_lock();
        if let Some(controls) = state.origin_access_controls.get(&request.account_id) {
            if controls
                .values()
                .any(|control| control.config.name == config.name)
            {
                return error("OriginAccessControlAlreadyExists", 409);
            }
            if controls.len() >= ACCOUNT_QUOTA {
                return error("TooManyOriginAccessControls", 400);
            }
        }
        let id = format!(
            "E{}",
            Uuid::new_v4().simple().to_string().to_ascii_uppercase()
        );
        let control = OriginAccessControl {
            config,
            etag: Uuid::new_v4().simple().to_string(),
        };
        if !self.commit(request, "CreateOriginAccessControl", |store| {
            store.save_origin_access_control(&request.account_id, &id, &control)
        }) {
            return error("InternalError", 500);
        }
        let response = control.response(&id, Some(&format!("{COLLECTION}/{id}")));
        state
            .origin_access_controls
            .entry(request.account_id.clone())
            .or_default()
            .insert(id, control);
        response
    }

    fn get_origin_access_control(
        &self,
        request: &ServiceRequest,
        id: &str,
        config_only: bool,
    ) -> Response {
        let state = self.state.blocking_lock();
        let Some(control) = state
            .origin_access_controls
            .get(&request.account_id)
            .and_then(|controls| controls.get(id))
        else {
            return error("NoSuchOriginAccessControl", 404);
        };
        if config_only {
            xml_response(200, &control.config.xml(), Some(&control.etag), None, None)
        } else {
            control.response(id, None)
        }
    }

    fn update_origin_access_control(&self, request: &ServiceRequest, id: &str) -> Response {
        let Some(etag) = if_match(request) else {
            return error("InvalidIfMatchVersion", 400);
        };
        let config = match AccessConfig::parse(&request.body) {
            Ok(config) => config,
            Err(code) => return error(code, 400),
        };
        let mut state = self.state.blocking_lock();
        let in_use = state.uses_origin_access_control(&request.account_id, id);
        let Some(controls) = state.origin_access_controls.get_mut(&request.account_id) else {
            return error("NoSuchOriginAccessControl", 404);
        };
        let Some(existing) = controls.get(id) else {
            return error("NoSuchOriginAccessControl", 404);
        };
        if etag != existing.etag {
            return error("PreconditionFailed", 412);
        }
        if in_use && !config.supports_private_s3() {
            return error("IllegalUpdate", 400);
        }
        if controls
            .iter()
            .any(|(other_id, control)| other_id != id && control.config.name == config.name)
        {
            return error("OriginAccessControlAlreadyExists", 409);
        }
        let replacement = OriginAccessControl {
            config,
            etag: Uuid::new_v4().simple().to_string(),
        };
        if !self.commit(request, "UpdateOriginAccessControl", |store| {
            store.save_origin_access_control(&request.account_id, id, &replacement)
        }) {
            return error("InternalError", 500);
        }
        let response = replacement.response(id, None);
        controls.insert(id.to_owned(), replacement);
        response
    }

    fn delete_origin_access_control(&self, request: &ServiceRequest, id: &str) -> Response {
        let Some(etag) = if_match(request) else {
            return error("InvalidIfMatchVersion", 400);
        };
        let mut state = self.state.blocking_lock();
        let in_use = state.uses_origin_access_control(&request.account_id, id);
        let Some(controls) = state.origin_access_controls.get_mut(&request.account_id) else {
            return error("NoSuchOriginAccessControl", 404);
        };
        let Some(control) = controls.get(id) else {
            return error("NoSuchOriginAccessControl", 404);
        };
        if etag != control.etag {
            return error("PreconditionFailed", 412);
        }
        if in_use {
            return error("OriginAccessControlInUse", 409);
        }
        if !self.commit(request, "DeleteOriginAccessControl", |store| {
            store.delete_origin_access_control(&request.account_id, id)
        }) {
            return error("InternalError", 500);
        }
        controls.remove(id);
        if controls.is_empty() {
            state.origin_access_controls.remove(&request.account_id);
        }
        xml_response(204, "", None, None, None)
    }

    fn list_origin_access_controls(&self, request: &ServiceRequest) -> Response {
        let mut marker = None;
        let mut max_items = None;
        for query in request
            .uri
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|part| !part.is_empty())
        {
            match query.split_once('=') {
                Some(("Marker", value))
                    if marker.is_none() && value.bytes().all(|b| b.is_ascii_alphanumeric()) =>
                {
                    marker = Some(value)
                }
                Some(("MaxItems", value)) if max_items.is_none() => {
                    let Ok(limit) = value.parse::<usize>() else {
                        return error("InvalidArgument", 400);
                    };
                    if limit == 0 {
                        return error("InvalidArgument", 400);
                    }
                    max_items = Some(limit);
                }
                _ => return error("InvalidArgument", 400),
            }
        }
        let marker = marker.unwrap_or_default();
        let max_items = max_items.unwrap_or(MAX_LIST_ITEMS);
        let state = self.state.blocking_lock();
        let mut controls = state
            .origin_access_controls
            .get(&request.account_id)
            .into_iter()
            .flat_map(|controls| controls.iter())
            .filter(|(id, _)| id.as_str() > marker);
        let page: Vec<_> = controls
            .by_ref()
            .take(max_items.min(MAX_LIST_ITEMS))
            .collect();
        let items = page
            .iter()
            .map(|(id, control)| {
                format!(
                    "<OriginAccessControlSummary><Id>{id}</Id>{}</OriginAccessControlSummary>",
                    control.config.fields_xml()
                )
            })
            .collect::<String>();
        let items = if items.is_empty() {
            String::new()
        } else {
            format!("<Items>{items}</Items>")
        };
        let truncated = controls.next().is_some();
        let next_marker = page
            .last()
            .filter(|_| truncated)
            .map(|(id, _)| format!("<NextMarker>{id}</NextMarker>"))
            .unwrap_or_default();
        let xml = format!("<OriginAccessControlList xmlns=\"{NS}\"><Marker>{}</Marker><MaxItems>{max_items}</MaxItems><IsTruncated>{truncated}</IsTruncated><Quantity>{}</Quantity>{items}{next_marker}</OriginAccessControlList>", escape(marker), page.len());
        xml_response(200, &xml, None, None, None)
    }
}

fn if_match(request: &ServiceRequest) -> Option<&str> {
    request
        .headers
        .get(http::header::IF_MATCH)?
        .to_str()
        .ok()
        .filter(|value| !value.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::request;
    use axum::body::to_bytes;
    use locallycloud_core::integration::authorization::{
        AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
    };
    use locallycloud_core::registry::ServiceRegistry;
    use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName};
    use std::sync::Arc;

    fn config(name: &str) -> String {
        format!("<OriginAccessControlConfig><Name>{name}</Name><Description> S3 &amp; CloudFront </Description><OriginAccessControlOriginType>s3</OriginAccessControlOriginType><SigningBehavior>always</SigningBehavior><SigningProtocol>sigv4</SigningProtocol></OriginAccessControlConfig>")
    }

    #[tokio::test]
    async fn lifecycle_uses_scoped_etags_and_stable_pages() {
        let registry = ServiceRegistry::with_known_services();
        let handler = CloudFrontHandler::new(&registry);
        let create = |name| request(Method::POST, COLLECTION, config(name), None);
        let first = handler.process(&create("one")).await;
        assert_eq!(first.status(), 201);
        let location = first.headers()["location"].to_str().unwrap().to_owned();
        let etag = first.headers()["etag"].clone();
        assert_eq!(handler.process(&create("one")).await.status(), 409);
        assert_eq!(handler.process(&create("two")).await.status(), 201);

        let config_path = format!("{location}/config");
        let mut read = request(Method::GET, &config_path, "", None);
        let response = handler.process(&read).await;
        assert_eq!(response.headers()["etag"], etag);
        let xml = to_bytes(response.into_body(), 4096).await.unwrap();
        assert!(std::str::from_utf8(&xml)
            .unwrap()
            .contains(" S3 &amp; CloudFront "));
        read.account_id = "222222222222".into();
        assert_eq!(handler.process(&read).await.status(), 404);

        let list = handler
            .process(&request(
                Method::GET,
                &format!("{COLLECTION}?MaxItems=1"),
                "",
                None,
            ))
            .await;
        let xml = to_bytes(list.into_body(), 4096).await.unwrap();
        assert!(std::str::from_utf8(&xml)
            .unwrap()
            .contains("<IsTruncated>true</IsTruncated>"));

        let mut update = request(Method::PUT, &config_path, config("renamed"), None);
        assert_eq!(handler.process(&update).await.status(), 400);
        update.headers.insert(http::header::IF_MATCH, etag.clone());
        let updated = handler.process(&update).await;
        assert_eq!(updated.status(), 200);
        let mut delete = request(Method::DELETE, &location, "", None);
        delete.headers.insert(http::header::IF_MATCH, etag);
        assert_eq!(handler.process(&delete).await.status(), 412);
        delete
            .headers
            .insert(http::header::IF_MATCH, updated.headers()["etag"].clone());
        assert_eq!(handler.process(&delete).await.status(), 204);
        let missing = handler
            .process(&request(Method::GET, &location, "", None))
            .await;
        assert_eq!(missing.status(), 404);
        let xml = to_bytes(missing.into_body(), 4096).await.unwrap();
        assert!(std::str::from_utf8(&xml)
            .unwrap()
            .contains("NoSuchOriginAccessControl"));
    }
    struct OriginProbe;

    #[async_trait::async_trait]
    impl locallycloud_core::handler::NativeHandler for OriginProbe {
        async fn handle(&self, request: ServiceRequest) -> Response {
            assert_eq!(
                request.headers["x-locallycloud-verified-internal-scope"],
                "1"
            );
            assert_eq!(
                request.headers["x-locallycloud-caller-principal"],
                "cloudfront.amazonaws.com"
            );
            assert_eq!(
                request.headers["x-locallycloud-source-account"],
                request.account_id
            );
            assert!(request.headers["x-locallycloud-source-arn"]
                .to_str()
                .unwrap()
                .starts_with(&format!(
                    "arn:aws:cloudfront::{}:distribution/E",
                    request.account_id
                )));
            assert!(!request.headers.contains_key(http::header::AUTHORIZATION));
            xml_response(200, "protected", None, None, None)
        }
    }

    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for OriginProbe {
        fn authorize(
            &self,
            _request: AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            Ok(())
        }
    }

    struct ScopedControlPolicy(String);

    impl AuthorizationEvaluator for ScopedControlPolicy {
        fn strict_sigv4_required(&self) -> bool {
            true
        }

        fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
            if request.resource == self.0
                && matches!(
                    request.action.as_str(),
                    "cloudfront:GetOriginAccessControl"
                        | "cloudfront:GetOriginAccessControlConfig"
                        | "cloudfront:UpdateOriginAccessControl"
                        | "cloudfront:DeleteOriginAccessControl"
                )
            {
                return Ok(());
            }
            Err(AuthorizationError::Denied)
        }
    }

    #[tokio::test]
    async fn a_resource_scoped_policy_allows_only_the_granted_origin_access_control() {
        let registry = ServiceRegistry::with_known_services();
        let handler = CloudFrontHandler::new(&registry);
        let create = |name| request(Method::POST, COLLECTION, config(name), None);
        let created = handler.process(&create("allowed")).await;
        let denied = handler.process(&create("denied")).await;
        let allowed_path = created.headers()["location"].to_str().unwrap();
        let denied_path = denied.headers()["location"].to_str().unwrap();
        let account = create("probe").account_id;
        let id = allowed_path.rsplit_once('/').unwrap().1;
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            Arc::new(OriginProbe),
            Arc::new(ScopedControlPolicy(format!(
                "arn:aws:cloudfront::{account}:origin-access-control/{id}"
            ))),
        );
        let config_path = format!("{allowed_path}/config");
        for path in [allowed_path, &config_path] {
            assert_eq!(
                handler
                    .process(&request(Method::GET, path, "", None))
                    .await
                    .status(),
                200
            );
        }
        assert_eq!(
            handler
                .process(&request(Method::GET, denied_path, "", None))
                .await
                .status(),
            403
        );
        assert_eq!(
            handler
                .process(&request(Method::GET, COLLECTION, "", None))
                .await
                .status(),
            403
        );
        assert_eq!(handler.process(&create("new")).await.status(), 403);
        let mut update = request(Method::PUT, &config_path, config("renamed"), None);
        update
            .headers
            .insert(http::header::IF_MATCH, created.headers()["etag"].clone());
        let updated = handler.process(&update).await;
        assert_eq!(updated.status(), 200);
        let mut delete = request(Method::DELETE, allowed_path, "", None);
        delete
            .headers
            .insert(http::header::IF_MATCH, updated.headers()["etag"].clone());
        assert_eq!(handler.process(&delete).await.status(), 204);

        let base = format!("{}/distribution", super::super::API);
        for (method, path) in [
            (Method::POST, base.clone()),
            (Method::PUT, format!("{base}/E123/config")),
            (Method::DELETE, format!("{base}/E123")),
        ] {
            assert_eq!(
                handler
                    .process(&request(method, &path, "", None))
                    .await
                    .status(),
                403
            );
        }
    }

    #[tokio::test]
    async fn private_origin_attests_the_distribution_in_permissive_mode_and_disables_cache() {
        use locallycloud_core::integration::InternalDispatcher;
        use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};

        let registry = ServiceRegistry::with_known_services();
        let probe = Arc::new(OriginProbe);
        registry.register_native(
            ServiceName::new("s3"),
            ServiceMetadata::new(AwsProtocol::RestXml, None),
            probe.clone(),
        );
        let dispatcher = Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: std::time::Duration::from_secs(2),
            },
            LegacyHealth::new(false),
            "us-east-1".into(),
            "000000000000".into(),
        ));
        registry.set_internal_dispatcher(dispatcher);
        let handler = CloudFrontHandler::new(&registry);
        let created = handler
            .process(&request(Method::POST, COLLECTION, config("private"), None))
            .await;
        let etag = created.headers()["etag"].clone();
        let location = created.headers()["location"].to_str().unwrap();
        let id = location.rsplit_once('/').unwrap().1;
        let distribution = format!("<DistributionConfig><CallerReference>private</CallerReference><Comment/><Enabled>true</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig/><OriginAccessControlId>{id}</OriginAccessControlId></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig>");
        let created = handler
            .process(&request(
                Method::POST,
                &format!("{}/distribution", super::super::API),
                distribution,
                None,
            ))
            .await;
        assert_eq!(created.status(), 201);
        let location_distribution = created.headers()["location"].to_str().unwrap();
        let domain = super::super::domain(location_distribution.rsplit_once('/').unwrap().1);
        let mut viewer = request(Method::GET, "/private", "", Some(&domain));
        viewer.headers.insert(
            "x-locallycloud-source-arn",
            http::HeaderValue::from_static("spoof"),
        );
        viewer.headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("not-forwarded"),
        );
        assert_eq!(handler.process(&viewer).await.status(), 403);

        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            probe.clone(),
            probe,
        );
        let first = handler.process(&viewer).await;
        assert_eq!(first.status(), 200);
        let next = handler.process(&viewer).await;
        assert_eq!(next.headers()["x-cache"], "Miss from cloudfront");

        let mut delete = request(Method::DELETE, location, "", None);
        delete.headers.insert(http::header::IF_MATCH, etag);
        assert_eq!(handler.process(&delete).await.status(), 409);
    }
}
