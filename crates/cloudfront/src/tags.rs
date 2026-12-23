//! Tag-on-create and tag listing for account-owned distributions.
use super::*;

pub(super) type Tags = BTreeMap<String, String>;

const MAX_TAGS: usize = 50;
const MAX_TAG_KEY_CHARS: usize = 128;
const MAX_TAG_VALUE_CHARS: usize = 256;

pub(super) fn parse_distribution(body: &[u8]) -> Result<(Config, Tags), &'static str> {
    let mut root = parse_xml_with_text(body, false)?;
    if root.name != "DistributionConfigWithTags" || root.children.len() != 2 {
        return Err("InvalidArgument");
    }
    let tags = parse_tags(root.child("Tags").ok_or("InvalidArgument")?)?;
    let config = root
        .children
        .drain(..)
        .find(|node| node.name == "DistributionConfig")
        .ok_or("InvalidArgument")?;
    Ok((parse_distribution_config(trim_config_text(config))?, tags))
}

// Tag strings preserve edge whitespace. Distribution fields use the same trimming
// policy as the direct create and update handlers.
fn trim_config_text(mut node: Node) -> Node {
    node.text = node.text.trim().to_owned();
    node.children = node.children.into_iter().map(trim_config_text).collect();
    node
}

fn parse_tags(root: &Node) -> Result<Tags, &'static str> {
    only_children(root, &["Items"]).map_err(|_| "InvalidTagging")?;
    if root.children.len() > 1 {
        return Err("InvalidTagging");
    }
    let mut tags = Tags::new();
    let Some(items) = root.child("Items") else {
        return Ok(tags);
    };
    if items.children.len() > MAX_TAGS {
        return Err("InvalidTagging");
    }
    for tag in &items.children {
        if tag.name != "Tag" || !(1..=2).contains(&tag.children.len()) {
            return Err("InvalidTagging");
        }
        let mut key = None;
        let mut value = None;
        for field in &tag.children {
            let slot = match field.name.as_str() {
                "Key" => &mut key,
                "Value" => &mut value,
                _ => return Err("InvalidTagging"),
            };
            if !field.children.is_empty() || slot.replace(field.text.as_str()).is_some() {
                return Err("InvalidTagging");
            }
        }
        let key = key.ok_or("InvalidTagging")?;
        let value = value.unwrap_or_default();
        if key.is_empty()
            || key.chars().count() > MAX_TAG_KEY_CHARS
            || value.chars().count() > MAX_TAG_VALUE_CHARS
            || key
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aws:"))
            || !key.chars().chain(value.chars()).all(valid_tag_char)
            || tags.insert(key.into(), value.into()).is_some()
        {
            return Err("InvalidTagging");
        }
    }
    Ok(tags)
}

fn valid_tag_char(c: char) -> bool {
    c.is_alphanumeric() || (c.is_whitespace() && !c.is_control()) || "_.:/=+-@".contains(c)
}

pub(super) fn insert_context(
    context: &mut BTreeMap<String, Vec<String>>,
    prefix: &str,
    tags: &Tags,
) {
    for (key, value) in tags {
        context
            .entry(format!("{prefix}/{}", key.to_lowercase()))
            .or_default()
            .push(value.clone());
    }
}

impl CloudFrontHandler {
    pub(super) fn list_tags(&self, request: &ServiceRequest) -> Response {
        type QueryPairs = Vec<(String, String)>;
        let Ok(axum::extract::Query(pairs)) =
            axum::extract::Query::<QueryPairs>::try_from_uri(&request.uri)
        else {
            return error("InvalidArgument", 400);
        };
        let [(name, arn)] = pairs.as_slice() else {
            return error("InvalidArgument", 400);
        };
        if name != "Resource" {
            return error("InvalidArgument", 400);
        }
        let Some(id) = arn.strip_prefix(&distribution_arn(&request.account_id, "")) else {
            return error("NoSuchResource", 404);
        };
        let tags = {
            let Ok(state) = self.state.lock() else {
                return error("InternalError", 500);
            };
            let Some(distribution) = state
                .distributions
                .get(id)
                .filter(|distribution| distribution.account == request.account_id)
            else {
                return error("NoSuchResource", 404);
            };
            distribution.tags.clone()
        };
        let mut context = verified_request_context(request);
        insert_context(&mut context, "aws:resourcetag", &tags);
        if !self.authorize_control_plane_with_context(
            request,
            "cloudfront:ListTagsForResource",
            arn.clone(),
            context,
        ) {
            return error("AccessDenied", 403);
        }
        let items = tags
            .iter()
            .map(|(key, value)| {
                format!(
                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                    escape(key),
                    escape(value)
                )
            })
            .collect::<String>();
        xml_response(
            200,
            &format!("<Tags xmlns=\"{NS}\"><Items>{items}</Items></Tags>"),
            None,
            None,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::request;

    // Baseline aws_cloudfront_distribution request from expandDistributionConfig
    // and CreateDistributionWithTags in the AWS Terraform provider.
    const TERRAFORM_DISTRIBUTION: &str = r#"
        <DistributionConfig>
            <CallerReference>terraform-s3-fixture</CallerReference>
            <Aliases><Quantity>0</Quantity><Items/></Aliases>
            <CacheBehaviors><Quantity>0</Quantity><Items/></CacheBehaviors>
            <Comment/><ContinuousDeploymentPolicyId/><DefaultRootObject>index.html</DefaultRootObject>
            <CustomErrorResponses><Quantity>0</Quantity><Items/></CustomErrorResponses>
            <Enabled>true</Enabled><HttpVersion>http2</HttpVersion><IsIPV6Enabled>false</IsIPV6Enabled>
            <Logging><Enabled>false</Enabled><IncludeCookies>false</IncludeCookies><Bucket/><Prefix/></Logging>
            <Origins><Quantity>1</Quantity><Items><Origin>
                <Id>private-s3</Id><DomainName>example.s3.us-east-1.amazonaws.com</DomainName>
                <ConnectionAttempts>3</ConnectionAttempts><ConnectionTimeout>10</ConnectionTimeout>
                <CustomHeaders><Quantity>0</Quantity><Items/></CustomHeaders><OriginAccessControlId/><OriginPath/>
                <S3OriginConfig><OriginAccessIdentity/></S3OriginConfig>
            </Origin></Items></Origins>
            <DefaultCacheBehavior>
                <TargetOriginId>private-s3</TargetOriginId><ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy>
                <CachePolicyId>4135ea2d-6df8-44a3-9df3-4b5a84be39ad</CachePolicyId><Compress>false</Compress>
                <OriginRequestPolicyId/><ResponseHeadersPolicyId/><FieldLevelEncryptionId/><SmoothStreaming>false</SmoothStreaming>
                <TrustedSigners><Enabled>false</Enabled><Quantity>0</Quantity></TrustedSigners>
                <TrustedKeyGroups><Enabled>false</Enabled><Quantity>0</Quantity></TrustedKeyGroups>
                <AllowedMethods><Quantity>2</Quantity><Items><Method>HEAD</Method><Method>GET</Method></Items>
                    <CachedMethods><Quantity>2</Quantity><Items><Method>GET</Method><Method>HEAD</Method></Items></CachedMethods>
                </AllowedMethods>
            </DefaultCacheBehavior>
            <PriceClass>PriceClass_All</PriceClass><Staging>false</Staging><WebACLId/>
            <Restrictions><GeoRestriction><RestrictionType>none</RestrictionType><Quantity>0</Quantity><Items/></GeoRestriction></Restrictions>
            <ViewerCertificate><CloudFrontDefaultCertificate>true</CloudFrontDefaultCertificate><MinimumProtocolVersion>TLSv1</MinimumProtocolVersion></ViewerCertificate>
        </DistributionConfig>
    "#;

    #[tokio::test]
    async fn terraform_s3_distribution_create_and_tag_readback() {
        let registry = ServiceRegistry::with_known_services();
        let cloudfront = CloudFrontHandler::new(&registry);
        let payload = format!(
            "<DistributionConfigWithTags xmlns=\"{NS}\">{TERRAFORM_DISTRIBUTION}<Tags><Items><Tag><Key>Department</Key><Value> Dév + Ops </Value></Tag></Items></Tags></DistributionConfigWithTags>",
        );
        let endpoint = format!("{API}/distribution?WithTags");
        let invalid = payload.replace("<WebACLId/>", "<WebACLId>production</WebACLId>");
        assert_eq!(
            cloudfront
                .handle(request(Method::POST, &endpoint, invalid, None))
                .await
                .status(),
            400
        );
        let created = cloudfront
            .handle(request(Method::POST, &endpoint, payload, None))
            .await;
        assert_eq!(created.status(), 201);
        let location = created.headers()["location"].to_str().unwrap().to_owned();
        let arn = distribution_arn("000000000000", location.rsplit('/').next().unwrap());
        let encoded = arn.replace(':', "%3A").replace('/', "%2F");
        let tag_endpoint = format!("{API}/tagging?Resource={encoded}");
        let tags = cloudfront
            .handle(request(Method::GET, &tag_endpoint, Bytes::new(), None))
            .await;
        assert_eq!(tags.status(), 200);
        let body = to_bytes(tags.into_body(), MAX_BODY).await.unwrap();
        let tree = parse_xml_with_text(&body, false).unwrap();
        assert_eq!(parse_tags(&tree).unwrap()["Department"], " Dév + Ops ");

        let mut foreign = request(Method::GET, &tag_endpoint, Bytes::new(), None);
        foreign.account_id = "111111111111".into();
        assert_eq!(cloudfront.handle(foreign).await.status(), 404);

        let config_endpoint = format!("{location}/config");
        let readback = cloudfront
            .handle(request(Method::GET, &config_endpoint, Bytes::new(), None))
            .await;
        assert_eq!(readback.status(), 200);
        let etag = readback.headers()[http::header::ETAG].clone();
        let xml = to_bytes(readback.into_body(), MAX_BODY).await.unwrap();
        let config = parse_xml(&xml).unwrap();
        assert_eq!(config.name, "DistributionConfig");
        assert_eq!(config.value("HttpVersion"), Ok("http2"));
        assert_eq!(config.child("OriginGroups").unwrap().quantity(), Ok(0));
        assert!(config.child("Tags").is_none());

        let updated = std::str::from_utf8(&xml)
            .unwrap()
            .replace("<Enabled>true</Enabled>", "<Enabled>false</Enabled>");
        let mut req = request(Method::PUT, &config_endpoint, updated, None);
        req.headers.insert(http::header::IF_MATCH, etag);
        assert_eq!(cloudfront.handle(req).await.status(), 200);
    }
}
