//! Native S3 Control MRAP wire operations; see the AWS s3control API model.
use super::{
    model::*,
    store::{Change, Store},
    xml,
};
use crate::error::S3Error;
use crate::query::QueryParams;
use crate::store::{AccountStore, PublicAccessBlock};
use crate::xml::{text_el, XmlNode};
use axum::response::Response;
use http::Method;
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::authorization::{verified_caller, AuthorizationRequest};
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

#[derive(Clone, Copy)]
pub(crate) enum Operation {
    Create,
    Delete,
    PutPolicy,
    DescribeRequest,
    Get,
    List,
    GetPolicy,
    PolicyStatus,
    GetRoutes,
    SubmitRoutes,
}
impl Operation {
    pub(crate) fn mutating(self) -> bool {
        matches!(
            self,
            Self::Create | Self::Delete | Self::PutPolicy | Self::SubmitRoutes
        )
    }

    fn api(self) -> &'static str {
        match self {
            Self::Create => "CreateMultiRegionAccessPoint",
            Self::Delete => "DeleteMultiRegionAccessPoint",
            Self::PutPolicy => "PutMultiRegionAccessPointPolicy",
            Self::DescribeRequest => "DescribeMultiRegionAccessPointOperation",
            Self::Get => "GetMultiRegionAccessPoint",
            Self::List => "ListMultiRegionAccessPoints",
            Self::GetPolicy => "GetMultiRegionAccessPointPolicy",
            Self::PolicyStatus => "GetMultiRegionAccessPointPolicyStatus",
            Self::GetRoutes => "GetMultiRegionAccessPointRoutes",
            Self::SubmitRoutes => "SubmitMultiRegionAccessPointRoutes",
        }
    }
}

pub(crate) fn operation(method: &Method, path: &str) -> Option<(Operation, String)> {
    let path = path.strip_prefix("/v20180820/")?;
    match (method.as_str(), path) {
        ("POST", "async-requests/mrap/create") => return Some((Operation::Create, String::new())),
        ("POST", "async-requests/mrap/delete") => return Some((Operation::Delete, String::new())),
        ("POST", "async-requests/mrap/put-policy") => {
            return Some((Operation::PutPolicy, String::new()))
        }
        ("GET", "mrap/instances") => return Some((Operation::List, String::new())),
        _ => {}
    }
    if *method == Method::GET {
        if let Some(token) = path.strip_prefix("async-requests/mrap/") {
            return Some((
                Operation::DescribeRequest,
                crate::addr::percent_decode(token),
            ));
        }
    }
    let name = path.strip_prefix("mrap/instances/")?;
    let (operation, name) = match (method.as_str(), name) {
        ("GET", value) if value.ends_with("/policy") => {
            (Operation::GetPolicy, value.strip_suffix("/policy")?)
        }
        ("GET", value) if value.ends_with("/policystatus") => (
            Operation::PolicyStatus,
            value.strip_suffix("/policystatus")?,
        ),
        ("GET", value) if value.ends_with("/routes") => {
            (Operation::GetRoutes, value.strip_suffix("/routes")?)
        }
        ("PATCH", value) if value.ends_with("/routes") => {
            (Operation::SubmitRoutes, value.strip_suffix("/routes")?)
        }
        ("GET", value) => (Operation::Get, value),
        _ => return None,
    };
    Some((operation, crate::addr::percent_decode(name)))
}

fn valid_name(name: &str) -> Result<(), S3Error> {
    if !(MIN_NAME_LENGTH..=MAX_NAME_LENGTH).contains(&name.len())
        || !name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(S3Error::InvalidRequest(
            "Invalid Multi-Region Access Point name".into(),
        ));
    }
    Ok(())
}

fn authorize(
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    action: &str,
    resource: String,
) -> Result<(), S3Error> {
    let Some(evaluator) = registry
        .upgrade()
        .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
    else {
        return Ok(());
    };
    if !evaluator.strict_sigv4_required() {
        return Ok(());
    }
    let (request_identity, delegated_identity) =
        verified_caller(evaluator.as_ref(), request).map_err(|_| S3Error::AccessDenied)?;
    evaluator
        .authorize_explained(AuthorizationRequest {
            request_identity,
            delegated_identity,
            source_service: "s3".into(),
            action: format!("s3:{action}"),
            resource,
            context: BTreeMap::from([("aws:requestedregion".into(), vec![request.region.clone()])]),
        })
        .map_err(S3Error::from)
}

pub(crate) async fn handle(
    store: &Arc<Store>,
    buckets: &AccountStore,
    registry: &Weak<ServiceRegistry>,
    request: &ServiceRequest,
    operation: Operation,
    selector: &str,
) -> Result<Response, S3Error> {
    if request.headers.get_all("x-amz-account-id").iter().count() != 1 {
        return Err(S3Error::InvalidRequest(
            "Exactly one x-amz-account-id header is required".into(),
        ));
    }
    let account = request
        .headers
        .get("x-amz-account-id")
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.len() == ACCOUNT_ID_LENGTH && v.bytes().all(|c| c.is_ascii_digit()))
        .ok_or_else(|| S3Error::InvalidRequest("x-amz-account-id is required".into()))?;
    if account != request.account_id {
        return Err(S3Error::AccessDenied);
    }
    if request.body.len() > xml::MAX_CONTROL_BODY_BYTES {
        return Err(S3Error::InvalidRequest(
            "MRAP request exceeds the local XML body limit".into(),
        ));
    }
    let root = if request.body.is_empty() {
        None
    } else {
        Some(crate::xml::parse(&request.body)?)
    };
    let name = match operation {
        Operation::Create | Operation::Delete | Operation::PutPolicy => {
            let root = root.as_ref().ok_or(S3Error::MalformedXML)?;
            if root.name != format!("{}Request", operation.api()) {
                return Err(S3Error::MalformedXML);
            }
            xml::only(root, &["ClientToken", "Details"])?;
            xml::text(xml::child(root, "Details")?, "Name")?.to_string()
        }
        Operation::GetRoutes | Operation::SubmitRoutes => {
            let alias = selector
                .strip_prefix(&format!("arn:aws:s3::{account}:accesspoint/"))
                .ok_or_else(|| {
                    S3Error::InvalidRequest("Mrap must be an access point ARN".into())
                })?;
            let point = store.alias(alias)?;
            if point.account != account {
                return Err(S3Error::AccessDenied);
            }
            point.name
        }
        Operation::DescribeRequest | Operation::List => String::new(),
        Operation::Get | Operation::GetPolicy | Operation::PolicyStatus => selector.to_string(),
    };
    if !matches!(operation, Operation::List | Operation::DescribeRequest) {
        valid_name(&name)?;
    }
    let resource = match operation {
        Operation::List | Operation::DescribeRequest => "*".into(),
        Operation::GetRoutes | Operation::SubmitRoutes => selector.into(),
        Operation::Create
        | Operation::Delete
        | Operation::PutPolicy
        | Operation::Get
        | Operation::GetPolicy
        | Operation::PolicyStatus => format!("arn:aws:s3::{account}:accesspoint/{name}"),
    };
    authorize(registry, request, operation.api(), resource)?;
    let output = match operation {
        Operation::Create | Operation::Delete | Operation::PutPolicy => {
            mutate(
                &ControlContext {
                    store,
                    buckets,
                    registry,
                    account,
                },
                &name,
                operation,
                root.as_ref().ok_or(S3Error::MalformedXML)?,
            )
            .await?
        }
        Operation::DescribeRequest => xml::operation(&store.operation(account, selector)?),
        Operation::Get => format!(
            "<AccessPoint>{}</AccessPoint>",
            xml::point(&store.get(account, &name)?)
        ),
        Operation::List => list(store, account, request)?,
        Operation::GetPolicy => {
            let point = store.get(account, &name)?;
            match point.policy {
                Some(policy) => format!(
                    "<Policy><Established>{}</Established></Policy>",
                    text_el("Policy", &policy)
                ),
                None => "<Policy/>".into(),
            }
        }
        Operation::PolicyStatus => {
            let point = store.get(account, &name)?;
            format!(
                "<Established><IsPublic>{}</IsPublic></Established>",
                policy_public(point.policy.as_deref())?
            )
        }
        Operation::GetRoutes => {
            let point = store.get(account, &name)?;
            let routes = point
                .members
                .iter()
                .map(|member| {
                    format!(
                        "<Route>{}{}<TrafficDialPercentage>{}</TrafficDialPercentage></Route>",
                        text_el("Bucket", &member.bucket),
                        text_el("Region", &member.region),
                        if member.active { 100 } else { 0 }
                    )
                })
                .collect::<String>();
            format!("{}<Routes>{routes}</Routes>", text_el("Mrap", &point.arn()))
        }
        Operation::SubmitRoutes => {
            submit_routes(
                store,
                account,
                &name,
                root.as_ref().ok_or(S3Error::MalformedXML)?,
            )
            .await?;
            String::new()
        }
    };
    xml::response(
        &format!("{}Result", operation.api()),
        output,
        &request.request_id,
    )
}

fn list(store: &Store, account: &str, request: &ServiceRequest) -> Result<String, S3Error> {
    let query = QueryParams::parse(request.uri.query());
    if !query.only_keys(&["nextToken", "maxResults"]) {
        return Err(S3Error::InvalidArgument(
            "Unsupported MRAP list parameter".into(),
        ));
    }
    let maximum = match query.get("maxResults") {
        None => MAX_PAGE_SIZE,
        Some(value) => value
            .parse::<usize>()
            .ok()
            .filter(|v| (0..=MAX_PAGE_SIZE).contains(v))
            .ok_or_else(|| S3Error::InvalidArgument("Invalid maxResults".into()))?,
    };
    let marker = query
        .get("nextToken")
        .map(|token| decode_token(account, maximum, token))
        .transpose()?;
    let points = store.list(account)?;
    let mut page = points
        .iter()
        .filter(|p| marker.as_ref().is_none_or(|last| &p.name > last))
        .take(maximum + 1)
        .collect::<Vec<_>>();
    let token = if page.len() > maximum {
        page.truncate(maximum);
        page.last().map(|p| encode_token(account, maximum, &p.name))
    } else {
        None
    };
    let points = page
        .iter()
        .map(|point| format!("<AccessPoint>{}</AccessPoint>", xml::point(point)))
        .collect::<String>();
    Ok(format!(
        "<AccessPoints>{points}</AccessPoints>{}",
        token
            .map(|token| text_el("NextToken", &token))
            .unwrap_or_default()
    ))
}

struct ControlContext<'a> {
    store: &'a Arc<Store>,
    buckets: &'a AccountStore,
    registry: &'a Weak<ServiceRegistry>,
    account: &'a str,
}

async fn mutate(
    ctx: &ControlContext<'_>,
    name: &str,
    operation: Operation,
    root: &XmlNode,
) -> Result<String, S3Error> {
    let token = xml::text(root, "ClientToken")?;
    if token.is_empty()
        || token.chars().count() > MAX_TOKEN_LENGTH
        || token.chars().any(char::is_whitespace)
    {
        return Err(S3Error::InvalidRequest("Invalid ClientToken".into()));
    }
    let details = xml::child(root, "Details")?;
    let action = match operation {
        Operation::Create => {
            xml::only(details, &["Name", "PublicAccessBlock", "Regions"])?;
            AsyncAction::Create
        }
        Operation::Delete => {
            xml::only(details, &["Name"])?;
            AsyncAction::Delete
        }
        Operation::PutPolicy => {
            xml::only(details, &["Name", "Policy"])?;
            AsyncAction::PutPolicy
        }
        Operation::DescribeRequest
        | Operation::Get
        | Operation::List
        | Operation::GetPolicy
        | Operation::PolicyStatus
        | Operation::GetRoutes
        | Operation::SubmitRoutes => return Err(S3Error::InternalError),
    };
    if action == AsyncAction::Create {
        public_access_block(details)?;
        validate_members(details, ctx.account)?;
    }
    if action == AsyncAction::PutPolicy {
        xml::text(details, "Policy")?;
    }
    let parameters_xml = xml::children(details);
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(format!("{}:{parameters_xml}", action.api()))
    );
    if let Some(previous) = ctx.store.replay(ctx.account, token, &fingerprint)? {
        return Ok(text_el("RequestTokenARN", &previous.token_arn));
    }
    let mut change = Change::Keep;
    let result = match action {
        AsyncAction::Create => match ctx.store.get(ctx.account, name) {
            Ok(_) => OperationResult::Failed(AsyncFailure::AlreadyOwned),
            Err(S3Error::NoSuchMultiRegionAccessPoint) => {
                let block = public_access_block(details)?;
                match members(ctx.buckets, ctx.account, details).await? {
                    Ok(members) => {
                        let regions = members.iter().map(|m| m.region.clone()).collect();
                        change = Change::Put(AccessPoint {
                            account: ctx.account.into(),
                            name: name.into(),
                            alias: format!(
                                "{}.mrap",
                                random_id()?
                                    .chars()
                                    .take(ALIAS_ID_LENGTH)
                                    .collect::<String>()
                            ),
                            created_at: now()?,
                            public_access_block: block,
                            members,
                            policy: None,
                        });
                        OperationResult::Succeeded { regions }
                    }
                    Err(error) => OperationResult::Failed(error),
                }
            }
            Err(error) => return Err(error),
        },
        AsyncAction::Delete => match ctx.store.get(ctx.account, name) {
            Ok(point) => {
                let regions = point.members.iter().map(|m| m.region.clone()).collect();
                change = Change::Delete;
                OperationResult::Succeeded { regions }
            }
            Err(S3Error::NoSuchMultiRegionAccessPoint) => {
                OperationResult::Failed(AsyncFailure::NoSuchPoint)
            }
            Err(error) => return Err(error),
        },
        AsyncAction::PutPolicy => match ctx.store.get(ctx.account, name) {
            Ok(mut point) => {
                let policy = xml::text(details, "Policy")?;
                match validate_policy(ctx.registry, ctx.buckets, &point, policy)? {
                    Ok(()) => {
                        let regions = point.members.iter().map(|m| m.region.clone()).collect();
                        point.policy = Some(policy.into());
                        change = Change::Put(point);
                        OperationResult::Succeeded { regions }
                    }
                    Err(error) => OperationResult::Failed(error),
                }
            }
            Err(S3Error::NoSuchMultiRegionAccessPoint) => {
                OperationResult::Failed(AsyncFailure::NoSuchPoint)
            }
            Err(error) => return Err(error),
        },
    };
    let value = super::model::Operation {
        account: ctx.account.into(),
        client_token: token.into(),
        token_arn: format!(
            "arn:aws:s3:{CONTROL_REGION}:{}:async-request/mrap/{}",
            ctx.account,
            random_id()?
        ),
        created_at: now()?,
        action,
        fingerprint,
        parameters_xml,
        result,
    };
    let output = text_el("RequestTokenARN", &value.token_arn);
    let store = ctx.store.clone();
    let account = ctx.account.to_string();
    let name = name.to_string();
    tokio::task::spawn_blocking(move || store.commit(&account, &name, change, Some(value)))
        .await
        .map_err(|_| S3Error::InternalError)??;
    Ok(output)
}

fn now() -> Result<String, S3Error> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(|_| S3Error::InternalError)
}

fn public_access_block(details: &XmlNode) -> Result<PublicAccessBlock, S3Error> {
    let Some(node) = details
        .children
        .iter()
        .find(|n| n.name == "PublicAccessBlock")
    else {
        return Ok(PublicAccessBlock {
            block_public_acls: true,
            ignore_public_acls: true,
            block_public_policy: true,
            restrict_public_buckets: true,
        });
    };
    xml::only(
        node,
        &[
            "BlockPublicAcls",
            "IgnorePublicAcls",
            "BlockPublicPolicy",
            "RestrictPublicBuckets",
        ],
    )?;
    Ok(PublicAccessBlock {
        block_public_acls: xml::boolean(node, "BlockPublicAcls", true)?,
        ignore_public_acls: xml::boolean(node, "IgnorePublicAcls", true)?,
        block_public_policy: xml::boolean(node, "BlockPublicPolicy", true)?,
        restrict_public_buckets: xml::boolean(node, "RestrictPublicBuckets", true)?,
    })
}

fn validate_members(details: &XmlNode, account: &str) -> Result<(), S3Error> {
    let regions = xml::child(details, "Regions")?;
    if !(1..=MAX_MEMBERS).contains(&regions.children.len()) || !regions.text.trim().is_empty() {
        return Err(S3Error::InvalidRequest(format!(
            "MRAP requires 1..={MAX_MEMBERS} regional buckets"
        )));
    }
    for node in &regions.children {
        if node.name != "Region" {
            return Err(S3Error::MalformedXML);
        }
        xml::only(node, &["Bucket", "BucketAccountId"])?;
        crate::addr::validate_bucket_name(xml::text(node, "Bucket")?)?;
        if xml::optional(node, "BucketAccountId")?.is_some_and(|account| {
            account.len() != ACCOUNT_ID_LENGTH || !account.bytes().all(|c| c.is_ascii_digit())
        }) {
            return Err(S3Error::InvalidRequest("Invalid BucketAccountId".into()));
        }
        if xml::optional(node, "BucketAccountId")?.is_some_and(|owner| owner != account) {
            return Err(S3Error::NotImplemented(
                "MRAP BucketAccountId for an external account is unsupported".into(),
            ));
        }
    }
    Ok(())
}

async fn members(
    buckets: &AccountStore,
    account: &str,
    details: &XmlNode,
) -> Result<Result<Vec<Member>, AsyncFailure>, S3Error> {
    let regions = xml::child(details, "Regions")?;
    if !(1..=MAX_MEMBERS).contains(&regions.children.len()) || !regions.text.trim().is_empty() {
        return Err(S3Error::InvalidRequest(format!(
            "Native MRAP requires 1..={MAX_MEMBERS} regional buckets"
        )));
    }
    let mut members = Vec::new();
    let mut names = BTreeSet::new();
    let mut locations = BTreeSet::new();
    for node in &regions.children {
        if node.name != "Region" {
            return Err(S3Error::MalformedXML);
        }
        xml::only(node, &["Bucket", "BucketAccountId"])?;
        let name = xml::text(node, "Bucket")?;
        crate::addr::validate_bucket_name(name)?;
        if !names.insert(name) {
            return Ok(Err(AsyncFailure::SameRegion));
        }
        if xml::optional(node, "BucketAccountId")?.is_some_and(|owner| owner != account) {
            return Ok(Err(AsyncFailure::AccessDenied));
        }
        let Some((owner, bucket)) = buckets.resource_bucket(name) else {
            return Ok(Err(AsyncFailure::NoSuchBucket));
        };
        if owner != account {
            return Err(S3Error::NotImplemented(
                "MRAP members in an external account are unsupported".into(),
            ));
        }
        let region = bucket.read().await.region.clone();
        if !locations.insert(region.clone()) {
            return Ok(Err(AsyncFailure::SameRegion));
        }
        members.push(Member {
            bucket: name.into(),
            region,
            account: owner,
            active: true,
        });
    }
    Ok(Ok(members))
}

fn validate_policy(
    registry: &Weak<ServiceRegistry>,
    buckets: &AccountStore,
    point: &AccessPoint,
    document: &str,
) -> Result<Result<(), AsyncFailure>, S3Error> {
    if document.len() > MAX_POLICY_BYTES {
        return Ok(Err(AsyncFailure::MalformedPolicy));
    }
    let Some(evaluator) = registry
        .upgrade()
        .and_then(|r| r.authorization_evaluator(&ServiceName::new("iam")))
    else {
        return Err(S3Error::NotImplemented(
            "MRAP policy validation requires the IAM evaluator".into(),
        ));
    };
    match evaluator.validate_resource_policy(document) {
        Ok(()) => {}
        Err(locallycloud_core::integration::authorization::ResourcePolicyError::Malformed(_)) => {
            return Ok(Err(AsyncFailure::MalformedPolicy))
        }
        Err(locallycloud_core::integration::authorization::ResourcePolicyError::Unsupported(
            message,
        )) => return Err(S3Error::NotImplemented(message)),
    }
    let value: serde_json::Value =
        serde_json::from_str(document).map_err(|_| S3Error::InternalError)?;
    let statements = statements(&value)?;
    let arn = point.arn();
    let prefix = format!("{arn}/object/");
    for statement in statements {
        if statement.get("NotResource").is_some() {
            return Err(S3Error::NotImplemented(
                "MRAP policy NotResource is unsupported".into(),
            ));
        }
        let Some(resource) = statement.get("Resource") else {
            return Ok(Err(AsyncFailure::MalformedPolicy));
        };
        let resources = match resource {
            serde_json::Value::Array(values) => values.iter().collect::<Vec<_>>(),
            value => vec![value],
        };
        if resources.iter().any(|value| {
            value
                .as_str()
                .is_none_or(|value| value != arn && !value.starts_with(&prefix))
        }) {
            return Ok(Err(AsyncFailure::MalformedPolicy));
        }
    }
    let public = policy_public(Some(document))?;
    if (point.public_access_block.block_public_policy
        || buckets
            .account_public_access_block(&point.account)
            .is_some_and(|block| block.block_public_policy))
        && public
    {
        return Ok(Err(AsyncFailure::AccessDenied));
    }
    Ok(Ok(()))
}

fn statements(value: &serde_json::Value) -> Result<Vec<&serde_json::Value>, S3Error> {
    match value.get("Statement") {
        Some(serde_json::Value::Array(values)) => Ok(values.iter().collect()),
        Some(value) if value.is_object() => Ok(vec![value]),
        _ => Err(S3Error::MalformedPolicy("Policy requires Statement".into())),
    }
}

pub(crate) fn policy_public(document: Option<&str>) -> Result<bool, S3Error> {
    let Some(document) = document else {
        return Ok(false);
    };
    let value: serde_json::Value =
        serde_json::from_str(document).map_err(|_| S3Error::InternalError)?;
    let mut is_public = false;
    for statement in statements(&value)? {
        if statement["Effect"] != "Allow" {
            continue;
        }
        if statement.get("NotPrincipal").is_some() {
            return Err(S3Error::NotImplemented(
                "MRAP public-policy classification of NotPrincipal is unsupported".into(),
            ));
        }
        let principal = &statement["Principal"];
        let public = principal == "*"
            || principal.get("AWS").is_some_and(|value| {
                value == "*"
                    || value
                        .as_array()
                        .is_some_and(|values| values.iter().any(|value| value == "*"))
            });
        if public {
            if statement.get("Condition").is_some() {
                return Err(S3Error::NotImplemented("MRAP public-policy classification of conditional wildcard principals is unsupported".into()));
            }
            is_public = true;
        }
    }
    Ok(is_public)
}

async fn submit_routes(
    store: &Arc<Store>,
    account: &str,
    name: &str,
    root: &XmlNode,
) -> Result<(), S3Error> {
    if root.name != "SubmitMultiRegionAccessPointRoutesRequest" {
        return Err(S3Error::MalformedXML);
    }
    xml::only(root, &["RouteUpdates"])?;
    let updates = xml::child(root, "RouteUpdates")?;
    if !(1..=MAX_MEMBERS).contains(&updates.children.len()) || !updates.text.trim().is_empty() {
        return Err(S3Error::InvalidRequest(
            "RouteUpdates must contain regional routes".into(),
        ));
    }
    let mut point = store.get(account, name)?;
    let mut visited = BTreeSet::new();
    for update in &updates.children {
        if update.name != "Route" {
            return Err(S3Error::MalformedXML);
        }
        xml::only(update, &["Bucket", "Region", "TrafficDialPercentage"])?;
        let bucket = xml::optional(update, "Bucket")?;
        let region = xml::optional(update, "Region")?;
        if bucket.is_none() && region.is_none() {
            return Err(S3Error::InvalidRequest(
                "Route requires Bucket or Region".into(),
            ));
        }
        let member = point
            .members
            .iter_mut()
            .find(|m| bucket.is_none_or(|b| b == m.bucket) && region.is_none_or(|r| r == m.region))
            .ok_or_else(|| {
                S3Error::InvalidRequest("Route does not identify an MRAP member".into())
            })?;
        if !visited.insert(member.bucket.clone()) {
            return Err(S3Error::InvalidRequest("Duplicate route update".into()));
        }
        member.active = match xml::text(update, "TrafficDialPercentage")? {
            "0" => false,
            "100" => true,
            _ => {
                return Err(S3Error::InvalidRequest(
                    "TrafficDialPercentage must be 0 or 100".into(),
                ))
            }
        };
    }
    if !point.members.iter().any(|m| m.active) {
        return Err(S3Error::InvalidRequest(
            "At least one MRAP Region must remain active".into(),
        ));
    }
    let store = store.clone();
    let account = account.to_string();
    let name = name.to_string();
    tokio::task::spawn_blocking(move || store.commit(&account, &name, Change::Put(point), None))
        .await
        .map_err(|_| S3Error::InternalError)?
}

fn encode_token(account: &str, maximum: usize, name: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{account}:{maximum}:{name}"))
}
fn decode_token(account: &str, maximum: usize, token: &str) -> Result<String, S3Error> {
    use base64::Engine;
    if token.len() > 1024 {
        return Err(S3Error::InvalidRequest("Invalid nextToken".into()));
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| S3Error::InvalidRequest("Invalid nextToken".into()))?;
    let value = String::from_utf8(bytes)
        .map_err(|_| S3Error::InvalidRequest("Invalid nextToken".into()))?;
    let name = value
        .strip_prefix(&format!("{account}:{maximum}:"))
        .ok_or_else(|| S3Error::InvalidRequest("nextToken belongs to another account".into()))?;
    valid_name(name)?;
    Ok(name.into())
}

const RANDOM_ID_BYTES: usize = 16;
const ALIAS_ID_LENGTH: usize = 13;
fn random_id() -> Result<String, S3Error> {
    use aws_lc_rs::rand::SecureRandom;
    let mut bytes = [0; RANDOM_ID_BYTES];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| S3Error::InternalError)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn public_policy_classification_validates_every_statement_regardless_of_order() {
        let public = serde_json::json!({"Effect":"Allow","Principal":"*"});
        let conditional = serde_json::json!({"Effect":"Allow","Principal":"*","Condition":{"StringEquals":{"aws:PrincipalAccount":"000000000000"}}});
        let excluded = serde_json::json!({"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::000000000000:root"}});
        for unsupported in [conditional, excluded] {
            for statements in [
                vec![public.clone(), unsupported.clone()],
                vec![unsupported.clone(), public.clone()],
            ] {
                let document = serde_json::json!({"Statement":statements}).to_string();
                assert!(matches!(policy_public(Some(&document)), Err(S3Error::NotImplemented(_))), "Unsupported statements must be rejected even after an unconditional public grant");
            }
        }
        assert!(
            policy_public(Some(&serde_json::json!({"Statement":[public]}).to_string())).unwrap()
        );
    }
}
