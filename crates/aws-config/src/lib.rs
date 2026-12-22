//! Native AWS Config resource configuration.
mod recording;
mod store;
mod wire;

use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{header, HeaderMap, Method, StatusCode};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::arn::{Arn, AWS_ACCOUNT_ID_DIGITS};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use store::Store;
use wire::{Error, Operation, Tag};

const SERVICE: &str = "config";
const AGGREGATION_AUTHORIZATION: &str = "aggregation-authorization/";
const MAX_REGION: usize = 64;
const MAX_PAGE: usize = 100;
const MAX_TOKEN: usize = 2048;

struct Handler {
    registry: Weak<ServiceRegistry>,
    store: Arc<Store>,
}

#[derive(Clone)]
struct Scope {
    account: String,
    region: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Authorization {
    #[serde(rename = "AggregationAuthorizationArn")]
    arn: String,
    authorized_account_id: String,
    authorized_aws_region: String,
    creation_time: f64,
    #[serde(skip_serializing_if = "BTreeMap::is_empty", default)]
    tags: BTreeMap<String, String>,
}

impl Authorization {
    fn public(&self) -> Value {
        json!({
            "AggregationAuthorizationArn": self.arn,
            "AuthorizedAccountId": self.authorized_account_id,
            "AuthorizedAwsRegion": self.authorized_aws_region,
            "CreationTime": self.creation_time
        })
    }
}

struct Access {
    owner: String,
    identity: Option<(Arc<dyn AuthorizationEvaluator>, AuthorizationRequest)>,
}

impl Access {
    fn new(registry: &ServiceRegistry, request: &ServiceRequest) -> Result<Self, Error> {
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return Ok(Self {
                owner: request.account_id.clone(),
                identity: None,
            });
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(Self {
                owner: request.account_id.clone(),
                identity: None,
            });
        }
        let (request_identity, delegated_identity) =
            verified_caller(evaluator.as_ref(), request).map_err(|_| Error::Denied)?;
        Ok(Self {
            owner: request.account_id.clone(),
            identity: Some((
                evaluator,
                AuthorizationRequest {
                    request_identity,
                    delegated_identity,
                    source_service: SERVICE.into(),
                    action: String::new(),
                    resource: String::new(),
                    context: verified_request_context(request),
                },
            )),
        })
    }

    fn pass_config_role(&self, role: &str) -> Result<(), Error> {
        let Some((evaluator, request)) = &self.identity else {
            return Ok(());
        };
        let mut request = request.clone();
        request.action = "iam:PassRole".into();
        request.resource = role.into();
        request.context.insert(
            "iam:PassedToService".into(),
            vec!["config.amazonaws.com".into()],
        );
        evaluator.authorize(request).map_err(|_| Error::Denied)
    }

    fn check(
        &self,
        operation: Operation,
        arn: &str,
        existing: Option<&Authorization>,
        changes: impl IntoIterator<Item = (String, Option<String>)>,
    ) -> Result<(), Error> {
        let Some((evaluator, request)) = &self.identity else {
            return Ok(());
        };
        let mut request = request.clone();
        request.action = operation.action();
        request.resource = arn.into();
        if arn != "*" {
            request
                .context
                .insert("aws:ResourceAccount".into(), vec![self.owner.clone()]);
        }
        if let Some(existing) = existing {
            for (key, value) in &existing.tags {
                request
                    .context
                    .insert(format!("aws:ResourceTag/{key}"), vec![value.clone()]);
            }
        }
        let mut keys = Vec::new();
        for (key, value) in changes {
            if let Some(value) = value {
                request
                    .context
                    .insert(format!("aws:RequestTag/{key}"), vec![value]);
            }
            keys.push(key);
        }
        if !keys.is_empty() {
            request.context.insert("aws:TagKeys".into(), keys);
        }
        evaluator.authorize(request).map_err(|_| Error::Denied)
    }
}

impl Scope {
    fn arn(&self, id: &str) -> String {
        Arn::for_resource(
            SERVICE,
            &self.region,
            &self.account,
            &format!("{AGGREGATION_AUTHORIZATION}{id}"),
        )
        .to_arn_string()
    }

    fn resource_id<'a>(&self, input: &'a str) -> Result<&'a str, Error> {
        let arn = Arn::parse(input).map_err(|_| Error::Validation)?;
        let id = arn
            .resource
            .strip_prefix(AGGREGATION_AUTHORIZATION)
            .ok_or(Error::Validation)?;
        let (account, region) = id.split_once('/').ok_or(Error::Validation)?;
        if pair_id(account, region).is_err() || arn.service != SERVICE || arn.partition != "aws" {
            return Err(Error::Validation);
        }
        if arn.region != self.region || arn.account_id != self.account {
            return Err(Error::NotFound);
        }
        input
            .strip_prefix(&format!(
                "arn:aws:{SERVICE}:{}:{}:{AGGREGATION_AUTHORIZATION}",
                self.region, self.account
            ))
            .ok_or(Error::Validation)
    }

    fn cursor_context<'a>(&'a self, operation: &'static str, resource: &'a str) -> [&'a str; 5] {
        [SERVICE, operation, &self.account, &self.region, resource]
    }
}

fn pair_id(account: &str, region: &str) -> Result<String, Error> {
    if account.len() != AWS_ACCOUNT_ID_DIGITS
        || !account.bytes().all(|byte| byte.is_ascii_digit())
        || region.is_empty()
        || region.len() > MAX_REGION
        || !region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Error::InvalidParameter);
    }
    Ok(format!("{account}/{region}"))
}

fn page_limit(value: u32, max: usize) -> Result<usize, Error> {
    let limit = usize::try_from(value).map_err(|_| Error::Validation)?;
    match limit {
        0 => Ok(max),
        value if value <= max => Ok(value),
        _ => Err(Error::Validation),
    }
}

impl Store {
    fn cursor(&self, context: &[&str], token: Option<String>) -> Result<String, Error> {
        let Some(token) = token else {
            return Ok(String::new());
        };
        if token.len() > MAX_TOKEN {
            return Err(Error::InvalidNextToken);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| Error::InvalidNextToken)?;
        let cursor = self
            .cipher
            .open(context, &bytes)
            .map_err(|_| Error::InvalidNextToken)?;
        String::from_utf8(cursor.to_vec()).map_err(|_| Error::InvalidNextToken)
    }

    fn next(&self, context: &[&str], response: &mut Value, cursor: &str) -> Result<(), Error> {
        let bytes = self
            .cipher
            .seal(context, cursor.as_bytes())
            .map_err(|_| Error::Internal)?;
        response["NextToken"] = URL_SAFE_NO_PAD.encode(bytes).into();
        Ok(())
    }
}

fn request_tags(
    tags: &BTreeMap<String, String>,
) -> impl Iterator<Item = (String, Option<String>)> + '_ {
    tags.iter()
        .map(|(key, value)| (key.clone(), Some(value.clone())))
}

fn dispatch(
    store: &Store,
    connection: &Connection,
    scope: &Scope,
    access: &Access,
    operation: Operation,
    body: &[u8],
    condition: WriteCondition,
) -> Result<Option<Value>, Error> {
    match operation {
        Operation::PutAggregationAuthorization => {
            let input: wire::Put = operation.decode(body)?;
            let id = pair_id(&input.authorized_account_id, &input.authorized_aws_region)?;
            let arn = scope.arn(&id);
            let tags = wire::validate_tags(input.tags, true)?;
            let existing = store.get(connection, scope, &id)?;
            access.check(operation, &arn, existing.as_ref(), request_tags(&tags))?;
            if let Some(existing) = existing {
                if condition == WriteCondition::Create {
                    return Err(Error::Exists);
                }
                return Ok(Some(
                    json!({ "AggregationAuthorization": existing.public() }),
                ));
            }
            if !tags.is_empty() {
                access.check(Operation::TagResource, &arn, None, request_tags(&tags))?;
            }
            let record = Authorization {
                arn,
                authorized_account_id: input.authorized_account_id,
                authorized_aws_region: input.authorized_aws_region,
                creation_time: time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64
                    / 1_000_000_000.0,
                tags,
            };
            store.put(connection, scope, &id, &record)?;
            Ok(Some(json!({ "AggregationAuthorization": record.public() })))
        }
        Operation::DescribeAggregationAuthorizations => {
            let input: wire::Page = operation.decode(body)?;
            access.check(operation, "*", None, [])?;
            let limit = page_limit(input.limit, MAX_PAGE)?;
            let context = scope.cursor_context(operation.name(), "*");
            let cursor = store.cursor(&context, input.next_token)?;
            let records = store.page(connection, scope, &cursor, limit + 1)?;
            let mut value = json!({
                "AggregationAuthorizations": records.iter().take(limit).map(|(_, record)| record.public()).collect::<Vec<_>>()
            });
            if records.len() > limit {
                let (id, _) = records.get(limit - 1).ok_or(Error::Internal)?;
                store.next(&context, &mut value, id)?;
            }
            Ok(Some(value))
        }
        Operation::DeleteAggregationAuthorization => {
            let input: wire::Pair = operation.decode(body)?;
            let id = pair_id(&input.authorized_account_id, &input.authorized_aws_region)?;
            let existing = store.get(connection, scope, &id)?;
            access.check(operation, &scope.arn(&id), existing.as_ref(), [])?;
            Store::delete(connection, scope, &id)?;
            Ok(None)
        }
        Operation::ListTagsForResource => {
            let input: wire::TagPage = operation.decode(body)?;
            let id = scope.resource_id(&input.resource_arn)?;
            let record = store.get(connection, scope, id)?;
            access.check(operation, &input.resource_arn, record.as_ref(), [])?;
            let record = record.ok_or(Error::NotFound)?;
            let limit = page_limit(input.limit, MAX_PAGE)?;
            if record.tags.is_empty() {
                return Ok(Some(json!({"Tags": []})));
            }
            let context = scope.cursor_context(operation.name(), id);
            let cursor = store.cursor(&context, input.next_token)?;
            let mut tags = record.tags.into_iter().filter(|(key, _)| key > &cursor);
            let page = tags
                .by_ref()
                .take(limit)
                .map(|(key, value)| Tag { key, value })
                .collect::<Vec<_>>();
            let mut value = json!({ "Tags": page });
            if tags.next().is_some() {
                let tag = page.last().ok_or(Error::Internal)?;
                store.next(&context, &mut value, &tag.key)?;
            }
            Ok(Some(value))
        }
        Operation::TagResource => {
            let input: wire::TagWrite = operation.decode(body)?;
            let tags = wire::validate_tags(input.tags, false)?;
            let id = scope.resource_id(&input.resource_arn)?;
            let record = store.get(connection, scope, id)?;
            access.check(
                operation,
                &input.resource_arn,
                record.as_ref(),
                request_tags(&tags),
            )?;
            let mut record = record.ok_or(Error::NotFound)?;
            record.tags.extend(tags);
            if record.tags.len() > wire::MAX_TAGS {
                return Err(Error::TooManyTags);
            }
            store.put(connection, scope, id, &record)?;
            Ok(None)
        }
        Operation::UntagResource => {
            let input: wire::Untag = operation.decode(body)?;
            let keys = wire::validate_keys(input.tag_keys)?;
            let id = scope.resource_id(&input.resource_arn)?;
            let record = store.get(connection, scope, id)?;
            access.check(
                operation,
                &input.resource_arn,
                record.as_ref(),
                keys.iter().map(|key| (key.clone(), None)),
            )?;
            let mut record = record.ok_or(Error::NotFound)?;
            record.tags.retain(|key, _| !keys.contains(key));
            store.put(connection, scope, id, &record)?;
            Ok(None)
        }
        Operation::PutConfigurationRecorder
        | Operation::DescribeConfigurationRecorders
        | Operation::DescribeConfigurationRecorderStatus
        | Operation::DeleteConfigurationRecorder
        | Operation::StartConfigurationRecorder
        | Operation::StopConfigurationRecorder
        | Operation::PutDeliveryChannel
        | Operation::DescribeDeliveryChannels
        | Operation::DescribeDeliveryChannelStatus
        | Operation::DeleteDeliveryChannel
        | Operation::DeliverConfigSnapshot => {
            recording::dispatch(store, connection, scope, access, operation, body, condition)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteCondition {
    Unconditional,
    Create,
    Update,
}

impl WriteCondition {
    fn from_headers(headers: &HeaderMap) -> Self {
        let internal = headers
            .get("x-locallycloud-verified-internal-scope")
            .is_some_and(|value| value == "1");
        match (
            internal,
            headers.get(header::IF_NONE_MATCH),
            headers.get(header::IF_MATCH),
        ) {
            (true, Some(value), _) if value == "*" => Self::Create,
            (true, _, Some(value)) if value == "*" => Self::Update,
            _ => Self::Unconditional,
        }
    }
}

fn operation(headers: &HeaderMap) -> Result<Operation, Error> {
    let action = headers
        .get("x-amz-target")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix(wire::TARGET))
        .and_then(|value| value.strip_prefix('.'))
        .ok_or(Error::UnknownOperation)?;
    Operation::deserialize(
        serde::de::value::StrDeserializer::<serde::de::value::Error>::new(action),
    )
    .map_err(|_| Error::UnknownOperation)
}

impl Handler {
    async fn handle_operation(&self, request: ServiceRequest) -> Result<Option<Value>, Error> {
        let operation = operation(&request.headers)?;
        let content_type = request
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if request.method != Method::POST
            || request.body.len() > wire::BODY_LIMIT
            || !content_type.is_some_and(|value| value.eq_ignore_ascii_case(wire::CONTENT_TYPE))
        {
            return Err(Error::InvalidParameter);
        }
        let registry = self.registry.upgrade().ok_or(Error::Internal)?;
        let access = Access::new(&registry, &request)?;
        let condition = WriteCondition::from_headers(&request.headers);
        let scope = Scope {
            account: request.account_id,
            region: request.region,
        };
        if let Operation::PutDeliveryChannel = operation {
            recording::put_delivery_channel(
                &registry,
                self.store.clone(),
                scope,
                access,
                &request.body,
                condition,
            )
            .await?;
            return Ok(None);
        }
        self.store
            .clone()
            .execute(operation.writes(), move |store, connection| {
                dispatch(
                    store,
                    connection,
                    &scope,
                    &access,
                    operation,
                    &request.body,
                    condition,
                )
            })
            .await
    }
}

#[async_trait::async_trait]
impl NativeHandler for Handler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let request_id = request.request_id.clone();
        let mut response = match self.handle_operation(request).await {
            Ok(Some(value)) => (
                [(header::CONTENT_TYPE, wire::CONTENT_TYPE)],
                axum::Json(value),
            )
                .into_response(),
            Ok(None) => {
                (StatusCode::OK, [(header::CONTENT_TYPE, wire::CONTENT_TYPE)]).into_response()
            }
            Err(error) => return error.response(&request_id),
        };
        if let Ok(value) = http::HeaderValue::from_str(&request_id) {
            response.headers_mut().insert("x-amzn-requestid", value);
        }
        response
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    db: Arc<StateDb>,
) -> Result<(), String> {
    let cipher =
        StateCipher::from_env().map_err(|_| "AWS Config state encryption key unavailable")?;
    let store = Store::new(db, cipher)
        .map_err(|_| "AWS Config state initialization failed; check the database and master key")?;
    registry.register_native(
        ServiceName::new(SERVICE),
        ServiceMetadata::new(AwsProtocol::Json11, Some(wire::TARGET)),
        Arc::new(Handler {
            registry: Arc::downgrade(registry),
            store: Arc::new(store),
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests;
