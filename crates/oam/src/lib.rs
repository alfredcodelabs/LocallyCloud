//! AWS OAM sink and link management. Links persist configuration, not telemetry.
mod store;

use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::Method;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::StateDb;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use store::{Key, Store};
use uuid::Uuid;

const SERVICE: &str = "oam";
const SINK: &str = "sink";
const LINK: &str = "link";
const SINKS_PER_REGION: i64 = 1;
const LINKS_PER_REGION: i64 = 5;
const SOURCES_PER_SINK: i64 = 100_000;
const SINK_PAGE_LIMIT: usize = 100;
const LINK_PAGE_LIMIT: usize = 5;
const SINK_NAME_LIMIT: usize = 255;
const LABEL_LIMIT: usize = 64;
const TAG_LIMIT: usize = 50;
const TAG_KEY_LIMIT: usize = 128;
const TAG_VALUE_LIMIT: usize = 256;
const RESOURCE_TYPE_LIMIT: usize = 50;
const BODY_LIMIT: usize = 64 * 1024;
const TOKEN_LIMIT: usize = 512;
const FILTER_LIMIT: usize = 2000;
const RESOURCE_TYPES_KEY: &str = "oam:ResourceTypes";

#[derive(Debug)]
enum Error {
    Invalid(&'static str),
    Missing(&'static str),
    NotFound,
    Conflict(&'static str),
    Quota,
    Denied,
    Unsupported(&'static str),
    Internal,
}

impl Error {
    fn response(self, request_id: &str) -> Response {
        let (code, message, status) = match self {
            Self::Invalid(field) => ("InvalidParameterException", format!("Invalid {field}"), 400),
            Self::Missing(field) => (
                "MissingRequiredParameterException",
                format!("Missing {field}"),
                400,
            ),
            Self::NotFound => (
                "ResourceNotFoundException",
                "Resource not found".into(),
                404,
            ),
            Self::Conflict(message) => ("ConflictException", message.into(), 409),
            Self::Quota => (
                "ServiceQuotaExceededException",
                "Resource quota exceeded".into(),
                429,
            ),
            Self::Denied => (
                "AccessDeniedException",
                "The request is not authorized".into(),
                403,
            ),
            Self::Unsupported(message) => ("UnsupportedOperation", message.into(), 501),
            Self::Internal => (
                "InternalServiceFault",
                "An internal error occurred".into(),
                500,
            ),
        };
        AwsError::new(code, message, status)
            .with_request_id(request_id)
            .render(AwsProtocol::RestJson)
            .into_response()
    }
}

#[derive(Clone, Copy)]
enum Operation {
    CreateSink,
    GetSink,
    DeleteSink,
    ListSinks,
    PutSinkPolicy,
    GetSinkPolicy,
    CreateLink,
    GetLink,
    UpdateLink,
    DeleteLink,
    ListLinks,
}

impl Operation {
    fn route(request: &ServiceRequest) -> Result<(Self, &str), Error> {
        if request.method != Method::POST || request.uri.query().is_some() {
            return Err(Error::Unsupported("Unsupported OAM operation"));
        }
        let operation = request
            .uri
            .path()
            .strip_prefix('/')
            .ok_or(Error::Unsupported("Unsupported OAM operation"))?;
        let op = match operation {
            "CreateSink" => Self::CreateSink,
            "GetSink" => Self::GetSink,
            "DeleteSink" => Self::DeleteSink,
            "ListSinks" => Self::ListSinks,
            "PutSinkPolicy" => Self::PutSinkPolicy,
            "GetSinkPolicy" => Self::GetSinkPolicy,
            "CreateLink" => Self::CreateLink,
            "GetLink" => Self::GetLink,
            "UpdateLink" => Self::UpdateLink,
            "DeleteLink" => Self::DeleteLink,
            "ListLinks" => Self::ListLinks,
            _ => return Err(Error::Unsupported("Unsupported OAM operation")),
        };
        Ok((op, operation))
    }

    fn writes(self) -> bool {
        matches!(
            self,
            Self::CreateSink
                | Self::DeleteSink
                | Self::PutSinkPolicy
                | Self::CreateLink
                | Self::UpdateLink
                | Self::DeleteLink
        )
    }
}

#[derive(Serialize, Deserialize)]
struct Sink {
    name: String,
    tags: BTreeMap<String, String>,
    policy: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Link {
    label: String,
    label_template: String,
    sink: String,
    types: Vec<String>,
    filters: Option<LinkConfiguration>,
    tags: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Filter {
    filter: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct LinkConfiguration {
    #[serde(skip_serializing_if = "Option::is_none")]
    log_group_configuration: Option<Filter>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric_configuration: Option<Filter>,
}

const RESOURCE_TYPES: &[(&str, &str)] = &[
    ("AWS::CloudWatch::Metric", "cloudwatch:Link"),
    ("AWS::Logs::LogGroup", "logs:Link"),
    ("AWS::XRay::Trace", "xray:Link"),
    (
        "AWS::ApplicationInsights::Application",
        "applicationinsights:Link",
    ),
    ("AWS::InternetMonitor::Monitor", "internetmonitor:Link"),
    (
        "AWS::ApplicationSignals::Service",
        "application-signals:Link",
    ),
    (
        "AWS::ApplicationSignals::ServiceLevelObjective",
        "application-signals:Link",
    ),
];

struct Request {
    body: Value,
    account: String,
    region: String,
    operation: Operation,
    authorization: Option<(Arc<dyn AuthorizationEvaluator>, AuthorizationRequest)>,
}

impl Request {
    fn scope<'a>(&'a self, kind: &'static str, id: &'a str) -> Key<'a> {
        Key {
            account: &self.account,
            region: &self.region,
            kind,
            id,
        }
    }

    fn authorization(
        &self,
        resource: &str,
        owner: &str,
    ) -> Option<(Arc<dyn AuthorizationEvaluator>, AuthorizationRequest)> {
        self.authorization.as_ref().map(|(evaluator, request)| {
            let mut request = request.clone();
            request.resource = resource.into();
            if resource != "*" {
                request
                    .context
                    .insert("aws:resourceaccount".into(), vec![owner.into()]);
            }
            (evaluator.clone(), request)
        })
    }

    fn authorize(
        &self,
        resource: &str,
        resource_tags: Option<&BTreeMap<String, String>>,
    ) -> Result<(), Error> {
        let Some((evaluator, mut request)) = self.authorization(resource, &self.account) else {
            return Ok(());
        };
        if let Some(tags) = resource_tags {
            apply_resource_tags(&mut request, tags);
        }
        evaluator.authorize(request).map_err(|_| Error::Denied)
    }

    fn authorize_create_tags(
        &self,
        resource: &str,
        tags: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        if tags.is_empty() {
            return Ok(());
        }
        let Some((evaluator, mut request)) = self.authorization(resource, &self.account) else {
            return Ok(());
        };
        request.action = "oam:TagResource".into();
        evaluator.authorize(request).map_err(|_| Error::Denied)
    }

    fn bound_authorization(
        &self,
        link: &Link,
        link_arn: &str,
        owner: &str,
        sink: &Sink,
    ) -> Result<(), Error> {
        let policy = sink.policy.as_deref().ok_or(Error::Denied)?;
        let (evaluator, mut identity) = self
            .authorization(link_arn, &self.account)
            .ok_or(Error::Denied)?;
        identity
            .context
            .insert(RESOURCE_TYPES_KEY.into(), link.types.clone());
        if matches!(self.operation, Operation::UpdateLink) {
            apply_resource_tags(&mut identity, &link.tags);
        } else {
            self.authorize_create_tags(link_arn, &link.tags)?;
        }
        evaluator
            .authorize(identity.clone())
            .map_err(|_| Error::Denied)?;
        for (kind, action) in RESOURCE_TYPES {
            if link.types.iter().any(|value| value == kind) {
                let mut dependency = identity.clone();
                dependency.action = (*action).into();
                dependency.resource = "*".into();
                evaluator.authorize(dependency).map_err(|_| Error::Denied)?;
            }
        }
        identity.resource = link.sink.clone();
        identity
            .context
            .insert("aws:resourceaccount".into(), vec![owner.into()]);
        apply_resource_tags(&mut identity, &sink.tags);
        evaluator
            .authorize_resource_policy(identity, Some(policy), owner)
            .map_err(|_| Error::Denied)
    }
}

fn apply_resource_tags(request: &mut AuthorizationRequest, tags: &BTreeMap<String, String>) {
    const PREFIX: &str = "aws:resourcetag/";
    request.context.retain(|name, _| !name.starts_with(PREFIX));
    for (key, value) in tags {
        request
            .context
            .insert(format!("{PREFIX}{key}"), vec![value.clone()]);
    }
}

fn arn(key: Key<'_>) -> String {
    format!(
        "arn:aws:oam:{}:{}:{}/{}",
        key.region, key.account, key.kind, key.id
    )
}

fn identifier<'a>(
    value: &'a str,
    kind: &str,
    region: &str,
) -> Result<(Option<&'a str>, &'a str), Error> {
    let (owner, id) = if value.starts_with("arn:") {
        let mut fields = value.splitn(6, ':');
        match (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) {
            (Some("arn"), Some("aws"), Some(SERVICE), Some(r), Some(account), Some(resource))
                if r == region
                    && account.len() == 12
                    && account.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                let (resource_kind, id) = resource.split_once('/').ok_or(Error::Invalid("ARN"))?;
                if kind != resource_kind {
                    return Err(Error::Invalid("ARN"));
                }
                (Some(account), id)
            }
            _ => return Err(Error::Invalid("ARN")),
        }
    } else {
        (None, value)
    };
    if Uuid::parse_str(id).is_err() {
        return Err(Error::Invalid("Identifier"));
    }
    Ok((owner, id))
}

fn required<'a>(body: &'a Value, field: &'static str) -> Result<&'a str, Error> {
    body.get(field)
        .ok_or(Error::Missing(field))?
        .as_str()
        .filter(|value| !value.is_empty())
        .ok_or(Error::Invalid(field))
}

fn fields(body: &Value, allowed: &[&str]) -> Result<(), Error> {
    if body
        .as_object()
        .is_none_or(|fields| fields.keys().any(|name| !allowed.contains(&name.as_str())))
    {
        return Err(Error::Invalid("request members"));
    }
    Ok(())
}

fn tags(body: &Value) -> Result<BTreeMap<String, String>, Error> {
    let Some(tags) = body.get("Tags") else {
        return Ok(BTreeMap::new());
    };
    let tags: BTreeMap<String, String> =
        serde_json::from_value(tags.clone()).map_err(|_| Error::Invalid("Tags"))?;
    if tags.len() > TAG_LIMIT
        || tags.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > TAG_KEY_LIMIT
                || value.len() > TAG_VALUE_LIMIT
                || key.starts_with("aws:")
        })
    {
        return Err(Error::Invalid("Tags"));
    }
    Ok(tags)
}

fn types(body: &Value) -> Result<Vec<String>, Error> {
    let types = body
        .get("ResourceTypes")
        .ok_or(Error::Missing("ResourceTypes"))?;
    let types: Vec<String> =
        serde_json::from_value(types.clone()).map_err(|_| Error::Invalid("ResourceTypes"))?;
    if types.is_empty()
        || types.len() > RESOURCE_TYPE_LIMIT
        || types
            .iter()
            .any(|kind| !RESOURCE_TYPES.iter().any(|(name, _)| kind == name))
    {
        return Err(Error::Invalid("ResourceTypes"));
    }
    Ok(types)
}

fn filters(body: &Value) -> Result<Option<LinkConfiguration>, Error> {
    let Some(filters) = body.get("LinkConfiguration") else {
        return Ok(None);
    };
    let filters: LinkConfiguration =
        serde_json::from_value(filters.clone()).map_err(|_| Error::Invalid("LinkConfiguration"))?;
    if [
        &filters.log_group_configuration,
        &filters.metric_configuration,
    ]
    .into_iter()
    .flatten()
    .any(|filter| filter.filter.is_empty() || filter.filter.len() > FILTER_LIMIT)
    {
        return Err(Error::Invalid("LinkConfiguration"));
    }
    Ok(Some(filters))
}

fn include_tags(body: &Value) -> Result<bool, Error> {
    // GetLink and GetSink include tags by default in the AWS API reference.
    body.get("IncludeTags")
        .map(|value| value.as_bool().ok_or(Error::Invalid("IncludeTags")))
        .unwrap_or(Ok(true))
}

fn sink_view(key: Key<'_>, sink: &Sink, tags: bool) -> Value {
    let mut value = json!({"Arn":arn(key),"Id":key.id,"Name":sink.name});
    if tags {
        value["Tags"] = json!(sink.tags);
    }
    value
}

fn link_view(key: Key<'_>, link: &Link, detail: bool, tags: bool) -> Value {
    let mut value = json!({"Arn":arn(key),"Id":key.id,"Label":link.label,"SinkArn":link.sink,"ResourceTypes":link.types});
    if detail {
        value["LabelTemplate"] = json!(link.label_template);
        if let Some(filters) = &link.filters {
            value["LinkConfiguration"] = json!(filters);
        }
    }
    if tags {
        value["Tags"] = json!(link.tags);
    }
    value
}

fn list(
    request: &Request,
    store: &Store,
    db: &Connection,
    kind: &'static str,
    limit: usize,
) -> Result<Value, Error> {
    fields(&request.body, &["MaxResults", "NextToken"])?;
    request.authorize("*", None)?;
    let limit = request.body.get("MaxResults").map_or(Ok(limit), |value| {
        value
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
            .filter(|value| (1..=limit).contains(value))
            .ok_or(Error::Invalid("MaxResults"))
    })?;
    let cursor = request
        .body
        .get("NextToken")
        .map(|value| {
            let encoded = value
                .as_str()
                .filter(|value| value.len() <= TOKEN_LIMIT)
                .ok_or(Error::Invalid("NextToken"))?;
            let bytes = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| Error::Invalid("NextToken"))?;
            let (account, region, token_kind, id): (String, String, String, String) =
                serde_json::from_slice(&bytes).map_err(|_| Error::Invalid("NextToken"))?;
            if account != request.account
                || region != request.region
                || token_kind != kind
                || Uuid::parse_str(&id).is_err()
            {
                return Err(Error::Invalid("NextToken"));
            }
            Ok(id)
        })
        .transpose()?
        .unwrap_or_default();
    let key = request.scope(kind, &cursor);
    let mut rows: Vec<(String, Value)> = if kind == SINK {
        store
            .list(db, key, limit + 1)?
            .into_iter()
            .map(|(id, sink): (String, Sink)| {
                let value = sink_view(Key { id: &id, ..key }, &sink, false);
                (id, value)
            })
            .collect()
    } else {
        store
            .list(db, key, limit + 1)?
            .into_iter()
            .map(|(id, link): (String, Link)| {
                let value = link_view(Key { id: &id, ..key }, &link, false, false);
                (id, value)
            })
            .collect()
    };
    let next = if rows.len() > limit {
        rows.truncate(limit);
        rows.last()
            .map(|(id, _)| serde_json::to_vec(&(key.account, key.region, key.kind, id)))
            .transpose()
            .map_err(|_| Error::Internal)?
            .map(|token| URL_SAFE_NO_PAD.encode(token))
    } else {
        None
    };
    let mut result = json!({"Items":rows.into_iter().map(|(_, value)| value).collect::<Vec<_>>()});
    if let Some(token) = next {
        result["NextToken"] = json!(token);
    }
    Ok(result)
}

fn create_sink(request: &Request, store: &Store, db: &Connection) -> Result<Value, Error> {
    fields(&request.body, &["Name", "Tags"])?;
    let name = required(&request.body, "Name")?;
    if name.len() > SINK_NAME_LIMIT
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
    {
        return Err(Error::Invalid("Name"));
    }
    let id = Uuid::new_v4().to_string();
    let key = request.scope(SINK, &id);
    let sink = Sink {
        name: name.into(),
        tags: tags(&request.body)?,
        policy: None,
    };
    request.authorize("*", None)?;
    request.authorize_create_tags(&arn(key), &sink.tags)?;
    if Store::count(db, key)? >= SINKS_PER_REGION {
        return Err(Error::Quota);
    }
    store.put(db, key, None, &sink)?;
    Ok(sink_view(key, &sink, true))
}

fn sink_operation(request: &Request, store: &Store, db: &Connection) -> Result<Value, Error> {
    use Operation::*;
    let (member, allowed): (&'static str, &[&str]) = match request.operation {
        GetSink => ("Identifier", &["Identifier", "IncludeTags"]),
        DeleteSink => ("Identifier", &["Identifier"]),
        GetSinkPolicy => ("SinkIdentifier", &["SinkIdentifier"]),
        PutSinkPolicy => ("SinkIdentifier", &["SinkIdentifier", "Policy"]),
        _ => return Err(Error::Internal),
    };
    fields(&request.body, allowed)?;
    let (owner, id) = identifier(required(&request.body, member)?, SINK, &request.region)?;
    if owner.is_some_and(|account| account != request.account) {
        return Err(Error::NotFound);
    }
    let key = request.scope(SINK, id);
    let resource = arn(key);
    let sink: Result<Sink, Error> = store.get(db, key);
    request.authorize(&resource, sink.as_ref().ok().map(|sink| &sink.tags))?;
    let mut sink = sink?;
    match request.operation {
        GetSink => Ok(sink_view(key, &sink, include_tags(&request.body)?)),
        DeleteSink => {
            if Store::attached(db, &resource)? {
                return Err(Error::Conflict("Sink has attached links"));
            }
            Store::delete(db, key)?;
            Ok(json!({}))
        }
        PutSinkPolicy => {
            let policy = required(&request.body, "Policy")?;
            let (evaluator, _) = request
                .authorization(&resource, &request.account)
                .ok_or(Error::Denied)?;
            evaluator
                .validate_oam_sink_policy(policy)
                .map_err(|_| Error::Invalid("Policy"))?;
            sink.policy = Some(policy.into());
            store.put(db, key, None, &sink)?;
            Ok(json!({"SinkArn":resource,"SinkId":id,"Policy":policy}))
        }
        GetSinkPolicy => {
            let policy = sink.policy.ok_or(Error::NotFound)?;
            Ok(json!({"SinkArn":resource,"SinkId":id,"Policy":policy}))
        }
        _ => Err(Error::Internal),
    }
}

fn save_link(
    request: &Request,
    store: &Store,
    db: &Connection,
    key: Key<'_>,
    link: &Link,
) -> Result<Value, Error> {
    let (owner, sink_id) = identifier(&link.sink, SINK, &request.region)?;
    let owner = owner
        .filter(|owner| *owner != request.account)
        .ok_or(Error::Invalid("SinkIdentifier"))?;
    let sink_key = Key {
        account: owner,
        region: &request.region,
        kind: SINK,
        id: sink_id,
    };
    let sink: Sink = store.get(db, sink_key).map_err(|error| {
        if matches!(error, Error::NotFound) {
            Error::Denied
        } else {
            error
        }
    })?;
    request.bound_authorization(link, &arn(key), owner, &sink)?;
    if matches!(request.operation, Operation::CreateLink) {
        if Store::source_attached(db, &request.account, &link.sink)? {
            return Err(Error::Conflict(
                "Source account is already attached to the sink",
            ));
        }
        if Store::count(db, key)? >= LINKS_PER_REGION
            || Store::attached_count(db, &link.sink)? >= SOURCES_PER_SINK
        {
            return Err(Error::Quota);
        }
    }
    store.put(db, key, Some(&link.sink), link)?;
    Ok(link_view(key, link, true, true))
}

fn create_link(request: &Request, store: &Store, db: &Connection) -> Result<Value, Error> {
    fields(
        &request.body,
        &[
            "LabelTemplate",
            "LinkConfiguration",
            "ResourceTypes",
            "SinkIdentifier",
            "Tags",
        ],
    )?;
    let label = required(&request.body, "LabelTemplate")?;
    if label.chars().count() > LABEL_LIMIT {
        return Err(Error::Invalid("LabelTemplate"));
    }
    if ["$AccountName", "$AccountEmail", "$AccountEmailNoDomain"]
        .iter()
        .any(|variable| label.contains(variable))
    {
        return Err(Error::Unsupported(
            "OAM account label variables are unsupported",
        ));
    }
    let link = Link {
        label: label.into(),
        label_template: label.into(),
        sink: required(&request.body, "SinkIdentifier")?.into(),
        types: types(&request.body)?,
        filters: filters(&request.body)?,
        tags: tags(&request.body)?,
    };
    let id = Uuid::new_v4().to_string();
    let key = request.scope(LINK, &id);
    save_link(request, store, db, key, &link)
}

fn link_operation(request: &Request, store: &Store, db: &Connection) -> Result<Value, Error> {
    use Operation::*;
    let allowed: &[&str] = match request.operation {
        GetLink => &["Identifier", "IncludeTags"],
        DeleteLink => &["Identifier"],
        UpdateLink => &["Identifier", "ResourceTypes", "LinkConfiguration"],
        _ => return Err(Error::Internal),
    };
    fields(&request.body, allowed)?;
    let (owner, id) = identifier(
        required(&request.body, "Identifier")?,
        LINK,
        &request.region,
    )?;
    if owner.is_some_and(|account| account != request.account) {
        return Err(Error::NotFound);
    }
    let key = request.scope(LINK, id);
    let link: Result<Link, Error> = store.get(db, key);
    if !matches!(request.operation, UpdateLink) || link.is_err() {
        request.authorize(&arn(key), link.as_ref().ok().map(|link| &link.tags))?;
    }
    let mut link = link?;
    match request.operation {
        GetLink => Ok(link_view(key, &link, true, include_tags(&request.body)?)),
        DeleteLink => {
            Store::delete(db, key)?;
            Ok(json!({}))
        }
        UpdateLink => {
            link.types = types(&request.body)?;
            if request.body.get("LinkConfiguration").is_some() {
                link.filters = filters(&request.body)?;
            }
            save_link(request, store, db, key, &link)
        }
        _ => Err(Error::Internal),
    }
}

struct Handler {
    store: Arc<Store>,
    registry: Weak<ServiceRegistry>,
}

impl Handler {
    async fn dispatch(&self, request: ServiceRequest) -> Result<Value, Error> {
        use Operation::*;
        let (operation, name) = Operation::route(&request)?;
        if request.body.len() > BODY_LIMIT {
            return Err(Error::Invalid("request size"));
        }
        let body = if request.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&request.body).map_err(|_| Error::Invalid("JSON body"))?
        };
        let evaluator = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")));
        let require_policy = matches!(operation, PutSinkPolicy | CreateLink | UpdateLink);
        let authorization = evaluator
            .as_ref()
            .filter(|evaluator| require_policy || evaluator.strict_sigv4_required())
            .map(|evaluator| {
                let (request_identity, delegated_identity) =
                    verified_caller(evaluator.as_ref(), &request).map_err(|_| Error::Denied)?;
                let mut context = verified_request_context(&request);
                if matches!(operation, CreateSink | CreateLink) {
                    let tags = tags(&body)?;
                    context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
                    for (key, value) in tags {
                        context.insert(format!("aws:requesttag/{key}"), vec![value]);
                    }
                }
                Ok::<_, Error>((
                    evaluator.clone(),
                    AuthorizationRequest {
                        request_identity,
                        delegated_identity,
                        source_service: SERVICE.into(),
                        action: format!("{SERVICE}:{name}"),
                        resource: String::new(),
                        context,
                    },
                ))
            })
            .transpose()?;
        if require_policy && authorization.is_none() {
            return Err(Error::Denied);
        }
        let request_id = request.request_id.clone();
        let name = name.to_owned();
        let request = Request {
            body,
            account: request.account_id,
            region: request.region,
            operation,
            authorization,
        };
        let outcome = self
            .store
            .clone()
            .execute(operation.writes(), move |store, db| match operation {
                CreateSink => create_sink(&request, store, db),
                ListSinks => list(&request, store, db, SINK, SINK_PAGE_LIMIT),
                GetSink | DeleteSink | PutSinkPolicy | GetSinkPolicy => {
                    sink_operation(&request, store, db)
                }
                CreateLink => create_link(&request, store, db),
                ListLinks => list(&request, store, db, LINK, LINK_PAGE_LIMIT),
                GetLink | DeleteLink | UpdateLink => link_operation(&request, store, db),
            })
            .await;
        if matches!(outcome, Err(Error::Internal)) {
            locallycloud_core::observability::log_service_error(
                SERVICE,
                Some(&name),
                &request_id,
                "oam_internal",
                500,
            );
        }
        outcome
    }
}

#[async_trait::async_trait]
impl NativeHandler for Handler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let request_id = request.request_id.clone();
        match self.dispatch(request).await {
            Ok(value) => axum::Json(value).into_response(),
            Err(error) => error.response(&request_id),
        }
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
) -> Result<(), &'static str> {
    let store = Store::new(state)
        .map_err(|_| "OAM state initialization failed; check the database and master key")?;
    registry.register_native(
        ServiceName::new(SERVICE),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(Handler {
            store: Arc::new(store),
            registry: Arc::downgrade(registry),
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests;
