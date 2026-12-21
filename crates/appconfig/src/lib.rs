//! Native AppConfig application management.
mod error;
mod store;

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use axum::response::{IntoResponse, Response};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{Method, StatusCode};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::integration::authorization::{verified_caller, AuthorizationRequest};
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use percent_encoding::percent_decode_str;
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::json;

use error::Error;
use store::{Scope, Store};

const SERVICE: &str = "appconfig";
const APPLICATION: &str = "application/";
const IAM: &str = "iam";
const MAX_NAME: usize = 64;
const MAX_DESCRIPTION: usize = 1024;
const MAX_PAGE: usize = 50;
const MAX_TOKEN: usize = 2048;
const MAX_TAGS: usize = 50;
const MAX_TAG_KEY: usize = 128;
const MAX_TAG_VALUE: usize = 256;
// Local request limit. All supported request fields fit, including JSON escapes.
const REQUEST_LIMIT: usize = 256 * 1024;

type Tags = BTreeMap<String, String>;

#[derive(Clone, Copy)]
enum Operation {
    ListApplications,
    CreateApplication,
    GetApplication,
    UpdateApplication,
    DeleteApplication,
    ListTagsForResource,
    TagResource,
    UntagResource,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::ListApplications => "ListApplications",
            Self::CreateApplication => "CreateApplication",
            Self::GetApplication => "GetApplication",
            Self::UpdateApplication => "UpdateApplication",
            Self::DeleteApplication => "DeleteApplication",
            Self::ListTagsForResource => "ListTagsForResource",
            Self::TagResource => "TagResource",
            Self::UntagResource => "UntagResource",
        }
    }

    fn mutates(self) -> bool {
        match self {
            Self::ListApplications | Self::GetApplication | Self::ListTagsForResource => false,
            Self::CreateApplication
            | Self::UpdateApplication
            | Self::DeleteApplication
            | Self::TagResource
            | Self::UntagResource => true,
        }
    }
}

fn route(method: &Method, path: &str) -> Result<(Operation, Option<String>), Error> {
    use Operation::*;
    let path: Vec<_> = path.splitn(4, '/').collect();
    let (operation, resource) = match (method, path.as_slice()) {
        (&Method::GET, ["", "applications"]) => (ListApplications, None),
        (&Method::POST, ["", "applications"]) => (CreateApplication, None),
        (&Method::GET, ["", "applications", id]) => (GetApplication, Some(*id)),
        (&Method::PATCH, ["", "applications", id]) => (UpdateApplication, Some(*id)),
        (&Method::DELETE, ["", "applications", id]) => (DeleteApplication, Some(*id)),
        (&Method::GET, ["", "tags", arn]) => (ListTagsForResource, Some(*arn)),
        (&Method::POST, ["", "tags", arn]) => (TagResource, Some(*arn)),
        (&Method::DELETE, ["", "tags", arn]) => (UntagResource, Some(*arn)),
        _ => return Err(Error::Unsupported),
    };
    let resource = resource
        .map(|value| {
            percent_decode_str(value)
                .decode_utf8()
                .map(|value| value.into_owned())
                .map_err(|_| Error::Invalid("The resource identifier must be UTF-8".into()))
        })
        .transpose()?;
    Ok((operation, resource))
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct CreateApplication {
    name: String,
    description: Option<String>,
    #[serde(default)]
    tags: Tags,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct UpdateApplication {
    name: Option<String>,
    description: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TagResource {
    tags: Tags,
}

fn body<T: DeserializeOwned>(request: &ServiceRequest) -> Result<T, Error> {
    serde_json::from_slice(&request.body)
        .map_err(|_| Error::Invalid("The request body is invalid".into()))
}

fn check_length(field: &str, value: &str, min: usize, max: usize) -> Result<(), Error> {
    if !(min..=max).contains(&value.chars().count()) || value.contains('\0') {
        return Err(Error::Invalid(format!(
            "{field} length must be between {min} and {max}"
        )));
    }
    Ok(())
}

fn validate_tags(tags: &Tags) -> Result<(), Error> {
    if tags.len() > MAX_TAGS {
        return Err(Error::Invalid(format!(
            "At most {MAX_TAGS} tags are allowed"
        )));
    }
    for (key, value) in tags {
        validate_tag_key(key)?;
        check_length("Tag value", value, 0, MAX_TAG_VALUE)?;
    }
    Ok(())
}

fn validate_tag_key(key: &str) -> Result<(), Error> {
    check_length("Tag key", key, 1, MAX_TAG_KEY)?;
    if key
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("aws:"))
    {
        return Err(Error::Invalid("The aws: tag prefix is reserved".into()));
    }
    Ok(())
}

fn describe(status: StatusCode, value: impl serde::Serialize) -> Result<Response, Error> {
    let value = serde_json::to_value(value).map_err(|_| Error::Internal)?;
    Ok((status, axum::Json(value)).into_response())
}

fn arn(scope: &Scope<'_>, id: &str) -> String {
    Arn::for_resource(
        SERVICE,
        scope.region,
        scope.account,
        &format!("{APPLICATION}{id}"),
    )
    .to_arn_string()
}

#[derive(Default)]
struct TagContext<'a> {
    existing: Option<&'a Tags>,
    requested: Option<&'a Tags>,
    removed: &'a [String],
}

struct Handler {
    registry: Weak<ServiceRegistry>,
    store: Arc<Store>,
}

impl Handler {
    fn authorize(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        resource: &str,
        tags: TagContext<'_>,
    ) -> Result<(), Error> {
        let Some(evaluator) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new(IAM)))
        else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        let denial = "The caller is not authorized to perform this AppConfig operation";
        let (request_identity, delegated_identity) = verified_caller(evaluator.as_ref(), request)
            .map_err(|_| Error::Denied(denial.into()))?;
        let mut context = verified_request_context(request);
        if resource != "*" {
            context.insert(
                "aws:resourceaccount".into(),
                vec![request.account_id.clone()],
            );
        }
        for (namespace, tags) in [
            ("aws:resourcetag", tags.existing),
            ("aws:requesttag", tags.requested),
        ] {
            for (key, value) in tags.into_iter().flatten() {
                context
                    .entry(format!("{namespace}/{}", key.to_ascii_lowercase()))
                    .or_default()
                    .push(value.clone());
            }
        }
        let tag_keys: Vec<_> = tags
            .requested
            .into_iter()
            .flat_map(|tags| tags.keys().cloned())
            .chain(tags.removed.iter().cloned())
            .collect();
        if !tag_keys.is_empty() {
            context.insert("aws:tagkeys".into(), tag_keys);
        }
        evaluator
            .authorize_explained(AuthorizationRequest {
                request_identity,
                delegated_identity,
                source_service: SERVICE.into(),
                action: format!("{SERVICE}:{}", operation.name()),
                resource: resource.into(),
                context,
            })
            .map_err(|error| Error::Denied(error.message_or(denial)))
    }

    fn collection(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        scope: &Scope<'_>,
    ) -> Result<Response, Error> {
        let mut connection = self.store.connection()?;
        if let Operation::CreateApplication = operation {
            let input: CreateApplication = body(request)?;
            check_length("Name", &input.name, 1, MAX_NAME)?;
            if let Some(description) = &input.description {
                check_length("Description", description, 0, MAX_DESCRIPTION)?;
            }
            validate_tags(&input.tags)?;
            self.authorize(
                request,
                operation,
                "*",
                TagContext {
                    requested: Some(&input.tags),
                    ..Default::default()
                },
            )?;
            let transaction = Store::transaction(&mut connection)?;
            let application = self.store.create(
                &transaction,
                scope,
                input.name,
                input.description,
                input.tags,
                |id, tags| {
                    if tags.is_empty() {
                        return Ok(());
                    }
                    // https://docs.aws.amazon.com/service-authorization/latest/reference/list_appconfig.html
                    self.authorize(
                        request,
                        Operation::TagResource,
                        &arn(scope, id),
                        TagContext {
                            requested: Some(tags),
                            ..Default::default()
                        },
                    )
                },
            )?;
            transaction.commit()?;
            return describe(StatusCode::CREATED, application);
        }
        self.authorize(request, operation, "*", TagContext::default())?;
        let (limit, after) = page(request, scope)?;
        let mut applications = self.store.list(&connection, scope, &after, limit + 1)?;
        let next = if applications.len() > limit {
            applications.truncate(limit);
            applications.last().map(|application| {
                URL_SAFE_NO_PAD.encode(format!(
                    "{}:{}:{}",
                    scope.account, scope.region, application.id
                ))
            })
        } else {
            None
        };
        match next {
            Some(token) => describe(
                StatusCode::OK,
                json!({"Items": applications, "NextToken": token}),
            ),
            None => describe(StatusCode::OK, json!({"Items": applications})),
        }
    }

    fn resource(
        &self,
        request: &ServiceRequest,
        operation: Operation,
        scope: &Scope<'_>,
        identifier: &str,
    ) -> Result<Response, Error> {
        use Operation::*;
        let (identifier, by_name) = match operation {
            ListTagsForResource | TagResource | UntagResource => {
                let arn = Arn::parse(identifier)
                    .map_err(|_| Error::Invalid("Invalid resource ARN".into()))?;
                if arn.account_id != scope.account
                    || arn.region != scope.region
                    || arn.service != SERVICE
                {
                    return Err(Error::NotFound);
                }
                let id = arn
                    .resource
                    .strip_prefix(APPLICATION)
                    .filter(|id| !id.contains('/'))
                    .ok_or(Error::Unsupported)?;
                (id.to_owned(), false)
            }
            GetApplication | UpdateApplication | DeleteApplication => (identifier.to_owned(), true),
            CreateApplication | ListApplications => return Err(Error::Internal),
        };
        check_length("ApplicationId", &identifier, 1, MAX_NAME)?;
        let mut connection = self.store.connection()?;
        // Authorize and write against the same resource version, including resource tags.
        let transaction = if operation.mutates() {
            Store::transaction(&mut connection)?
        } else {
            connection.transaction()?
        };
        let record = self.store.find(&transaction, scope, &identifier, by_name)?;
        let resource = arn(
            scope,
            record
                .as_ref()
                .map_or(&identifier, |entry| &entry.application.id),
        );

        let added = if matches!(operation, TagResource) {
            let input: crate::TagResource = body(request)?;
            validate_tags(&input.tags)?;
            Some(input.tags)
        } else {
            None
        };
        let removed = if matches!(operation, UntagResource) {
            untag_keys(request)?
        } else {
            Vec::new()
        };
        self.authorize(
            request,
            operation,
            &resource,
            TagContext {
                existing: record.as_ref().map(|entry| &entry.tags),
                requested: added.as_ref(),
                removed: &removed,
            },
        )?;
        let mut record = record.ok_or(Error::NotFound)?;
        let response = match operation {
            GetApplication => return describe(StatusCode::OK, record.application),
            ListTagsForResource => return describe(StatusCode::OK, json!({"Tags": record.tags})),
            UpdateApplication => {
                let input: crate::UpdateApplication = body(request)?;
                if let Some(name) = input.name {
                    check_length("Name", &name, 1, MAX_NAME)?;
                    record.application.name = name;
                }
                if let Some(description) = input.description {
                    check_length("Description", &description, 0, MAX_DESCRIPTION)?;
                    record.application.description = Some(description);
                }
                self.store.update(&transaction, scope, &record)?;
                describe(StatusCode::OK, record.application)?
            }
            DeleteApplication => {
                Store::delete(&transaction, scope, &record.application.id)?;
                StatusCode::NO_CONTENT.into_response()
            }
            TagResource | UntagResource => {
                for key in removed {
                    record.tags.remove(&key);
                }
                record.tags.extend(added.into_iter().flatten());
                validate_tags(&record.tags)?;
                self.store.update(&transaction, scope, &record)?;
                StatusCode::NO_CONTENT.into_response()
            }
            CreateApplication | ListApplications => return Err(Error::Internal),
        };
        transaction.commit()?;
        Ok(response)
    }
}

fn page(request: &ServiceRequest, scope: &Scope<'_>) -> Result<(usize, String), Error> {
    let mut limit = None;
    let mut next = None;
    for (key, value) in form_urlencoded::parse(request.uri.query().unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "max_results" if limit.is_none() => {
                limit = Some(
                    value
                        .parse::<usize>()
                        .ok()
                        .filter(|limit| (1..=MAX_PAGE).contains(limit))
                        .ok_or_else(|| {
                            Error::Invalid(format!("MaxResults must be between 1 and {MAX_PAGE}"))
                        })?,
                );
            }
            "next_token" if next.is_none() => {
                let invalid = || Error::Invalid("Invalid NextToken".into());
                check_length("NextToken", &value, 1, MAX_TOKEN)?;
                let bytes = URL_SAFE_NO_PAD
                    .decode(value.as_bytes())
                    .map_err(|_| invalid())?;
                let cursor = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
                let prefix = format!("{}:{}:", scope.account, scope.region);
                next = Some(
                    cursor
                        .strip_prefix(&prefix)
                        .filter(|id| {
                            id.len() == store::ID_LENGTH
                                && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                        .ok_or_else(invalid)?
                        .to_owned(),
                );
            }
            "max_results" | "next_token" => {
                return Err(Error::Invalid("Duplicate pagination parameter".into()))
            }
            _ => {}
        }
    }
    Ok((limit.unwrap_or(MAX_PAGE), next.unwrap_or_default()))
}

fn untag_keys(request: &ServiceRequest) -> Result<Vec<String>, Error> {
    let mut keys = Vec::new();
    for (key, value) in form_urlencoded::parse(request.uri.query().unwrap_or_default().as_bytes()) {
        if key == "tagKeys" {
            if keys.len() == MAX_TAGS {
                return Err(Error::Invalid(format!(
                    "At most {MAX_TAGS} tag keys are allowed"
                )));
            }
            validate_tag_key(&value)?;
            keys.push(value.into_owned());
        }
    }
    if keys.is_empty() {
        return Err(Error::Invalid("TagKeys is required".into()));
    }
    Ok(keys)
}

#[async_trait]
impl NativeHandler for Handler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let (operation, identifier) = match route(&request.method, request.uri.path()) {
            Ok(route) => route,
            Err(error) => return error.response(&request.request_id, None),
        };
        if request.body.len() > REQUEST_LIMIT {
            return Error::Invalid("The request body is too large".into())
                .response(&request.request_id, Some(operation.name()));
        }
        let request_id = request.request_id.clone();
        let handler = Self {
            registry: self.registry.clone(),
            store: self.store.clone(),
        };
        let outcome = tokio::task::spawn_blocking(move || {
            let scope = Scope {
                account: &request.account_id,
                region: &request.region,
            };
            match identifier {
                Some(id) => handler.resource(&request, operation, &scope, &id),
                None => handler.collection(&request, operation, &scope),
            }
        })
        .await
        .unwrap_or(Err(Error::Internal));
        let mut response =
            outcome.unwrap_or_else(|error| error.response(&request_id, Some(operation.name())));
        if let Ok(request_id) = request_id.parse() {
            response
                .headers_mut()
                .insert("x-amzn-requestid", request_id);
        }
        response
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
) -> Result<(), &'static str> {
    let cipher = StateCipher::from_env().map_err(|_| "AppConfig state key is unavailable")?;
    let store = Store::open(database, cipher).map_err(|_| "AppConfig state could not be opened")?;
    registry.register_native(
        ServiceName::new(SERVICE),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(Handler {
            registry: Arc::downgrade(registry),
            store: Arc::new(store),
        }),
    );
    Ok(())
}

#[cfg(test)]
mod tests;
