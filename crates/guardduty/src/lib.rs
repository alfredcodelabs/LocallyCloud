//! Native GuardDuty detector management. Detectors retain local configuration only.
mod error;
mod store;

use axum::response::{IntoResponse, Response};
use error::Error;
use http::{Method, Uri};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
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
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;

const SERVICE: &str = "guardduty";
const DETECTOR_ID_LEN: usize = 32;
const CLIENT_TOKEN_LIMIT: usize = 64;
const MAX_RESULTS: u16 = 50;
const TAG_LIMIT: usize = 50;
const TAG_KEY_LIMIT: usize = 128;
const TAG_VALUE_LIMIT: usize = 256;
const BODY_LIMIT: usize = 128 * 1024;
const SERVICE_ROLE: &str =
    "role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty";

type Tags = BTreeMap<String, String>;

#[derive(Clone, Copy)]
enum Operation<'a> {
    List,
    Create,
    Get(&'a str),
    Update(&'a str),
    Delete(&'a str),
}

impl<'a> Operation<'a> {
    fn route(method: &Method, path: &'a str) -> Result<Self, Error> {
        let operation = match (method, path.strip_prefix("/detector/")) {
            (&Method::GET, None) if path == "/detector" => Self::List,
            (&Method::POST, None) if path == "/detector" => Self::Create,
            (method, Some(id)) if !id.is_empty() && !id.contains('/') => {
                if !valid_id(id) {
                    return Err(Error::Invalid("detectorId"));
                }
                match *method {
                    Method::GET => Self::Get(id),
                    Method::POST => Self::Update(id),
                    Method::DELETE => Self::Delete(id),
                    _ => return Err(Error::Unsupported("this operation")),
                }
            }
            _ => return Err(Error::Unsupported("this operation")),
        };
        Ok(operation)
    }

    fn action(self) -> &'static str {
        match self {
            Self::List => "ListDetectors",
            Self::Create => "CreateDetector",
            Self::Get(_) => "GetDetector",
            Self::Update(_) => "UpdateDetector",
            Self::Delete(_) => "DeleteDetector",
        }
    }
}

fn valid_id(id: &str) -> bool {
    id.len() == DETECTOR_ID_LEN && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn validate_list(uri: &Uri) -> Result<(), Error> {
    let mut has_max_results = false;
    for (key, value) in form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "maxResults" => {
                if has_max_results
                    || !value
                        .parse::<u16>()
                        .is_ok_and(|size| (1..=MAX_RESULTS).contains(&size))
                {
                    return Err(Error::Invalid("maxResults"));
                }
                has_max_results = true;
            }
            "nextToken" => return Err(Error::Invalid("nextToken")),
            _ => {}
        }
    }
    Ok(())
}

fn validate_tags(tags: &Tags) -> Result<(), Error> {
    let invalid = tags.iter().any(|(key, value)| {
        key.is_empty()
            || key.len() > TAG_KEY_LIMIT
            || key.to_ascii_lowercase().starts_with("aws:")
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphabetic() || b"+-=._:/".contains(&byte))
            || value.chars().count() > TAG_VALUE_LIMIT
    });
    if tags.len() > TAG_LIMIT || invalid {
        return Err(Error::Invalid("tags"));
    }
    Ok(())
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Frequency {
    FifteenMinutes,
    OneHour,
    #[default]
    SixHours,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Settings {
    finding_publishing_frequency: Option<Frequency>,
    features: Option<Vec<Value>>,
    data_sources: Option<BTreeMap<String, Value>>,
}

impl Settings {
    fn validate(&self) -> Result<(), Error> {
        if self
            .features
            .as_ref()
            .is_some_and(|features| !features.is_empty())
        {
            return Err(Error::Unsupported("features"));
        }
        if self
            .data_sources
            .as_ref()
            .is_some_and(|sources| !sources.is_empty())
        {
            return Err(Error::Unsupported("dataSources"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Create {
    enable: bool,
    #[serde(default)]
    client_token: String,
    #[serde(default)]
    tags: Tags,
    #[serde(flatten)]
    settings: Settings,
}

impl Create {
    fn parse(body: &[u8]) -> Result<Self, Error> {
        let input: Self =
            serde_json::from_slice(body).map_err(|_| Error::Invalid("request body"))?;
        if input.client_token.chars().count() > CLIENT_TOKEN_LIMIT {
            return Err(Error::Invalid("clientToken"));
        }
        validate_tags(&input.tags)?;
        input.settings.validate()?;
        Ok(input)
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    enable: Option<bool>,
    #[serde(flatten)]
    settings: Settings,
}

#[derive(Serialize, Deserialize)]
struct Detector {
    id: String,
    client_token: String,
    tags: Tags,
    enable: bool,
    frequency: Frequency,
    created_at: String,
    updated_at: String,
}

impl Detector {
    fn new(id: String, input: Create) -> Result<Self, Error> {
        let created_at = timestamp()?;
        Ok(Self {
            id,
            client_token: input.client_token,
            tags: input.tags,
            enable: input.enable,
            frequency: input
                .settings
                .finding_publishing_frequency
                .unwrap_or_default(),
            updated_at: created_at.clone(),
            created_at,
        })
    }

    fn update(&mut self, input: Update) -> Result<bool, Error> {
        if input.enable.is_none() && input.settings.finding_publishing_frequency.is_none() {
            return Ok(false);
        }
        self.enable = input.enable.unwrap_or(self.enable);
        self.frequency = input
            .settings
            .finding_publishing_frequency
            .unwrap_or(self.frequency);
        self.updated_at = timestamp()?;
        Ok(true)
    }

    fn output(self, partition: &str, account: &str) -> Value {
        json!({
            "createdAt": self.created_at,
            "updatedAt": self.updated_at,
            "findingPublishingFrequency": self.frequency,
            "serviceRole": format!("arn:{partition}:iam::{account}:{SERVICE_ROLE}"),
            "status": if self.enable { "ENABLED" } else { "DISABLED" },
            "tags": self.tags,
        })
    }
}

fn timestamp() -> Result<String, Error> {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .map_err(|_| Error::Internal)
}

struct Authorization {
    evaluator: Arc<dyn AuthorizationEvaluator>,
    input: AuthorizationRequest,
}

impl Authorization {
    fn authorize(
        &self,
        action: &str,
        resource: &str,
        account: &str,
        request_tags: Option<&Tags>,
        resource_tags: Option<&Tags>,
    ) -> Result<(), Error> {
        let mut request = self.input.clone();
        request.action = format!("{SERVICE}:{action}");
        request.resource = resource.to_owned();
        if resource != "*" {
            request
                .context
                .insert("aws:resourceaccount".into(), vec![account.to_owned()]);
        }
        if let Some(tags) = request_tags.filter(|tags| !tags.is_empty()) {
            request
                .context
                .insert("aws:tagkeys".into(), tags.keys().cloned().collect());
            for (key, value) in tags {
                request
                    .context
                    .insert(format!("aws:requesttag/{key}"), vec![value.clone()]);
            }
        }
        if let Some(tags) = resource_tags {
            for (key, value) in tags {
                request
                    .context
                    .insert(format!("aws:resourcetag/{key}"), vec![value.clone()]);
            }
        }
        self.evaluator.authorize(request).map_err(|_| Error::Denied)
    }
}

struct Scope {
    account: String,
    region: String,
    authorization: Option<Authorization>,
}

impl Scope {
    fn partition(&self) -> &'static str {
        if self.region.starts_with("cn-") {
            "aws-cn"
        } else if self.region.starts_with("us-gov-") {
            "aws-us-gov"
        } else {
            "aws"
        }
    }

    fn arn(&self, id: &str) -> String {
        format!(
            "arn:{}:{SERVICE}:{}:{}:detector/{id}",
            self.partition(),
            self.region,
            self.account
        )
    }

    fn authorize(
        &self,
        action: &str,
        resource: &str,
        request_tags: Option<&Tags>,
        resource_tags: Option<&Tags>,
    ) -> Result<(), Error> {
        match &self.authorization {
            Some(auth) => {
                auth.authorize(action, resource, &self.account, request_tags, resource_tags)
            }
            None => Ok(()),
        }
    }

    fn get(&self, store: &Store, db: &Connection) -> Result<Option<Detector>, Error> {
        store.get(db, &self.account, &self.region)
    }

    fn put(&self, store: &Store, db: &Connection, detector: &Detector) -> Result<(), Error> {
        store.put(db, &self.account, &self.region, detector)
    }

    fn load(
        &self,
        store: &Store,
        db: &Connection,
        operation: &str,
        id: &str,
    ) -> Result<Detector, Error> {
        let detector = self.get(store, db)?.filter(|detector| detector.id == id);
        let tags = detector.as_ref().map(|detector| &detector.tags);
        self.authorize(operation, &self.arn(id), None, tags)?;
        detector.ok_or(Error::MissingDetector)
    }

    fn create(
        &self,
        store: &Store,
        db: &Connection,
        action: &str,
        input: Create,
    ) -> Result<Value, Error> {
        let existing = self.get(store, db)?;
        self.authorize(
            action,
            "*",
            Some(&input.tags),
            existing.as_ref().map(|item| &item.tags),
        )?;
        let id = existing.as_ref().map_or_else(
            || Uuid::new_v4().simple().to_string(),
            |item| item.id.clone(),
        );
        if !input.tags.is_empty() {
            self.authorize("TagResource", &self.arn(&id), Some(&input.tags), None)?;
        }
        if let Some(existing) = existing {
            if !input.client_token.is_empty() && input.client_token == existing.client_token {
                return Ok(json!({"detectorId": id}));
            }
            return Err(Error::DetectorExists);
        }
        let detector = Detector::new(id, input)?;
        self.put(store, db, &detector)?;
        Ok(json!({"detectorId": detector.id}))
    }
}

struct Handler {
    store: Arc<Store>,
    registry: Weak<ServiceRegistry>,
}

impl Handler {
    async fn dispatch(
        &self,
        request: ServiceRequest,
        operation: Operation<'_>,
    ) -> Result<Option<Value>, Error> {
        if request.body.len() > BODY_LIMIT {
            return Err(Error::Invalid("request size"));
        }
        let authorization = self
            .registry
            .upgrade()
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .filter(|evaluator| evaluator.strict_sigv4_required())
            .map(|evaluator| {
                let (request_identity, delegated_identity) =
                    verified_caller(evaluator.as_ref(), &request).map_err(|_| Error::Denied)?;
                Ok::<_, Error>(Authorization {
                    evaluator,
                    input: AuthorizationRequest {
                        request_identity,
                        delegated_identity,
                        source_service: SERVICE.into(),
                        action: String::new(),
                        resource: String::new(),
                        context: verified_request_context(&request),
                    },
                })
            })
            .transpose()?;
        let scope = Scope {
            account: request.account_id,
            region: request.region,
            authorization,
        };
        let store = self.store.clone();
        let action = operation.action();
        match operation {
            Operation::List => {
                scope.authorize(action, "*", None, None)?;
                validate_list(&request.uri)?;
                store
                    .execute(false, move |store, db| {
                        let ids: Vec<_> = scope
                            .get(store, db)?
                            .into_iter()
                            .map(|detector| detector.id)
                            .collect();
                        Ok(Some(json!({"detectorIds": ids})))
                    })
                    .await
            }
            Operation::Create => {
                let input = Create::parse(&request.body)?;
                store
                    .execute(true, move |store, db| {
                        scope.create(store, db, action, input).map(Some)
                    })
                    .await
            }
            Operation::Get(id) => {
                let id = id.to_owned();
                store
                    .execute(false, move |store, db| {
                        let detector = scope.load(store, db, action, &id)?;
                        Ok(Some(detector.output(scope.partition(), &scope.account)))
                    })
                    .await
            }
            Operation::Update(id) => {
                let id = id.to_owned();
                let input = if request.body.is_empty() {
                    Update::default()
                } else {
                    serde_json::from_slice(&request.body)
                        .map_err(|_| Error::Invalid("request body"))?
                };
                input.settings.validate()?;
                store
                    .execute(true, move |store, db| {
                        let mut detector = scope.load(store, db, action, &id)?;
                        if detector.update(input)? {
                            scope.put(store, db, &detector)?;
                        }
                        Ok(None)
                    })
                    .await
            }
            Operation::Delete(id) => {
                let id = id.to_owned();
                store
                    .execute(true, move |store, db| {
                        scope.load(store, db, action, &id)?;
                        Store::delete(db, &scope.account, &scope.region)?;
                        Ok(None)
                    })
                    .await
            }
        }
    }
}

#[async_trait::async_trait]
impl NativeHandler for Handler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let request_id = request.request_id.clone();
        let path = request.uri.path().to_owned();
        let operation = Operation::route(&request.method, &path);
        let (action, outcome) = match operation {
            Ok(operation) => (
                Some(operation.action()),
                self.dispatch(request, operation).await,
            ),
            Err(error) => (None, Err(error)),
        };
        match outcome {
            Ok(Some(result)) => axum::Json(result).into_response(),
            Ok(None) => http::StatusCode::OK.into_response(),
            Err(error) => {
                if matches!(error, Error::Internal) {
                    locallycloud_core::observability::log_service_error(
                        SERVICE,
                        action,
                        &request_id,
                        "guardduty_internal",
                        500,
                    );
                }
                error.response(&request_id)
            }
        }
    }

    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let account = account.to_owned();
        self.store
            .clone()
            .execute(false, move |_, db| Store::regions(db, &account))
            .await
            .map_err(|_| "GuardDuty detector inventory unavailable")
    }
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    db: Arc<StateDb>,
) -> Result<(), &'static str> {
    let cipher = StateCipher::from_env().map_err(|_| "GuardDuty master key unavailable")?;
    let store = Store::new(db, cipher)
        .map_err(|_| "GuardDuty state initialization failed; check the database and master key")?;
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
