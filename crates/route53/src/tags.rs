//! REST-XML resource tags for hosted zones and health checks.

use super::*;
use locallycloud_core::integration::authorization::AuthorizationRequest;
use locallycloud_core::integration::identity::trusted_role;
use locallycloud_core::integration::request_context::verified_request_context;
use locallycloud_core::integration::RequestIdentity;

const MAX_TAGS: usize = 50;
const MAX_KEY_CHARS: usize = 128;
const MAX_VALUE_CHARS: usize = 256;

#[derive(Clone, Copy)]
enum TaggedResource {
    Zone,
    HealthCheck,
}

impl TaggedResource {
    fn parse(kind: &str) -> Result<Self, Error> {
        match kind {
            "hostedzone" => Ok(Self::Zone),
            "healthcheck" => Ok(Self::HealthCheck),
            _ => Err(Error::invalid("Unsupported resource type for tags")),
        }
    }

    fn missing(self) -> Error {
        match self {
            Self::Zone => Error::no_zone(),
            Self::HealthCheck => Error::no_health_check(),
        }
    }

    fn tags<'a>(
        self,
        account: &'a Account,
        id: &str,
    ) -> Result<&'a BTreeMap<String, String>, Error> {
        match self {
            Self::Zone => account.zones.get(id).map(|zone| &zone.tags),
            Self::HealthCheck => account.health_checks.get(id).map(|check| &check.tags),
        }
        .ok_or_else(|| self.missing())
    }
}

impl Route53Service {
    pub(super) fn list_tags(
        &self,
        request: &ServiceRequest,
        kind: &str,
        id: &str,
    ) -> Result<Output, Error> {
        let resource = TaggedResource::parse(kind)?;
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let tags = accounts
            .get(&request.account_id)
            .ok_or_else(|| resource.missing())
            .and_then(|account| resource.tags(account, id));
        self.authorize_tags(
            request,
            "route53:ListTagsForResource",
            kind,
            id,
            tags.as_ref().ok().copied(),
            None,
        )?;
        let tags = tags?;
        let tags = tags
            .iter()
            .map(|(key, value)| {
                format!(
                    "<Tag><Key>{}</Key><Value>{}</Value></Tag>",
                    escape(key),
                    escape(value)
                )
            })
            .collect::<String>();
        Ok(Output::new(
            200,
            "ListTagsForResourceResponse",
            format!("<ResourceTagSet><ResourceType>{kind}</ResourceType><ResourceId>{}</ResourceId><Tags>{tags}</Tags></ResourceTagSet>", escape(id)),
        ))
    }

    pub(super) fn change_tags(
        &self,
        request: &ServiceRequest,
        kind: &str,
        id: &str,
    ) -> Result<Output, Error> {
        let account_id = request.account_id.as_str();
        let resource = TaggedResource::parse(kind)?;
        let root = parse_xml(&request.body, "ChangeTagsForResourceRequest")?;
        root.only(&["AddTags", "RemoveTagKeys"])?;
        let additions = parse_additions(root.one("AddTags")?)?;
        let removals = parse_removals(root.one("RemoveTagKeys")?)?;
        if additions.keys().any(|key| removals.contains(key.as_str())) {
            return Err(Error::invalid("A tag key cannot be both added and removed"));
        }

        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let existing = accounts
            .get(account_id)
            .ok_or_else(|| resource.missing())
            .and_then(|account| resource.tags(account, id));
        self.authorize_tags(
            request,
            "route53:ChangeTagsForResource",
            kind,
            id,
            existing.as_ref().ok().copied(),
            Some((&additions, &removals)),
        )?;
        let mut tags = existing?.clone();
        tags.retain(|key, _| !removals.contains(key.as_str()));
        tags.extend(additions);
        if tags.len() > MAX_TAGS {
            return Err(Error::new(
                "TooManyTags",
                400,
                "Resource tag limit exceeded",
            ));
        }
        match resource {
            TaggedResource::Zone => {
                drop(accounts);
                if let Some(store) = &self.persistence {
                    persistence::update_zone_tags(store, account_id, id, &tags)?;
                }
                self.accounts
                    .lock()
                    .map_err(|_| Error::internal())?
                    .get_mut(account_id)
                    .and_then(|account| account.zones.get_mut(id))
                    .ok_or_else(|| resource.missing())?
                    .tags = tags;
            }
            TaggedResource::HealthCheck => {
                let mut updated = accounts
                    .get(account_id)
                    .and_then(|account| account.health_checks.get(id))
                    .cloned()
                    .ok_or_else(|| resource.missing())?;
                drop(accounts);
                updated.tags = tags;
                if let Some(store) = &self.persistence {
                    persistence::update(&store.database, account_id, &updated)?;
                }
                *self
                    .accounts
                    .lock()
                    .map_err(|_| Error::internal())?
                    .get_mut(account_id)
                    .and_then(|account| account.health_checks.get_mut(id))
                    .ok_or_else(|| resource.missing())? = updated;
            }
        }
        Ok(Output::new(
            200,
            "ChangeTagsForResourceResponse",
            String::new(),
        ))
    }
    fn authorize_tags(
        &self,
        request: &ServiceRequest,
        action: &str,
        kind: &str,
        id: &str,
        existing: Option<&BTreeMap<String, String>>,
        change: Option<(&BTreeMap<String, String>, &BTreeSet<&str>)>,
    ) -> Result<(), Error> {
        let Some(registry) = &self.registry else {
            return Ok(());
        };
        let registry = registry.upgrade().ok_or_else(Error::internal)?;
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return Ok(());
        };
        if !evaluator.strict_sigv4_required() {
            return Ok(());
        }
        let mut context = verified_request_context(request);
        for (key, value) in existing.into_iter().flatten() {
            context
                .entry(format!("aws:resourcetag/{}", key.to_ascii_lowercase()))
                .or_default()
                .push(value.clone());
        }
        if let Some((additions, removals)) = change {
            let keys: Vec<_> = additions
                .keys()
                .map(String::as_str)
                .chain(removals.iter().copied())
                .map(str::to_owned)
                .collect();
            if !keys.is_empty() {
                context.insert("aws:tagkeys".into(), keys);
            }
            for (key, value) in additions {
                context
                    .entry(format!("aws:requesttag/{}", key.to_ascii_lowercase()))
                    .or_default()
                    .push(value.clone());
            }
        }
        evaluator
            .authorize(AuthorizationRequest {
                request_identity: RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                },
                delegated_identity: trusted_role(request),
                source_service: "route53".into(),
                action: action.into(),
                resource: format!("arn:aws:route53:::{kind}/{id}"),
                context,
            })
            .map_err(|_| Error::new("AccessDenied", 403, "Access denied"))
    }
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.chars().count() <= MAX_KEY_CHARS && !key.starts_with("aws:")
}

fn parse_additions(node: Option<&Node>) -> Result<BTreeMap<String, String>, Error> {
    let mut tags = BTreeMap::new();
    let Some(node) = node else {
        return Ok(tags);
    };
    node.only(&["Tag"])?;
    if node.children.len() > MAX_TAGS {
        return Err(Error::new(
            "TooManyTags",
            400,
            "Resource tag limit exceeded",
        ));
    }
    for tag in &node.children {
        tag.only(&["Key", "Value"])?;
        let key = tag.required_value("Key")?;
        let value = tag.value("Value")?.unwrap_or_default();
        if !valid_key(key) || value.chars().count() > MAX_VALUE_CHARS {
            return Err(Error::invalid("Invalid tag key or value"));
        }
        if tags.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(Error::invalid("Duplicate tag key"));
        }
    }
    Ok(tags)
}

fn parse_removals(node: Option<&Node>) -> Result<BTreeSet<&str>, Error> {
    let Some(node) = node else {
        return Ok(BTreeSet::new());
    };
    node.only(&["Key"])?;
    if node.children.len() > MAX_TAGS {
        return Err(Error::invalid("Too many tag keys"));
    }
    node.children
        .iter()
        .map(|key| {
            key.only(&[])?;
            if !valid_key(&key.text) {
                return Err(Error::invalid("Invalid tag key"));
            }
            Ok(key.text.as_str())
        })
        .collect()
}
