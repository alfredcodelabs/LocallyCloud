use crate::error::RamError;
use crate::model::*;
use crate::protocol::{self, Operation, ResourceOwner, Route};
use crate::store::{RamStore, TokenKey};
use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http::{HeaderValue, Method};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::authorization::{
    verified_caller, AuthorizationEvaluator, AuthorizationRequest,
};
use locallycloud_core::integration::sharing::{
    OrganizationFeatureSet, OrganizationMembership, OrganizationsApi, ResourceSharingApi,
    ShareableSubnet, SharedResource, SharingError,
};
use locallycloud_core::integration::RequestIdentity;
use locallycloud_core::registry::{ServiceName, ServiceRegistry};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};
use std::time::{SystemTime, UNIX_EPOCH};

mod mutations;
mod reads;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy)]
enum AssociationAction {
    Associate,
    Disassociate,
}

#[derive(Clone)]
pub(crate) struct RamHandler {
    registry: Weak<ServiceRegistry>,
    store: Arc<RamStore>,
}

impl RamHandler {
    pub(crate) fn new(registry: Weak<ServiceRegistry>, store: Arc<RamStore>) -> Self {
        Self { registry, store }
    }
    fn registry(&self) -> Result<Arc<ServiceRegistry>, RamError> {
        self.registry.upgrade().ok_or(RamError::Unavailable)
    }
    fn organizations(&self) -> Result<Arc<dyn OrganizationsApi>, RamError> {
        self.registry()?
            .organizations_api(&ServiceName::new("organizations"))
            .ok_or(RamError::Unavailable)
    }
    fn evaluator(&self) -> Result<Arc<dyn AuthorizationEvaluator>, RamError> {
        self.registry()?
            .authorization_evaluator(&ServiceName::new("iam"))
            .ok_or(RamError::Unavailable)
    }
    fn membership(&self, account: &str) -> Result<OrganizationMembership, RamError> {
        self.organizations()?
            .organization_for_account(account)?
            .ok_or(RamError::NotPermitted)
    }
    fn organization_ready(&self, membership: &OrganizationMembership) -> Result<bool, RamError> {
        if membership.feature_set != OrganizationFeatureSet::All
            || !self.store.enabled(
                &membership.organization_id,
                &membership.management_account_id,
            )?
        {
            return Ok(false);
        }
        Ok(self
            .organizations()?
            .service_access_enabled(&membership.organization_id, SERVICE_PRINCIPAL)?
            && self
                .evaluator()?
                .service_linked_role_exists(&membership.management_account_id, SERVICE_PRINCIPAL)?)
    }
    fn authorization(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: &str,
        extra: BTreeMap<String, Vec<String>>,
    ) -> Result<AuthorizationRequest, RamError> {
        let evaluator = self.evaluator()?;
        let (request_identity, delegated_identity) = if evaluator.strict_sigv4_required() {
            verified_caller(evaluator.as_ref(), request)?
        } else {
            (
                RequestIdentity {
                    account_id: request.account_id.clone(),
                    access_key_id: request
                        .headers
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(RequestIdentity::access_key_from_authorization),
                    arn: None,
                },
                locallycloud_core::integration::identity::trusted_role(request),
            )
        };
        let mut context =
            locallycloud_core::integration::request_context::verified_request_context(request);
        let resource_account = locallycloud_core::integration::arn::Arn::parse(resource)
            .ok()
            .filter(|arn| arn.has_valid_account())
            .map_or_else(|| request.account_id.clone(), |arn| arn.account_id);
        context.insert("aws:resourceaccount".into(), vec![resource_account]);
        context.extend(extra);
        Ok(AuthorizationRequest {
            request_identity,
            delegated_identity,
            source_service: "ram".into(),
            action: action.into(),
            resource: resource.into(),
            context,
        })
    }
    fn authorize(
        &self,
        request: &ServiceRequest,
        action: &str,
        resource: &str,
        extra: BTreeMap<String, Vec<String>>,
    ) -> Result<(), RamError> {
        self.evaluator()?
            .authorize_explained(self.authorization(request, action, resource, extra)?)
            .map_err(Into::into)
    }
    fn authorize_operation(
        &self,
        request: &ServiceRequest,
        route: Route,
        resource: &str,
        extra: BTreeMap<String, Vec<String>>,
    ) -> Result<(), RamError> {
        self.authorize(request, &format!("ram:{}", route.name), resource, extra)
    }
    fn owned_key(&self, request: &ServiceRequest, arn: &str) -> Result<ShareKey, RamError> {
        let key = ShareKey::parse(arn)?;
        if key.account != request.account_id || key.region != request.region {
            return Err(RamError::UnknownResource);
        }
        Ok(key)
    }
    fn validate_principals(
        &self,
        owner: &OrganizationMembership,
        values: &[String],
    ) -> Result<BTreeSet<Principal>, RamError> {
        if values.len() > MAX_ASSOCIATIONS_PER_SHARE {
            return Err(RamError::ResourceLimit);
        }
        let directory = self.organizations()?;
        let mut principals = BTreeSet::new();
        for value in values {
            let principal = Principal::parse(value)?;
            match &principal {
                Principal::Account(account) => {
                    let member = directory
                        .organization_for_account(account)?
                        .ok_or(RamError::NotPermitted)?;
                    if member.organization_id != owner.organization_id {
                        return Err(RamError::NotPermitted);
                    }
                }
                Principal::Organization {
                    id,
                    arn,
                    management_account,
                } => {
                    if id != &owner.organization_id
                        || arn != &owner.organization_arn
                        || management_account != &owner.management_account_id
                    {
                        return Err(RamError::NotPermitted);
                    }
                }
            }
            principals.insert(principal);
        }
        Ok(principals)
    }
    fn validate_resources(
        &self,
        request: &ServiceRequest,
        resources: &[String],
    ) -> Result<ValidatedResources, RamError> {
        if resources.len() > MAX_RESOURCES_PER_CALL {
            return Err(RamError::ResourceLimit);
        }
        let mut validated = ValidatedResources {
            kind: None,
            parameters: BTreeMap::new(),
            subnets: Vec::new(),
        };
        for resource in resources {
            let (kind, id) = resource_arn(resource, &request.account_id, &request.region)?;
            if validated.kind.is_some_and(|previous| previous != kind) {
                return Err(RamError::Unsupported("mixed resource types in one share"));
            }
            validated.kind = Some(kind);
            match kind {
                ResourceKind::Subnet => {
                    self.authorize(request, "ec2:DescribeSubnets", "*", BTreeMap::new())?;
                    self.authorize(request, "ec2:DescribeVpcs", "*", BTreeMap::new())?;
                    let inventory = self
                        .registry()?
                        .subnet_inventory(&ServiceName::new("ec2"))
                        .ok_or(RamError::Unavailable)?;
                    let subnet = inventory
                        .subnet(&request.account_id, &request.region, &id)?
                        .ok_or(RamError::UnknownResource)?;
                    if subnet.arn != *resource
                        || subnet.owner_account_id != request.account_id
                        || subnet.region != request.region
                        || subnet.subnet_id != id
                    {
                        return Err(RamError::UnknownResource);
                    }
                    if subnet.is_default_vpc {
                        return Err(RamError::NotPermitted);
                    }
                    validated.subnets.push(subnet);
                }
                ResourceKind::Parameter => {
                    self.authorize(request, "ssm:DescribeParameters", "*", BTreeMap::new())?;
                    self.authorize(
                        request,
                        "ssm:GetResourcePolicies",
                        resource,
                        BTreeMap::new(),
                    )?;
                    self.authorize(request, "ssm:PutResourcePolicy", resource, BTreeMap::new())?;
                    let inventory = self
                        .registry()?
                        .parameter_inventory(&ServiceName::new("ssm"))
                        .ok_or(RamError::Unavailable)?;
                    let parameter = inventory
                        .parameter(&request.account_id, &request.region, &id)?
                        .ok_or(RamError::UnknownResource)?;
                    if parameter.arn != *resource
                        || parameter.owner_account_id != request.account_id
                        || parameter.region != request.region
                    {
                        return Err(RamError::UnknownResource);
                    }
                    if !parameter.advanced {
                        return Err(RamError::NotPermitted);
                    }
                    validated
                        .parameters
                        .insert(resource.clone(), parameter.generation);
                }
            }
        }
        Ok(validated)
    }
    fn eligible(
        &self,
        share: &ResourceShare,
        participant: &str,
        member: &OrganizationMembership,
    ) -> Result<bool, RamError> {
        if share.permission == ManagedPermission::None
            || share.key.account == participant
            || share.organization_id != member.organization_id
            || share.management_account != member.management_account_id
            || !self.organization_ready(member)?
        {
            return Ok(false);
        }
        let Some(owner) = self
            .organizations()?
            .organization_for_account(&share.key.account)?
        else {
            return Ok(false);
        };
        if owner.organization_id != share.organization_id
            || owner.management_account_id != share.management_account
        {
            return Ok(false);
        }
        Ok(share.principals.iter().any(|principal| match principal {
            Principal::Account(account) => account == participant,
            Principal::Organization {
                arn,
                id,
                management_account,
            } => {
                arn == &member.organization_arn
                    && id == &member.organization_id
                    && management_account == &member.management_account_id
            }
        }))
    }
    fn visible_keys(
        &self,
        request: &ServiceRequest,
        owner: &ResourceOwner,
    ) -> Result<Vec<ShareKey>, RamError> {
        match owner {
            ResourceOwner::Own => self.store.owner_keys(&request.account_id, &request.region),
            ResourceOwner::Other => {
                let Some(member) = self
                    .organizations()?
                    .organization_for_account(&request.account_id)?
                else {
                    return Ok(Vec::new());
                };
                let candidates = self.store.recipient_keys(
                    &request.account_id,
                    &request.region,
                    &member.organization_id,
                )?;
                let mut keys = Vec::new();
                for key in candidates {
                    if let Some(share) = self.store.share(&key)? {
                        if self.eligible(&share, &request.account_id, &member)? {
                            keys.push(key);
                        }
                    }
                }
                Ok(keys)
            }
        }
    }
    fn process(&self, request: ServiceRequest, route: Route) -> Result<Value, RamError> {
        if request.body.len() > MAX_BODY_BYTES {
            return Err(RamError::Safeguard);
        }
        let body = if request.method == Method::DELETE {
            if !request.body.is_empty() {
                return Err(RamError::InvalidParameter);
            }
            let mut map = serde_json::Map::new();
            for (key, value) in form_urlencoded::parse(request.uri.query().unwrap_or("").as_bytes())
            {
                if !matches!(key.as_ref(), "resourceShareArn" | "clientToken")
                    || map
                        .insert(key.into_owned(), Value::String(value.into_owned()))
                        .is_some()
                {
                    return Err(RamError::InvalidParameter);
                }
            }
            Value::Object(map)
        } else {
            if request.uri.query().is_some() {
                return Err(RamError::InvalidParameter);
            }
            if let Some(content_type) = request.headers.get(http::header::CONTENT_TYPE) {
                if !content_type
                    .to_str()
                    .ok()
                    .and_then(|v| v.split(';').next())
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
                {
                    return Err(RamError::InvalidParameter);
                }
            }
            if request.body.is_empty() {
                json!({})
            } else {
                serde_json::from_slice::<Value>(&request.body)
                    .map_err(|_| RamError::InvalidParameter)?
            }
        };
        if !body.is_object() {
            return Err(RamError::InvalidParameter);
        }
        match route.operation {
            Operation::EnableSharingWithAwsOrganization => self.enable(&request, route, &body),
            Operation::CreateResourceShare => self.create(&request, route, &body),
            Operation::AssociateResourceShare => {
                self.associate(&request, route, &body, AssociationAction::Associate)
            }
            Operation::DisassociateResourceShare => {
                self.associate(&request, route, &body, AssociationAction::Disassociate)
            }
            Operation::UpdateResourceShare => self.update(&request, route, &body),
            Operation::DeleteResourceShare => self.delete(&request, route, &body),
            Operation::GetResourceShares => self.get_shares(&request, route, &body),
            Operation::GetResourceShareAssociations => self.associations(&request, route, &body),
            Operation::ListResources => self.list_resources(&request, route, &body),
            Operation::ListPrincipals => self.list_principals(&request, route, &body),
            Operation::ListPermissions => self.list_permissions(&request, route, &body),
            Operation::ListResourceSharePermissions => {
                self.share_permissions(&request, route, &body)
            }
            Operation::GetPermission => self.get_permission(&request, route, &body),
            Operation::ListResourceTypes => self.resource_types(&request, route, &body),
            Operation::GetResourcePolicies => self.resource_policies(&request, route, &body),
            Operation::TagResource => self.tag(&request, route, &body),
            Operation::UntagResource => self.untag(&request, route, &body),
            Operation::AssociateResourceSharePermission => {
                self.permission_associate(&request, route, &body)
            }
            Operation::DisassociateResourceSharePermission => {
                self.permission_disassociate(&request, route, &body)
            }
            Operation::GetResourceShareInvitations => self.invitations(&request, route, &body),
        }
    }
}

#[async_trait]
impl NativeHandler for RamHandler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let request_id = request.request_id.clone();
        let handler = self.clone();
        let route = match protocol::route(&request.method, request.uri.path()) {
            Ok(route) => route,
            Err(error) => return error.response(&request_id),
        };
        match tokio::task::spawn_blocking(move || handler.process(request, route)).await {
            Ok(Ok(body)) => {
                let mut response = Response::new(Body::from(body.to_string()));
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                if let Ok(value) = HeaderValue::from_str(&request_id) {
                    response.headers_mut().insert("x-amzn-requestid", value);
                }
                response
            }
            Ok(Err(error)) => {
                if matches!(error, RamError::Internal | RamError::Unavailable) {
                    tracing::warn!(
                        service = "ram",
                        operation = route.name,
                        request_id,
                        cause_code = "state_or_capability_unavailable",
                        "RAM operation could not complete"
                    );
                }
                error.response(&request_id)
            }
            Err(_) => {
                tracing::error!(
                    service = "ram",
                    operation = route.name,
                    request_id,
                    cause_code = "worker_failed",
                    "RAM operation could not complete"
                );
                RamError::Internal.response(&request_id)
            }
        }
    }
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let store = self.store.clone();
        let account = account.to_owned();
        tokio::task::spawn_blocking(move || store.regions(&account))
            .await
            .map_err(|_| "RAM inventory unavailable")?
            .map_err(|_| "RAM inventory unavailable")
    }
}

impl ResourceSharingApi for RamHandler {
    fn is_shared(
        &self,
        resource_arn: &str,
        owner_account: &str,
        participant: &str,
    ) -> Result<bool, SharingError> {
        let result = (|| {
            if !valid_account(owner_account) || !valid_account(participant) {
                return Err(RamError::InvalidParameter);
            }
            let Some(member) = self
                .organizations()?
                .organization_for_account(participant)?
            else {
                return Ok(false);
            };
            for key in self.store.resource_keys(resource_arn)? {
                if key.account != owner_account {
                    continue;
                }
                if let Some(share) = self.store.share(&key)? {
                    if share.permission == ManagedPermission::Subnet
                        && share.resources.contains(resource_arn)
                        && self.eligible(&share, participant, &member)?
                    {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        })();
        result.map_err(sharing_error)
    }
    fn parameter_grant(
        &self,
        arn: &str,
        owner: &str,
        participant: &str,
        generation: &str,
    ) -> Result<Option<locallycloud_core::integration::sharing::ParameterShareGrant>, SharingError>
    {
        (|| {
            if !valid_account(owner) || !valid_account(participant) {
                return Err(RamError::InvalidParameter);
            }
            let parsed = locallycloud_core::integration::arn::Arn::parse(arn)
                .map_err(|_| RamError::MalformedArn)?;
            let (kind, _) = resource_arn(arn, owner, &parsed.region)?;
            if kind != ResourceKind::Parameter {
                return Err(RamError::InvalidParameter);
            }
            let Some(member) = self
                .organizations()?
                .organization_for_account(participant)?
            else {
                return Ok(None);
            };
            for key in self.store.resource_keys(arn)? {
                if key.account != owner {
                    continue;
                }
                if let Some(share) = self.store.share(&key)? {
                    if share.permission == ManagedPermission::SsmParameterReadOnly
                        && share.resources.contains(arn)
                        && share
                            .parameter_generations
                            .get(arn)
                            .is_some_and(|stored| stored == generation)
                        && self.eligible(&share, participant, &member)?
                    {
                        return Ok(Some(
                            locallycloud_core::integration::sharing::ParameterShareGrant {
                                organization_id: share.organization_id.clone(),
                            },
                        ));
                    }
                }
            }
            Ok(None)
        })()
        .map_err(sharing_error)
    }
    fn shared_resources(
        &self,
        participant: &str,
        region: &str,
        resource_type: &str,
    ) -> Result<Vec<SharedResource>, SharingError> {
        let result = (|| {
            let kind = ResourceKind::from_type(resource_type).ok_or(RamError::Unsupported(
                "resource types other than ec2:Subnet and ssm:Parameter",
            ))?;
            let Some(member) = self
                .organizations()?
                .organization_for_account(participant)?
            else {
                return Ok(Vec::new());
            };
            let mut resources = BTreeMap::new();
            for key in self
                .store
                .recipient_keys(participant, region, &member.organization_id)?
            {
                if let Some(share) = self.store.share(&key)? {
                    if share.permission.kind() == Some(kind)
                        && self.eligible(&share, participant, &member)?
                    {
                        for arn in share.resources {
                            resources.insert(arn, share.key.account.clone());
                        }
                    }
                }
            }
            Ok(resources
                .into_iter()
                .map(|(arn, owner_account_id)| SharedResource {
                    arn,
                    owner_account_id,
                })
                .collect())
        })();
        result.map_err(sharing_error)
    }
}

fn sharing_error(error: RamError) -> SharingError {
    match error {
        RamError::NotPermitted | RamError::Denied(_) => SharingError::Denied,
        RamError::InvalidParameter
        | RamError::MalformedArn
        | RamError::InvalidNextToken
        | RamError::UnknownResource
        | RamError::IdempotentMismatch
        | RamError::ResourceLimit
        | RamError::TagLimit
        | RamError::TagPolicy => SharingError::InvalidRequest,
        RamError::Unsupported(_) | RamError::Safeguard | RamError::UnknownOperation => {
            SharingError::Unsupported
        }
        RamError::Unavailable | RamError::Internal => SharingError::Unavailable,
    }
}

fn decode<T: DeserializeOwned>(value: &Value) -> Result<T, RamError> {
    serde_json::from_value(value.clone()).map_err(|_| RamError::InvalidParameter)
}
fn now() -> Result<f64, RamError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs_f64())
        .map_err(|_| RamError::Internal)
}
fn tags(input: Vec<protocol::Tag>) -> Result<BTreeMap<String, String>, RamError> {
    if input.len() > MAX_TAGS {
        return Err(RamError::TagLimit);
    }
    let mut output = BTreeMap::new();
    for tag in input {
        if tag.key.is_empty()
            || tag.key.chars().count() > MAX_TAG_KEY_CHARS
            || tag.value.chars().count() > MAX_TAG_VALUE_CHARS
            || tag.key.to_ascii_lowercase().starts_with("aws:")
        {
            return Err(RamError::TagPolicy);
        }
        if output.insert(tag.key, tag.value).is_some() {
            return Err(RamError::InvalidParameter);
        }
    }
    Ok(output)
}
fn context(
    share: Option<&ResourceShare>,
    name: Option<&str>,
    external: Option<bool>,
    principals: &[String],
    resources: &[String],
    request_tags: Option<&BTreeMap<String, String>>,
) -> Result<BTreeMap<String, Vec<String>>, RamError> {
    let mut context = BTreeMap::new();
    if let Some(share) = share {
        context.insert("ram:resourcesharename".into(), vec![share.name.clone()]);
        context.insert(
            "ram:allowsexternalprincipals".into(),
            vec![share.allow_external_principals.to_string()],
        );
        for (key, value) in &share.tags {
            context.insert(
                format!("aws:resourcetag/{}", key.to_ascii_lowercase()),
                vec![value.clone()],
            );
            context.insert(
                format!("ram:resourcetag/{}", key.to_ascii_lowercase()),
                vec![value.clone()],
            );
        }
    }
    if let Some(name) = name {
        context.insert("ram:resourcesharename".into(), vec![name.into()]);
    }
    if let Some(external) = external {
        context.insert(
            "ram:requestedallowsexternalprincipals".into(),
            vec![external.to_string()],
        );
    }
    if !principals.is_empty() {
        context.insert("ram:requestedprincipals".into(), principals.to_vec());
    }
    if !resources.is_empty() {
        context.insert("ram:requestedresourcearns".into(), resources.to_vec());
        let mut types = BTreeSet::new();
        for resource in resources {
            let arn = locallycloud_core::integration::arn::Arn::parse(resource)
                .map_err(|_| RamError::MalformedArn)?;
            let (kind, _) = resource_arn(resource, &arn.account_id, &arn.region)?;
            types.insert(kind.as_str().to_owned());
        }
        context.insert(
            "ram:requestedresourcetypes".into(),
            types.into_iter().collect(),
        );
    }
    let requested_permission = if let Some(share) = share {
        share.permission
    } else if let Some(resource) = resources.first() {
        let arn = locallycloud_core::integration::arn::Arn::parse(resource)
            .map_err(|_| RamError::MalformedArn)?;
        resource_arn(resource, &arn.account_id, &arn.region)?
            .0
            .permission()
    } else {
        ManagedPermission::None
    };
    if let Some(arn) = requested_permission.arn() {
        context.insert("ram:requestedpermissionarns".into(), vec![arn.into()]);
    }
    if let Some(tags) = request_tags {
        context.insert("aws:tagkeys".into(), tags.keys().cloned().collect());
        for (key, value) in tags {
            context.insert(
                format!("aws:requesttag/{}", key.to_ascii_lowercase()),
                vec![value.clone()],
            );
        }
    }
    Ok(context)
}

fn token(
    request: &ServiceRequest,
    route: Route,
    body: &Value,
    value: Option<String>,
) -> Result<(TokenKey, String), RamError> {
    let value = value.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    field(&value)?;
    let mut canonical = body.clone();
    canonical
        .as_object_mut()
        .ok_or(RamError::InvalidParameter)?
        .remove("clientToken");
    let fingerprint = format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&canonical).map_err(|_| RamError::Internal)?)
    );
    Ok((
        TokenKey {
            account: request.account_id.clone(),
            region: request.region.clone(),
            operation: route.name,
            token: value,
        },
        fingerprint,
    ))
}

fn permission(arn: &str, version: Option<i32>) -> Result<ManagedPermission, RamError> {
    field(arn)?;
    let permission = match arn {
        SUBNET_PERMISSION_ARN => ManagedPermission::Subnet,
        PARAMETER_PERMISSION_ARN => ManagedPermission::SsmParameterReadOnly,
        _ => {
            return Err(RamError::Unsupported(
                "managed permissions other than subnet and SSM parameter read-only",
            ))
        }
    };
    let expected = match permission {
        ManagedPermission::Subnet => SUBNET_PERMISSION_VERSION,
        ManagedPermission::SsmParameterReadOnly => PARAMETER_PERMISSION_VERSION,
        ManagedPermission::None => return Err(RamError::InvalidParameter),
    };
    if version.is_some_and(|value| value != expected) {
        return Err(RamError::UnknownResource);
    }
    Ok(permission)
}

fn permission_context(
    selected: ManagedPermission,
) -> Result<BTreeMap<String, Vec<String>>, RamError> {
    let arn = selected.arn().ok_or(RamError::Internal)?;
    let kind = selected.kind().ok_or(RamError::Internal)?;
    Ok(BTreeMap::from([
        ("ram:permissionarn".into(), vec![arn.into()]),
        (
            "ram:permissionresourcetype".into(),
            vec![kind.as_str().into()],
        ),
        ("ram:requestedpermissionarns".into(), vec![arn.into()]),
        (
            "ram:requestedpermissionresourcetypes".into(),
            vec![kind.as_str().into()],
        ),
    ]))
}

struct ValidatedResources {
    kind: Option<ResourceKind>,
    parameters: BTreeMap<String, String>,
    subnets: Vec<ShareableSubnet>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    after: String,
}

struct Page<'a> {
    store: &'a RamStore,
    aad: [String; 6],
    after: String,
    max: usize,
    rows: BTreeMap<String, Value>,
}

impl<'a> Page<'a> {
    fn new(
        handler: &'a RamHandler,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
        max: Option<usize>,
        next: Option<&str>,
    ) -> Result<Self, RamError> {
        let max = max.unwrap_or(MAX_PAGE_RESULTS);
        if !(1..=MAX_PAGE_RESULTS).contains(&max) {
            return Err(RamError::InvalidParameter);
        }
        let mut query = body.clone();
        query
            .as_object_mut()
            .ok_or(RamError::InvalidParameter)?
            .remove("nextToken");
        let query = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&query).map_err(|_| RamError::Internal)?)
        );
        let caller = handler.authorization(request, "ram:ListResources", "*", BTreeMap::new())?;
        let identity = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&(
                    caller.request_identity.access_key_id,
                    caller.delegated_identity.map(|v| v.principal())
                ))
                .map_err(|_| RamError::Internal)?
            )
        );
        let aad = [
            "ram-page-v1".into(),
            request.account_id.clone(),
            request.region.clone(),
            route.name.into(),
            query,
            identity,
        ];
        let after = match next {
            Some(token) => {
                if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
                    return Err(RamError::InvalidNextToken);
                }
                let bytes = URL_SAFE_NO_PAD
                    .decode(token)
                    .map_err(|_| RamError::InvalidNextToken)?;
                let context: Vec<&str> = aad.iter().map(String::as_str).collect();
                let plain = handler
                    .store
                    .cipher()
                    .open(&context, &bytes)
                    .map_err(|_| RamError::InvalidNextToken)?;
                let cursor: Cursor =
                    serde_json::from_slice(&plain).map_err(|_| RamError::InvalidNextToken)?;
                cursor.after
            }
            None => String::new(),
        };
        Ok(Self {
            store: &handler.store,
            aad,
            after,
            max,
            rows: BTreeMap::new(),
        })
    }
    fn push(&mut self, key: String, value: Value) {
        if key <= self.after {
            return;
        }
        self.rows.insert(key, value);
        if self.rows.len() > self.max + 1 {
            self.rows.pop_last();
        }
    }
    fn finish(mut self, member: &str) -> Result<Value, RamError> {
        let more = self.rows.len() > self.max;
        if more {
            self.rows.pop_last();
        }
        let token = if more {
            let after = self
                .rows
                .last_key_value()
                .map(|(key, _)| key.clone())
                .ok_or(RamError::Internal)?;
            let plain = serde_json::to_vec(&Cursor { after }).map_err(|_| RamError::Internal)?;
            let context: Vec<&str> = self.aad.iter().map(String::as_str).collect();
            Some(
                URL_SAFE_NO_PAD.encode(
                    self.store
                        .cipher()
                        .seal(&context, &plain)
                        .map_err(|_| RamError::Internal)?,
                ),
            )
        } else {
            None
        };
        let mut output = serde_json::Map::new();
        output.insert(
            member.into(),
            Value::Array(self.rows.into_values().collect()),
        );
        if let Some(token) = token {
            output.insert("nextToken".into(), Value::String(token));
        }
        Ok(Value::Object(output))
    }
}
