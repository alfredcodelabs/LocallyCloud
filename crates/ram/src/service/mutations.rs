use super::*;

impl RamHandler {
    pub(super) fn enable(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        if !body.as_object().is_some_and(|value| value.is_empty()) {
            return Err(RamError::InvalidParameter);
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        self.authorize(
            request,
            "organizations:DescribeOrganization",
            "*",
            BTreeMap::new(),
        )?;
        let organization = self.membership(&request.account_id)?;
        if organization.management_account_id != request.account_id
            || organization.feature_set != OrganizationFeatureSet::All
        {
            return Err(RamError::NotPermitted);
        }
        let organization_context = BTreeMap::from([(
            "organizations:serviceprincipal".into(),
            vec![SERVICE_PRINCIPAL.into()],
        )]);
        self.authorize(
            request,
            "organizations:EnableAWSServiceAccess",
            "*",
            organization_context.clone(),
        )?;
        let caller =
            self.authorization(request, "iam:CreateServiceLinkedRole", "*", BTreeMap::new())?;
        self.evaluator()?
            .ensure_service_linked_role(caller, SERVICE_PRINCIPAL)?;
        self.organizations()?.enable_service_access(
            self.authorization(
                request,
                "organizations:EnableAWSServiceAccess",
                "*",
                organization_context,
            )?,
            SERVICE_PRINCIPAL,
        )?;
        self.store.enable(
            &organization.organization_id,
            &organization.management_account_id,
        )?;
        Ok(json!({"returnValue":true}))
    }

    pub(super) fn create(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Create = decode(body)?;
        field(&input.name)?;
        if !input.sources.is_empty() {
            return Err(RamError::Unsupported("sources"));
        }
        if input
            .resource_share_configuration
            .is_some_and(|config| config.retain_sharing_on_account_leave_organization)
        {
            return Err(RamError::NotPermitted);
        }
        if input.permission_arns.len() > 1 {
            return Err(RamError::Unsupported(
                "multiple managed permissions in one share",
            ));
        }
        let requested_permission = input
            .permission_arns
            .first()
            .map(|arn| permission(arn, None))
            .transpose()?;
        let tags = tags(input.tags)?;
        let token = token(request, route, body, input.client_token)?;
        let key = ShareKey {
            account: request.account_id.clone(),
            region: request.region.clone(),
            id: uuid::Uuid::new_v4().to_string(),
        };
        let allow_external = input.allow_external_principals.unwrap_or(true);
        let mut extra = context(
            None,
            Some(&input.name),
            Some(allow_external),
            &input.principals,
            &input.resource_arns,
            Some(&tags),
        )?;
        if let Some(arn) = requested_permission.and_then(ManagedPermission::arn) {
            extra.insert("ram:requestedpermissionarns".into(), vec![arn.into()]);
        }
        self.authorize_operation(request, route, &key.arn(), extra)?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let organization = self.membership(&request.account_id)?;
        if !self.organization_ready(&organization)? {
            return Err(RamError::NotPermitted);
        }
        let principals = self.validate_principals(&organization, &input.principals)?;
        let ValidatedResources {
            kind,
            parameters: parameter_generations,
            subnets: _guards,
        } = self.validate_resources(request, &input.resource_arns)?;
        if requested_permission
            .is_some_and(|permission| kind.is_some_and(|kind| permission.kind() != Some(kind)))
        {
            return Err(RamError::Unsupported(
                "managed permission does not match resource type",
            ));
        }
        let selected_permission = requested_permission
            .or_else(|| kind.map(ResourceKind::permission))
            .unwrap_or_default();
        let timestamp = now()?;
        let share = ResourceShare {
            key: key.clone(),
            name: input.name,
            organization_id: organization.organization_id,
            management_account: organization.management_account_id,
            allow_external_principals: allow_external,
            resources: input.resource_arns.into_iter().collect(),
            principals,
            tags,
            created_at: timestamp,
            updated_at: timestamp,
            permission: selected_permission,
            parameter_generations,
            revision: 1,
        };
        let response = json!({"resourceShare":share.output(),"clientToken":token.0.token});
        self.store
            .commit(key, None, Some(share), Some(token), response)
    }

    fn authorized_share(
        &self,
        request: &ServiceRequest,
        route: Route,
        arn: &str,
        body_context: BTreeMap<String, Vec<String>>,
    ) -> Result<ResourceShare, RamError> {
        let key = self.owned_key(request, arn)?;
        let share = self.store.share(&key)?;
        let mut extra = context(share.as_ref(), None, None, &[], &[], None)?;
        extra.extend(body_context);
        self.authorize_operation(request, route, arn, extra)?;
        share.ok_or(RamError::UnknownResource)
    }

    pub(super) fn associate(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
        action: AssociationAction,
    ) -> Result<Value, RamError> {
        let input: protocol::Associate = decode(body)?;
        if !input.sources.is_empty() {
            return Err(RamError::Unsupported("sources"));
        }
        if input.resource_arns.is_empty() && input.principals.is_empty() {
            return Err(RamError::InvalidParameter);
        }
        if input.resource_arns.len() > MAX_RESOURCES_PER_CALL
            || input.principals.len() > MAX_ASSOCIATIONS_PER_SHARE
        {
            return Err(RamError::ResourceLimit);
        }
        let token = token(request, route, body, input.client_token)?;
        let extra = context(
            None,
            None,
            None,
            &input.principals,
            &input.resource_arns,
            None,
        )?;
        let mut share = self.authorized_share(request, route, &input.resource_share_arn, extra)?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let revision = share.revision;
        let (principals, guards) = match action {
            AssociationAction::Disassociate => {
                for resource in &input.resource_arns {
                    resource_arn(resource, &request.account_id, &request.region)?;
                }
                let principals = input
                    .principals
                    .iter()
                    .map(|value| Principal::parse(value))
                    .collect::<Result<BTreeSet<_>, _>>()?;
                for resource in &input.resource_arns {
                    share.resources.remove(resource);
                    share.parameter_generations.remove(resource);
                }
                for principal in &principals {
                    share.principals.remove(principal);
                }
                (principals, Vec::new())
            }
            AssociationAction::Associate => {
                let organization = self.membership(&request.account_id)?;
                if organization.organization_id != share.organization_id
                    || !self.organization_ready(&organization)?
                {
                    return Err(RamError::NotPermitted);
                }
                let principals = self.validate_principals(&organization, &input.principals)?;
                let ValidatedResources {
                    kind,
                    parameters,
                    subnets: guards,
                } = self.validate_resources(request, &input.resource_arns)?;
                let existing = share.resource_kind()?;
                if existing.is_some_and(|existing| kind.is_some_and(|kind| kind != existing)) {
                    return Err(RamError::Unsupported("mixed resource types in one share"));
                }
                share.resources.extend(input.resource_arns.iter().cloned());
                share.parameter_generations.extend(parameters);
                share.principals.extend(principals.iter().cloned());
                if share.permission == ManagedPermission::None {
                    if let Some(kind) = kind {
                        share.permission = kind.permission();
                    }
                }
                (principals, guards)
            }
        };
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        let mut associations = Vec::new();
        for resource in &input.resource_arns {
            associations.push(association(&share, resource, "RESOURCE", action));
        }
        for principal in &principals {
            associations.push(association(&share, principal.value(), "PRINCIPAL", action));
        }
        let response =
            json!({"resourceShareAssociations":associations,"clientToken":token.0.token});
        let result = self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            Some(token),
            response,
        );
        drop(guards);
        result
    }

    pub(super) fn update(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Update = decode(body)?;
        if let Some(name) = &input.name {
            field(name)?;
        }
        let token = token(request, route, body, input.client_token)?;
        let mut share = self.authorized_share(
            request,
            route,
            &input.resource_share_arn,
            context(
                None,
                input.name.as_deref(),
                input.allow_external_principals,
                &[],
                &[],
                None,
            )?,
        )?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let revision = share.revision;
        if let Some(name) = input.name {
            share.name = name;
        }
        if let Some(external) = input.allow_external_principals {
            share.allow_external_principals = external;
        }
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        let response = json!({"resourceShare":share.output(),"clientToken":token.0.token});
        self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            Some(token),
            response,
        )
    }

    pub(super) fn delete(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::ShareToken = decode(body)?;
        let token = token(request, route, body, input.client_token)?;
        let key = self.owned_key(request, &input.resource_share_arn)?;
        let current = self.store.share(&key)?;
        self.authorize_operation(
            request,
            route,
            &key.arn(),
            context(current.as_ref(), None, None, &[], &[], None)?,
        )?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let share = current.ok_or(RamError::UnknownResource)?;
        self.store.commit(
            key,
            Some(share.revision),
            None,
            Some(token.clone()),
            json!({"returnValue":true,"clientToken":token.0.token}),
        )
    }

    pub(super) fn tag(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::TagResource = decode(body)?;
        let arn = resource_argument(input.resource_share_arn, input.resource_arn)?;
        let tags = tags(input.tags)?;
        let mut share = self.authorized_share(
            request,
            route,
            &arn,
            context(None, None, None, &[], &[], Some(&tags))?,
        )?;
        let revision = share.revision;
        share.tags.extend(tags);
        if share.tags.len() > MAX_TAGS {
            return Err(RamError::TagLimit);
        }
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            None,
            json!({}),
        )
    }

    pub(super) fn untag(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::UntagResource = decode(body)?;
        if input.tag_keys.len() > MAX_TAGS {
            return Err(RamError::TagLimit);
        }
        for key in &input.tag_keys {
            field(key)?;
        }
        let arn = resource_argument(input.resource_share_arn, input.resource_arn)?;
        let extra = BTreeMap::from([("aws:tagkeys".into(), input.tag_keys.clone())]);
        let mut share = self.authorized_share(request, route, &arn, extra)?;
        let revision = share.revision;
        for key in input.tag_keys {
            share.tags.remove(&key);
        }
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            None,
            json!({}),
        )
    }

    pub(super) fn permission_associate(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::PermissionAssociation = decode(body)?;
        let requested = permission(&input.permission_arn, input.permission_version)?;
        let token = token(request, route, body, input.client_token)?;
        let mut share = self.authorized_share(
            request,
            route,
            &input.resource_share_arn,
            permission_context(requested)?,
        )?;
        self.authorize_operation(
            request,
            route,
            &input.permission_arn,
            permission_context(requested)?,
        )?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let revision = share.revision;
        if share.permission != ManagedPermission::None && input.replace != Some(true) {
            return Err(RamError::NotPermitted);
        }
        if share.permission == ManagedPermission::None && !share.resources.is_empty() {
            return Err(RamError::NotPermitted);
        }
        if !share.resources.is_empty() && share.resource_kind()? != requested.kind() {
            return Err(RamError::Unsupported(
                "managed permission does not match resource type",
            ));
        }
        share.permission = requested;
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        let response = json!({"returnValue":true,"clientToken":token.0.token});
        self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            Some(token),
            response,
        )
    }

    pub(super) fn permission_disassociate(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::PermissionDisassociation = decode(body)?;
        let requested = permission(&input.permission_arn, None)?;
        let token = token(request, route, body, input.client_token)?;
        let mut share = self.authorized_share(
            request,
            route,
            &input.resource_share_arn,
            permission_context(requested)?,
        )?;
        self.authorize_operation(
            request,
            route,
            &input.permission_arn,
            permission_context(requested)?,
        )?;
        if let Some(response) = self.store.replay(&token.0, &token.1)? {
            return Ok(response);
        }
        let revision = share.revision;
        if !share.resources.is_empty() {
            return Err(RamError::NotPermitted);
        }
        if share.permission != requested {
            return Err(RamError::UnknownResource);
        }
        share.permission = ManagedPermission::None;
        share.updated_at = now()?;
        share.revision = revision.checked_add(1).ok_or(RamError::Internal)?;
        let response = json!({"returnValue":true,"clientToken":token.0.token});
        self.store.commit(
            share.key.clone(),
            Some(revision),
            Some(share),
            Some(token),
            response,
        )
    }
}

pub(super) fn association(
    share: &ResourceShare,
    entity: &str,
    kind: &str,
    action: AssociationAction,
) -> Value {
    let status = match action {
        AssociationAction::Associate => "ASSOCIATED",
        AssociationAction::Disassociate => "DISASSOCIATED",
    };
    json!({"resourceShareArn":share.key.arn(),"resourceShareName":share.name,"associatedEntity":entity,
        "associationType":kind,"status":status,
        "external":false,"creationTime":share.created_at,"lastUpdatedTime":share.updated_at})
}

fn resource_argument(
    deprecated: Option<String>,
    current: Option<String>,
) -> Result<String, RamError> {
    match (deprecated, current) {
        (Some(value), None) | (None, Some(value)) => Ok(value),
        _ => Err(RamError::InvalidParameter),
    }
}
