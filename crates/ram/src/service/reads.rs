use super::mutations::association;
use super::*;
use protocol::{AssociationStatus, AssociationType, PermissionFilter, RegionScope, ShareStatus};

impl RamHandler {
    pub(super) fn get_shares(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::GetShares = decode(body)?;
        validate_share_filters(&input.resource_share_arns)?;
        match (input.permission_arn.as_deref(), input.permission_version) {
            (Some(arn), version) => {
                permission(arn, version)?;
            }
            (None, Some(_)) => return Err(RamError::InvalidParameter),
            (None, None) => {}
        }
        if input.tag_filters.len() > MAX_TAGS {
            return Err(RamError::TagLimit);
        }
        for filter in &input.tag_filters {
            field(&filter.tag_key)?;
            for value in &filter.tag_values {
                field(value)?;
            }
        }
        if let Some(name) = &input.name {
            field(name)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        if input
            .resource_share_status
            .is_some_and(|value| !matches!(value, ShareStatus::Active))
        {
            return page.finish("resourceShares");
        }
        for key in self.visible_keys(request, &input.resource_owner)? {
            let arn = key.arn();
            if !input.resource_share_arns.is_empty() && !input.resource_share_arns.contains(&arn) {
                continue;
            }
            let Some(share) = self.store.share(&key)? else {
                continue;
            };
            if input.name.as_ref().is_some_and(|name| name != &share.name)
                || input
                    .permission_arn
                    .as_deref()
                    .is_some_and(|arn| share.permission.arn() != Some(arn))
            {
                continue;
            }
            if !input.tag_filters.iter().all(|filter| {
                share.tags.get(&filter.tag_key).is_some_and(|value| {
                    filter.tag_values.is_empty() || filter.tag_values.contains(value)
                })
            }) {
                continue;
            }
            page.push(arn, share.output());
        }
        page.finish("resourceShares")
    }

    pub(super) fn associations(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Associations = decode(body)?;
        validate_share_filters(&input.resource_share_arns)?;
        match input.association_type {
            AssociationType::Resource if input.principal.is_some() => {
                return Err(RamError::InvalidParameter)
            }
            AssociationType::Principal if input.resource_arn.is_some() => {
                return Err(RamError::InvalidParameter)
            }
            AssociationType::Resource | AssociationType::Principal => {}
        }
        if let Some(principal) = &input.principal {
            Principal::parse(principal)?;
        }
        if let Some(resource) = &input.resource_arn {
            resource_arn(resource, &request.account_id, &request.region)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        if input
            .association_status
            .is_some_and(|value| !matches!(value, AssociationStatus::Associated))
        {
            return page.finish("resourceShareAssociations");
        }
        for key in self
            .store
            .owner_keys(&request.account_id, &request.region)?
        {
            let arn = key.arn();
            if !input.resource_share_arns.is_empty() && !input.resource_share_arns.contains(&arn) {
                continue;
            }
            let Some(share) = self.store.share(&key)? else {
                continue;
            };
            match input.association_type {
                AssociationType::Resource => {
                    for resource in &share.resources {
                        if input
                            .resource_arn
                            .as_ref()
                            .is_none_or(|filter| filter == resource)
                        {
                            page.push(
                                format!("{arn}\0{resource}"),
                                association(
                                    &share,
                                    resource,
                                    "RESOURCE",
                                    AssociationAction::Associate,
                                ),
                            );
                        }
                    }
                }
                AssociationType::Principal => {
                    for principal in &share.principals {
                        if input
                            .principal
                            .as_deref()
                            .is_none_or(|filter| filter == principal.value())
                        {
                            page.push(
                                format!("{arn}\0{}", principal.value()),
                                association(
                                    &share,
                                    principal.value(),
                                    "PRINCIPAL",
                                    AssociationAction::Associate,
                                ),
                            );
                        }
                    }
                }
            }
        }
        page.finish("resourceShareAssociations")
    }

    pub(super) fn list_resources(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Resources = decode(body)?;
        validate_share_filters(&input.resource_share_arns)?;
        for resource in &input.resource_arns {
            field(resource)?;
        }
        if let Some(principal) = &input.principal {
            Principal::parse(principal)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        validate_resource_type_filter(input.resource_type.as_deref())?;
        if matches!(input.resource_region_scope, Some(RegionScope::Global)) {
            return page.finish("resources");
        }
        for key in self.visible_keys(request, &input.resource_owner)? {
            let share_arn = key.arn();
            if !input.resource_share_arns.is_empty()
                && !input.resource_share_arns.contains(&share_arn)
            {
                continue;
            }
            let Some(share) = self.store.share(&key)? else {
                continue;
            };
            if input.principal.as_deref().is_some_and(|filter| {
                !share
                    .principals
                    .iter()
                    .any(|principal| principal.value() == filter)
            }) {
                continue;
            }
            for resource in &share.resources {
                if !input.resource_arns.is_empty() && !input.resource_arns.contains(resource) {
                    continue;
                }
                // Native HTTP inventory reads may consult EC2, after releasing the RAM lock.
                // The synchronous ResourceSharingApi never does this, because EC2 calls it
                // while holding its topology lock.
                let (kind, id) = resource_arn(resource, &key.account, &key.region)?;
                if !resource_type_matches(input.resource_type.as_deref(), Some(kind)) {
                    continue;
                }
                let available = match kind {
                    ResourceKind::Subnet => self
                        .registry()?
                        .subnet_inventory(&ServiceName::new("ec2"))
                        .ok_or(RamError::Unavailable)?
                        .subnet(&key.account, &key.region, &id)?
                        .is_some(),
                    ResourceKind::Parameter => self
                        .registry()?
                        .parameter_inventory(&ServiceName::new("ssm"))
                        .ok_or(RamError::Unavailable)?
                        .parameter(&key.account, &key.region, &id)?
                        .is_some_and(|parameter| {
                            parameter.advanced
                                && parameter.arn == *resource
                                && share.parameter_generations.get(resource)
                                    == Some(&parameter.generation)
                        }),
                };
                page.push(format!("{share_arn}\0{resource}"),json!({"arn":resource,"type":kind.as_str(),
                    "resourceShareArn":share_arn,"status":if available {"AVAILABLE"} else {"UNAVAILABLE"},
                    "creationTime":share.created_at,"lastUpdatedTime":share.updated_at,"resourceRegionScope":"REGIONAL"}));
            }
        }
        page.finish("resources")
    }

    pub(super) fn list_principals(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Principals = decode(body)?;
        validate_share_filters(&input.resource_share_arns)?;
        for principal in &input.principals {
            Principal::parse(principal)?;
        }
        if let Some(resource) = &input.resource_arn {
            field(resource)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        validate_resource_type_filter(input.resource_type.as_deref())?;
        for key in self.visible_keys(request, &input.resource_owner)? {
            let arn = key.arn();
            if !input.resource_share_arns.is_empty() && !input.resource_share_arns.contains(&arn) {
                continue;
            }
            let Some(share) = self.store.share(&key)? else {
                continue;
            };
            if !resource_type_matches(input.resource_type.as_deref(), share.resource_kind()?) {
                continue;
            }
            if input
                .resource_arn
                .as_ref()
                .is_some_and(|filter| !share.resources.contains(filter))
            {
                continue;
            }
            match input.resource_owner {
                ResourceOwner::Own => {
                    for principal in &share.principals {
                        if !input.principals.is_empty()
                            && !input
                                .principals
                                .iter()
                                .any(|value| value == principal.value())
                        {
                            continue;
                        }
                        page.push(format!("{arn}\0{}",principal.value()),json!({"id":principal.value(),"resourceShareArn":arn,
                        "creationTime":share.created_at,"lastUpdatedTime":share.updated_at,"external":false}));
                    }
                }
                ResourceOwner::Other => {
                    if !input.principals.is_empty() && !input.principals.contains(&key.account) {
                        continue;
                    }
                    page.push(format!("{arn}\0{}",key.account),json!({"id":key.account,"resourceShareArn":arn,
                        "creationTime":share.created_at,"lastUpdatedTime":share.updated_at,"external":false}));
                }
            }
        }
        page.finish("principals")
    }

    pub(super) fn list_permissions(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Permissions = decode(body)?;
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        validate_resource_type_filter(input.resource_type.as_deref())?;
        if !matches!(input.permission_type, Some(PermissionFilter::Local)) {
            for kind in ResourceKind::ALL {
                if resource_type_matches(input.resource_type.as_deref(), Some(kind)) {
                    let permission = kind.permission();
                    page.push(
                        permission.arn().ok_or(RamError::Internal)?.into(),
                        permission.summary().ok_or(RamError::Internal)?,
                    );
                }
            }
        }
        page.finish("permissions")
    }

    pub(super) fn share_permissions(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::SharePermissions = decode(body)?;
        let key = self.owned_key(request, &input.resource_share_arn)?;
        let share = self.store.share(&key)?;
        self.authorize_operation(
            request,
            route,
            &key.arn(),
            context(share.as_ref(), None, None, &[], &[], None)?,
        )?;
        let share = share.ok_or(RamError::UnknownResource)?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        if let Some(summary) = share.permission.summary() {
            page.push(
                share.permission.arn().ok_or(RamError::Internal)?.into(),
                summary,
            );
        }
        page.finish("permissions")
    }

    pub(super) fn get_permission(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::GetPermission = decode(body)?;
        let selected = permission(&input.permission_arn, input.permission_version)?;
        self.authorize_operation(
            request,
            route,
            &input.permission_arn,
            permission_context(selected)?,
        )?;
        let mut summary = selected.summary().ok_or(RamError::Internal)?;
        summary["permission"] =
            Value::String(json!({"Effect":"Allow","Action":selected.actions()}).to_string());
        Ok(json!({"permission":summary}))
    }

    pub(super) fn resource_types(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::ResourceTypes = decode(body)?;
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        if !matches!(input.resource_region_scope, Some(RegionScope::Global))
            && !matches!(input.permission_type, Some(PermissionFilter::Local))
        {
            for kind in ResourceKind::ALL {
                page.push(kind.as_str().into(),json!({"resourceType":kind.as_str(),"serviceName":kind.service(),"resourceRegionScope":"REGIONAL"}));
            }
        }
        page.finish("resourceTypes")
    }

    pub(super) fn resource_policies(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Policies = decode(body)?;
        if input.resource_arns.is_empty() || input.resource_arns.len() > MAX_RESOURCES_PER_CALL {
            return Err(RamError::InvalidParameter);
        }
        if let Some(principal) = &input.principal {
            Principal::parse(principal)?;
        }
        for resource in &input.resource_arns {
            resource_arn(resource, &request.account_id, &request.region)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        let mut page = Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?;
        for resource in &input.resource_arns {
            let mut statements = Vec::new();
            for key in self.store.resource_keys(resource)? {
                if key.account != request.account_id || key.region != request.region {
                    continue;
                }
                let Some(share) = self.store.share(&key)? else {
                    continue;
                };
                if share.permission == ManagedPermission::None {
                    continue;
                }
                let (kind, id) = resource_arn(resource, &request.account_id, &request.region)?;
                if share.permission.kind() != Some(kind) {
                    continue;
                }
                if kind == ResourceKind::Parameter {
                    let current = self
                        .registry()?
                        .parameter_inventory(&ServiceName::new("ssm"))
                        .ok_or(RamError::Unavailable)?
                        .parameter(&request.account_id, &request.region, &id)?;
                    if current.is_none_or(|parameter| {
                        !parameter.advanced
                            || parameter.arn != *resource
                            || share.parameter_generations.get(resource)
                                != Some(&parameter.generation)
                    }) {
                        continue;
                    }
                }
                for principal in &share.principals {
                    if input
                        .principal
                        .as_deref()
                        .is_some_and(|filter| filter != principal.value())
                    {
                        continue;
                    }
                    let mut statement = json!({"Effect":"Allow","Action":share.permission.actions(),"Resource":resource});
                    match principal {
                        Principal::Account(account) => {
                            statement["Principal"] = json!({"AWS":account})
                        }
                        Principal::Organization { id, .. } => {
                            statement["Principal"] = json!("*");
                            statement["Condition"] =
                                json!({"StringEquals":{"aws:PrincipalOrgID":id}});
                        }
                    }
                    statements.push(statement);
                }
            }
            if !statements.is_empty() {
                page.push(
                    resource.clone(),
                    Value::String(
                        json!({"Version":"2008-10-17","Statement":statements}).to_string(),
                    ),
                );
            }
        }
        page.finish("policies")
    }

    pub(super) fn invitations(
        &self,
        request: &ServiceRequest,
        route: Route,
        body: &Value,
    ) -> Result<Value, RamError> {
        let input: protocol::Invitations = decode(body)?;
        for arn in &input.resource_share_invitation_arns {
            field(arn)?;
        }
        self.authorize_operation(request, route, "*", BTreeMap::new())?;
        // Native subnet and parameter sharing admits no external shares. Organization
        // shares do not create invitations, so the native invitation collection is empty.
        Page::new(
            self,
            request,
            route,
            body,
            input.max_results,
            input.next_token.as_deref(),
        )?
        .finish("resourceShareInvitations")
    }
}

fn validate_share_filters(arns: &[String]) -> Result<(), RamError> {
    if arns.len() > MAX_ASSOCIATIONS_PER_SHARE {
        return Err(RamError::InvalidParameter);
    }
    for arn in arns {
        ShareKey::parse(arn)?;
    }
    Ok(())
}

fn validate_resource_type_filter(value: Option<&str>) -> Result<(), RamError> {
    if value.is_some_and(|value| value.len() > MAX_FIELD_BYTES) {
        return Err(RamError::Safeguard);
    }
    Ok(())
}
fn resource_type_matches(value: Option<&str>, kind: Option<ResourceKind>) -> bool {
    value.is_none_or(|value| {
        value.is_empty() || kind.is_some_and(|kind| kind.as_str().eq_ignore_ascii_case(value))
    })
}
