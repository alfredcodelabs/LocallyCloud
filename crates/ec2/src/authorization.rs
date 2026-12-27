//! EC2 operator IAM boundary. Owned topology helpers do not impersonate API callers.
use super::*;
use axum::http;
use locallycloud_core::integration::authorization::{
    AuthorizationRequest, ServiceRoleAuthorizationRequest,
};
use locallycloud_core::integration::identity::trusted_role;
use locallycloud_core::integration::RequestIdentity;

fn denied() -> Ec2Error {
    Ec2Error::new(
        "UnauthorizedOperation",
        "You are not authorized to perform this operation",
    )
}

impl Ec2Handler {
    pub(super) fn authorize_input(
        &self,
        request: &ServiceRequest,
        input: &mut Input,
    ) -> Result<Option<Ec2InstanceProfile>, Ec2Error> {
        let action = input
            .one("Action")?
            .ok_or_else(|| Ec2Error::new("MissingAction", "Missing Action"))?
            .to_owned();
        let planned = match action.as_str() {
            "CreateVpc" => Some("vpc"),
            "CreateDhcpOptions" => Some(dhcp::PREFIX),
            "CreateSubnet" => Some("subnet"),
            "CreateSecurityGroup" => Some("sg"),
            "CreateNetworkInterface" => Some("eni"),
            "CreateRouteTable" => Some("rtb"),
            "CreateInternetGateway" => Some("igw"),
            "AllocateAddress" => Some("eipalloc"),
            "CreateNatGateway" => Some("nat"),
            "CreateVpcEndpoint" => Some("vpce"),
            "RunInstances" => Some("i"),
            _ => None,
        };
        if let Some(kind) = planned {
            input.planned_ids.insert(kind.into(), resource_id(kind));
        }
        if action == "RunInstances" {
            input.normalize_instance_network()?;
            input.normalize_instance_defaults()?;
            input.metadata_options = InstanceMetadataOptions::parse_launch(input)?;
            if let Some(image) = input.one("ImageId")?.and_then(local_image) {
                input.root_volume = root_volume::parse_launch(input, image)?;
            }
            input.planned_ids.insert("eni".into(), resource_id("eni"));
        }
        if action == "ModifyInstanceMetadataOptions" {
            input.metadata_update = Some(instance_metadata::MetadataUpdate::parse_modify(input)?);
        }
        let selector = if action == "RunInstances" {
            input.instance_profile_selector()?
        } else {
            None
        };
        let no_evaluator = || {
            if selector.is_some() {
                Err(instance_profile::profile_unavailable())
            } else {
                Ok(None)
            }
        };
        let Some(registry) = &self.registry else {
            return no_evaluator();
        };
        let registry = registry
            .upgrade()
            .ok_or_else(|| Ec2Error::new("InternalError", "EC2 authorization unavailable"))?;
        let Some(evaluator) = registry.authorization_evaluator(&ServiceName::new("iam")) else {
            return no_evaluator();
        };
        let delegated = trusted_role(request);
        let caller = RequestIdentity {
            account_id: request.account_id.clone(),
            access_key_id: request
                .headers
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .and_then(RequestIdentity::access_key_from_authorization),
            arn: None,
        };
        if evaluator.strict_sigv4_required() {
            let attested = [
                "x-locallycloud-verified-external-sigv4",
                "x-locallycloud-verified-internal-scope",
            ]
            .iter()
            .any(|header| {
                request.headers.get(*header) == Some(&http::HeaderValue::from_static("1"))
            });
            if !attested || caller.access_key_id.is_none() && delegated.is_none() {
                return Err(denied());
            }
        }
        let profile = selector
            .map(|selector| evaluator.resolve_ec2_instance_profile(&request.account_id, selector))
            .transpose()
            .map_err(instance_profile::profile_lookup_error)?;
        let action = input.required("Action")?;
        let arn = |kind: &str, id: &str| {
            let owner = ResourceKind::from_arn_kind(kind)
                .and_then(|kind| {
                    self.resource_index
                        .lock()
                        .ok()?
                        .resource_owner(&request.region, kind, id)
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| request.account_id.clone());
            format!("arn:aws:ec2:{}:{}:{kind}/{id}", request.region, owner)
        };
        let mut context = BTreeMap::from([("ec2:Region".into(), vec![request.region.clone()])]);
        let public_ip_attribute = if action == "ModifySubnetAttribute" {
            input.one("MapPublicIpOnLaunch.Value")?
        } else {
            None
        };
        if let Some(value) = public_ip_attribute {
            context.insert("ec2:Attribute".into(), vec!["mapPublicIpOnLaunch".into()]);
            context.insert(
                "ec2:Attribute/mapPublicIpOnLaunch".into(),
                vec![value.into()],
            );
        }
        let tags = match action {
            "CreateVpc" => input.vpc_tags()?,
            "CreateDhcpOptions" => input.dhcp_tags()?,
            "CreateSubnet" => input.subnet_tags()?,
            "CreateSecurityGroup" => input.security_group_tags()?,
            "CreateVpcEndpoint" => input.vpc_endpoint_tags()?,
            "RunInstances" => input.instance_tags()?,
            _ => BTreeMap::new(),
        };
        if !tags.is_empty() {
            context.insert("aws:TagKeys".into(), tags.keys().cloned().collect());
            for (key, value) in &tags {
                context.insert(format!("aws:RequestTag/{key}"), vec![value.clone()]);
            }
        }
        let tag_write = match action {
            "CreateTags" => Some(security_group_tags::TagWrite::Create),
            "DeleteTags" => Some(security_group_tags::TagWrite::Delete),
            _ => None,
        };
        if let Some(write) = tag_write {
            let tags = input.direct_tags(write)?;
            context.insert("aws:TagKeys".into(), tags.keys().cloned().collect());
            for (key, value) in tags {
                if let Some(value) = value {
                    context.insert(format!("aws:RequestTag/{key}"), vec![value]);
                }
            }
        }
        let key = self.operation_key(request, input)?;
        let state = self.scopes.lock().map_err(|_| {
            Ec2Error::new("InternalError", "EC2 authorization topology unavailable")
        })?;
        let instance_attribute = match action {
            "ModifyInstanceAttribute" => {
                let (id, enabled) = instance_describe::source_dest_check_update(input)?;
                Some((id, Some(enabled)))
            }
            "DescribeInstanceAttribute" => {
                Some((instance_describe::attribute_instance_id(input)?, None))
            }
            _ => None,
        };
        let instance_target = match action {
            "ModifyInstanceMetadataOptions" => Some(input.required("InstanceId")?),
            "AssociateAddress" => match elastic_ips::target(input)? {
                elastic_ips::Target::Instance(id) => Some(id),
                elastic_ips::Target::Interface(_) => None,
            },
            _ => instance_attribute.map(|(id, _)| id),
        };
        let scope = match instance_target {
            Some(id) => self
                .owned_resource_key(
                    &state,
                    &request.account_id,
                    &request.region,
                    ResourceKind::Instance,
                    id,
                )
                .and_then(|key| state.get(&key)),
            None => state.get(&key),
        };
        let mut resources = Vec::new();
        let mut vpc = input.one("VpcId")?.map(str::to_owned);
        if let Some(subnet) = input.one("SubnetId")? {
            context.insert("ec2:Subnet".into(), vec![arn("subnet", subnet)]);
            vpc = vpc.or_else(|| scope?.subnets.get(subnet).map(|value| value.vpc_id.clone()));
        }
        if let Some(group) = input.one("GroupId")? {
            vpc = vpc.or_else(|| {
                scope?
                    .security_groups
                    .get(group)
                    .map(|value| value.vpc_id.clone())
            });
        }
        if let Some(table) = input.one("RouteTableId")? {
            vpc = vpc.or_else(|| {
                scope?
                    .route_tables
                    .get(table)
                    .map(|value| value.vpc_id.clone())
            });
        }
        if let Some((id, enabled)) = instance_attribute {
            if let Some(enabled) = enabled {
                let attribute = instance_describe::SOURCE_DEST_CHECK;
                context.insert("ec2:Attribute".into(), vec![attribute.into()]);
                context.insert(
                    format!("ec2:Attribute/{attribute}"),
                    vec![enabled.to_string()],
                );
            }
            if let Some((scope, instance)) =
                scope.and_then(|scope| scope.instances.get(id).map(|instance| (scope, instance)))
            {
                context.insert("ec2:InstanceID".into(), vec![id.into()]);
                context.insert(
                    "ec2:InstanceType".into(),
                    vec![instance.spec.instance_type.clone()],
                );
                if let Some(subnet) = scope.subnets.get(&instance.spec.subnet_id) {
                    context.insert("ec2:AvailabilityZone".into(), vec![subnet.zone.clone()]);
                }
            }
            resources.push(arn("instance", id));
        } else if action.starts_with("Describe") || action.starts_with("List") {
            resources.push("*".into());
        } else {
            match action {
                "CreateVpc" => resources.push(arn("vpc", &input.resource_id("vpc"))),
                "CreateDhcpOptions" => {
                    resources.push(arn(dhcp::RECORD, &input.resource_id(dhcp::PREFIX)))
                }
                "AssociateDhcpOptions" => {
                    resources.push(arn("vpc", input.required("VpcId")?));
                    let id = input.required("DhcpOptionsId")?;
                    if id != "default" {
                        resources.push(arn(dhcp::RECORD, id));
                    }
                }
                "DeleteDhcpOptions" => {
                    resources.push(arn(dhcp::RECORD, input.required("DhcpOptionsId")?))
                }
                "CreateTags" | "DeleteTags" => {
                    for id in input.indexed("ResourceId")? {
                        let kind = security_group_tags::TagResourceKind::parse(&id)?;
                        resources.push(arn(kind.arn_kind(), &id));
                    }
                }
                "CreateSubnet" => {
                    resources.push(arn("subnet", &input.resource_id("subnet")));
                    resources.push(arn("vpc", input.required("VpcId")?));
                }
                "CreateSecurityGroup" => {
                    resources.push(arn("security-group", &input.resource_id("sg")));
                    resources.push(arn("vpc", input.required("VpcId")?));
                }
                "CreateNetworkInterface" => {
                    resources.push(arn("network-interface", &input.resource_id("eni")));
                    resources.push(arn("subnet", input.required("SubnetId")?));
                    for id in input.indexed("SecurityGroupId")? {
                        resources.push(arn("security-group", &id));
                    }
                }
                "CreateRouteTable" => {
                    resources.push(arn("route-table", &input.resource_id("rtb")));
                    resources.push(arn("vpc", input.required("VpcId")?));
                }
                "CreateInternetGateway" => {
                    resources.push(arn("internet-gateway", &input.resource_id("igw")))
                }
                "AllocateAddress" => {
                    resources.push(arn("elastic-ip", &input.resource_id("eipalloc")))
                }
                "AssociateAddress" => {
                    resources.push(arn("elastic-ip", input.required("AllocationId")?));
                    let resource = match elastic_ips::target(input)? {
                        elastic_ips::Target::Instance(id) => arn("instance", id),
                        elastic_ips::Target::Interface(id) => arn("network-interface", id),
                    };
                    resources.push(resource);
                }
                "DisassociateAddress" => {
                    let id = input.required("AssociationId")?;
                    if let Some((address, association)) = scope
                        .and_then(|scope| scope.address_with_association(id))
                        .and_then(|address| {
                            address
                                .association
                                .as_ref()
                                .map(|association| (address, association))
                        })
                    {
                        resources.push(arn("elastic-ip", &address.allocation_id));
                        resources.push(arn("network-interface", &association.eni_id));
                    }
                }
                "CreateNatGateway" => {
                    resources.push(arn("natgateway", &input.resource_id("nat")));
                    if let Some(id) = input.one("SubnetId")? {
                        resources.push(arn("subnet", id));
                    }
                    if let Some(id) = input.one("AllocationId")? {
                        resources.push(arn("elastic-ip", id));
                    }
                }
                "CreateVpcEndpoint" => {
                    resources.push(arn(
                        endpoints::ARN_KIND,
                        &input.resource_id(endpoints::ID_PREFIX),
                    ));
                    resources.push(arn("vpc", input.required("VpcId")?));
                }
                "DeleteVpc" | "ModifyVpcAttribute" => {
                    resources.push(arn("vpc", input.required("VpcId")?))
                }
                "DeleteSubnet" | "ModifySubnetAttribute" => {
                    resources.push(arn("subnet", input.required("SubnetId")?))
                }
                "DeleteSecurityGroup"
                | "AuthorizeSecurityGroupIngress"
                | "RevokeSecurityGroupIngress"
                | "AuthorizeSecurityGroupEgress"
                | "RevokeSecurityGroupEgress" => {
                    resources.push(arn("security-group", input.required("GroupId")?))
                }
                "DeleteNetworkInterface" => resources.push(arn(
                    "network-interface",
                    input.required("NetworkInterfaceId")?,
                )),
                "DeleteRouteTable"
                | "CreateRoute"
                | "ReplaceRoute"
                | "DeleteRoute"
                | "AssociateRouteTable" => {
                    resources.push(arn("route-table", input.required("RouteTableId")?));
                    if action == "AssociateRouteTable" {
                        resources.push(arn("subnet", input.required("SubnetId")?));
                    }
                }
                "DisassociateRouteTable" | "ReplaceRouteTableAssociation" => {
                    let association = input.required("AssociationId")?;
                    let (table, subnet) = scope
                        .and_then(|scope| scope.route_table_association(association))
                        .ok_or_else(|| route_table_association_not_found(association))?;
                    vpc = Some(table.vpc_id.clone());
                    resources.push(arn("route-table", &table.id));
                    if action == "ReplaceRouteTableAssociation" {
                        let target = input.required("RouteTableId")?;
                        if target != table.id {
                            resources.push(arn("route-table", target));
                        }
                        if let Some(subnet) = subnet {
                            resources.push(arn("subnet", subnet));
                        }
                    }
                }
                "DeleteInternetGateway" | "AttachInternetGateway" | "DetachInternetGateway" => {
                    resources.push(arn(
                        "internet-gateway",
                        input.required("InternetGatewayId")?,
                    ));
                    if action != "DeleteInternetGateway" {
                        resources.push(arn("vpc", input.required("VpcId")?));
                    }
                }
                "ReleaseAddress" => {
                    resources.push(arn("elastic-ip", input.required("AllocationId")?))
                }
                "DeleteNatGateway" => {
                    resources.push(arn("natgateway", input.required("NatGatewayId")?))
                }
                "ModifyVpcEndpoint" => {
                    resources.push(arn(endpoints::ARN_KIND, input.required("VpcEndpointId")?))
                }
                "DeleteVpcEndpoints" => {
                    for id in input.indexed("VpcEndpointId")? {
                        resources.push(arn(endpoints::ARN_KIND, &id));
                    }
                }
                "TerminateInstances" | "StartInstances" | "StopInstances" => {
                    for id in input.indexed("InstanceId")? {
                        resources.push(arn("instance", &id));
                    }
                }
                "ModifyInstanceMetadataOptions" => {
                    resources.push(arn("instance", input.required("InstanceId")?));
                }
                "RunInstances" => {
                    let instance_id = input.resource_id("i");
                    resources.push(arn("instance", &instance_id));
                    if local_image(input.required("ImageId")?)
                        .is_some_and(|image| image.root_volume().is_some())
                    {
                        if let Some(id) = root_volume::volume_id(&instance_id) {
                            resources.push(arn("volume", &id));
                        }
                    }
                    resources.push(arn("network-interface", &input.resource_id("eni")));
                    resources.push(format!(
                        "arn:aws:ec2:{}::image/{}",
                        request.region,
                        input.required("ImageId")?
                    ));
                    let subnet = input.required("SubnetId")?;
                    resources.push(arn("subnet", subnet));
                    let mut groups = input.indexed("SecurityGroupId")?;
                    if groups.is_empty() {
                        if let Some(default) = scope.and_then(|scope| {
                            scope.security_groups.values().find(|group| {
                                group.is_default && Some(&group.vpc_id) == vpc.as_ref()
                            })
                        }) {
                            groups.push(default.id.clone());
                        }
                    }
                    if groups.is_empty() {
                        return Err(denied());
                    }
                    for id in groups {
                        resources.push(arn("security-group", &id));
                    }
                }
                _ => resources.push("*".into()),
            }
        }
        if let Some(vpc) = vpc {
            context.insert("ec2:Vpc".into(), vec![arn("vpc", &vpc)]);
        }
        context.extend(
            locallycloud_core::integration::request_context::verified_request_context(request),
        );
        if resources.is_empty() {
            resources.push("*".into());
        }
        let resources = resources
            .into_iter()
            .map(|resource| {
                let mut resource_context = context.clone();
                let resource_id = resource
                    .rsplit(':')
                    .next()
                    .and_then(|tail| tail.split_once('/'));
                let scope = match (action, resource_id) {
                    ("StartInstances" | "StopInstances", Some(("instance", id))) => self
                        .owned_resource_key(
                            &state,
                            &request.account_id,
                            &request.region,
                            ResourceKind::Instance,
                            id,
                        )
                        .and_then(|key| state.get(&key)),
                    _ => scope,
                };
                if let Some((kind, id)) = resource_id {
                    match (action, kind) {
                        ("ReplaceRoute" | "ReplaceRouteTableAssociation", "route-table") => {
                            resource_context.insert("ec2:RouteTableID".into(), vec![id.into()]);
                        }
                        ("ReplaceRouteTableAssociation", "subnet") => {
                            resource_context.insert("ec2:SubnetID".into(), vec![id.into()]);
                        }
                        ("AssociateDhcpOptions" | "DeleteDhcpOptions", dhcp::RECORD) => {
                            resource_context.insert("ec2:DhcpOptionsID".into(), vec![id.into()]);
                        }
                        ("AssociateDhcpOptions", "vpc") => {
                            resource_context.insert("ec2:VpcID".into(), vec![id.into()]);
                            resource_context.insert("ec2:Tenancy".into(), vec!["default".into()]);
                        }
                        ("AssociateAddress" | "DisassociateAddress", "elastic-ip") => {
                            if let Some(address) = state
                                .get(&(request.account_id.clone(), request.region.clone()))
                                .and_then(|scope| scope.elastic_ips.get(id))
                            {
                                resource_context.insert("ec2:AllocationId".into(), vec![id.into()]);
                                resource_context.insert("ec2:Domain".into(), vec!["vpc".into()]);
                                resource_context.insert(
                                    "ec2:PublicIpAddress".into(),
                                    vec![address.public_ip.to_string()],
                                );
                            }
                        }
                        ("AssociateAddress" | "DisassociateAddress", "network-interface") => {
                            let eni = self
                                .owned_resource_key(
                                    &state,
                                    &request.account_id,
                                    &request.region,
                                    ResourceKind::NetworkInterface,
                                    id,
                                )
                                .and_then(|key| state.get(&key)?.network_interfaces.get(id));
                            if let Some(eni) = eni {
                                resource_context
                                    .insert("ec2:NetworkInterfaceID".into(), vec![id.into()]);
                                resource_context
                                    .insert("ec2:AvailabilityZone".into(), vec![eni.zone.clone()]);
                                resource_context
                                    .insert("ec2:Vpc".into(), vec![arn("vpc", &eni.vpc_id)]);
                                resource_context.insert(
                                    "ec2:Subnet".into(),
                                    vec![arn("subnet", &eni.subnet_id)],
                                );
                            }
                        }
                        ("RunInstances", "volume") => {
                            if let Some(config) = input.root_volume.or_else(|| {
                                input
                                    .one("ImageId")
                                    .ok()
                                    .flatten()
                                    .and_then(local_image)
                                    .and_then(LocalImage::root_volume)
                                    .map(|(_, config)| config)
                            }) {
                                resource_context.insert(
                                    "ec2:VolumeSize".into(),
                                    vec![config.size_gib.to_string()],
                                );
                                resource_context.insert(
                                    "ec2:VolumeType".into(),
                                    vec![config.volume_type.as_str().into()],
                                );
                                resource_context
                                    .insert("ec2:Encrypted".into(), vec!["false".into()]);
                            }
                        }
                        (_, "instance") => {
                            if matches!(action, "StartInstances" | "StopInstances") {
                                let instance = scope.and_then(|scope| scope.instances.get(id));
                                if let Some(instance) = instance {
                                    resource_context.insert(
                                        "ec2:Vpc".into(),
                                        vec![arn("vpc", &instance.spec.vpc_id)],
                                    );
                                    resource_context.insert(
                                        "ec2:Subnet".into(),
                                        vec![arn("subnet", &instance.spec.subnet_id)],
                                    );
                                }
                            }
                            if action == "RunInstances" {
                                resource_context.insert(
                                    "ec2:MetadataHttpTokens".into(),
                                    vec![input.metadata_options.http_tokens.as_str().into()],
                                );
                                resource_context.insert(
                                    "ec2:MetadataHttpEndpoint".into(),
                                    vec![input.metadata_options.http_endpoint.as_str().into()],
                                );
                            }
                            if let Some(update) = input.metadata_update {
                                if let Some(tokens) = update.tokens {
                                    resource_context.insert(
                                        "ec2:MetadataHttpTokens".into(),
                                        vec![tokens.as_str().into()],
                                    );
                                }
                                if let Some(endpoint) = update.endpoint {
                                    resource_context.insert(
                                        "ec2:MetadataHttpEndpoint".into(),
                                        vec![endpoint.as_str().into()],
                                    );
                                }
                            }
                            let profile_arn = if action == "RunInstances" {
                                profile.as_ref().map(|profile| &profile.arn)
                            } else {
                                scope
                                    .and_then(|scope| scope.instances.get(id))
                                    .filter(|instance| instance.owner == request.account_id)
                                    .and_then(|instance| instance.profile.as_ref())
                                    .map(|profile| &profile.arn)
                            };
                            if let Some(arn) = profile_arn {
                                resource_context
                                    .insert("ec2:InstanceProfile".into(), vec![arn.clone()]);
                            }
                        }
                        _ => {}
                    }
                }
                let resource_tags = resource_id.and_then(|(kind, id)| {
                    let scope = scope?;
                    match kind {
                        dhcp::RECORD => scope.dhcp_options.get(id).map(|set| &set.tags),
                        endpoints::ARN_KIND => scope.vpc_endpoints.get(id).map(|ep| &ep.tags),
                        "vpc" => scope
                            .vpcs
                            .get(id)
                            .filter(|value| value.owner == request.account_id)
                            .map(|value| &value.tags),
                        "subnet" => scope
                            .subnets
                            .get(id)
                            .filter(|value| value.owner == request.account_id)
                            .map(|value| &value.tags),
                        "security-group" => scope
                            .security_groups
                            .get(id)
                            .filter(|value| value.owner == request.account_id)
                            .map(|value| &value.tags),
                        "instance" => scope
                            .instances
                            .get(id)
                            .filter(|value| value.owner == request.account_id)
                            .map(|value| &value.tags),
                        _ => None,
                    }
                });
                for (key, value) in resource_tags.into_iter().flatten() {
                    resource_context.insert(format!("aws:ResourceTag/{key}"), vec![value.clone()]);
                    resource_context.insert(format!("ec2:ResourceTag/{key}"), vec![value.clone()]);
                }
                (resource, resource_context)
            })
            .collect::<Vec<_>>();
        drop(state);
        if !tags.is_empty() {
            let mut tag_context = context.clone();
            tag_context.insert("ec2:CreateAction".into(), vec![action.into()]);
            let (resource_kind, id_kind) = match action {
                "CreateVpc" => ("vpc", "vpc"),
                "CreateDhcpOptions" => (dhcp::RECORD, dhcp::PREFIX),
                "CreateSubnet" => ("subnet", "subnet"),
                "RunInstances" => ("instance", "i"),
                "CreateVpcEndpoint" => (endpoints::ARN_KIND, endpoints::ID_PREFIX),
                _ => ("security-group", "sg"),
            };
            evaluator
                .authorize(AuthorizationRequest {
                    request_identity: caller.clone(),
                    delegated_identity: delegated.clone(),
                    source_service: "ec2".into(),
                    action: "ec2:CreateTags".into(),
                    resource: arn(resource_kind, &input.resource_id(id_kind)),
                    context: tag_context,
                })
                .map_err(|_| denied())?;
        }
        for (resource, context) in resources {
            evaluator
                .authorize(AuthorizationRequest {
                    request_identity: caller.clone(),
                    delegated_identity: delegated.clone(),
                    source_service: "ec2".into(),
                    action: format!("ec2:{action}"),
                    resource,
                    context,
                })
                .map_err(|_| denied())?;
        }
        if let Some(profile) = &profile {
            let instance = arn("instance", &input.resource_id("i"));
            evaluator
                .authorize_service_role_assignment(ServiceRoleAuthorizationRequest {
                    execution_region: Some(request.region.clone()),
                    delegated_caller: delegated,
                    caller_context:
                        locallycloud_core::integration::request_context::verified_request_context(
                            request,
                        ),
                    source_arn: Some(instance.clone()),
                    caller,
                    role_arn: profile.role_arn.clone(),
                    service_principal: instance_profile::SERVICE_PRINCIPAL.into(),
                    action: "ec2:RunInstances".into(),
                    resource: instance,
                })
                .map_err(|_| denied())?;
        }
        Ok(profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::integration::authorization::{
        AuthorizationError, AuthorizationEvaluator,
    };
    use locallycloud_core::integration::identity::{CallerIdentity, PRINCIPAL_HEADER};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn instance_defaults_match_omission_and_reject_other_modes() {
        let handler = Ec2Handler::default();
        let defaults = request("Action=RunInstances");
        let explicit = request(concat!(
            "Action=RunInstances&CreditSpecification.CpuCredits=unlimited",
            "&DisableApiStop=false&DisableApiTermination=false",
            "&EbsOptimized=false&HibernationOptions.Configured=false&Monitoring.Enabled=false",
        ));
        let mut omitted_input = Input::parse(&defaults).unwrap();
        let mut explicit_input = Input::parse(&explicit).unwrap();
        handler
            .authorize_input(&defaults, &mut omitted_input)
            .unwrap();
        handler
            .authorize_input(&explicit, &mut explicit_input)
            .unwrap();
        assert_eq!(
            explicit_input.eni_idempotency_params(),
            omitted_input.eni_idempotency_params(),
        );

        for flag in [
            "CreditSpecification.CpuCredits=standard",
            "DisableApiStop=true",
            "DisableApiTermination=true",
            "EbsOptimized=true",
            "HibernationOptions.Configured=true",
            "Monitoring.Enabled=true",
        ] {
            let req = request(&format!("Action=RunInstances&{flag}"));
            let mut input = Input::parse(&req).unwrap();
            assert!(matches!(
                handler.authorize_input(&req, &mut input),
                Err(Ec2Error {
                    code: "UnsupportedOperation",
                    ..
                })
            ));
        }
    }

    struct Policy {
        allowed: Mutex<Vec<(String, String)>>,
        require_role: AtomicBool,
        calls: Mutex<Vec<AuthorizationRequest>>,
        profile: Mutex<Option<Ec2InstanceProfile>>,
        pass_role: AtomicBool,
        assignments: Mutex<Vec<ServiceRoleAuthorizationRequest>>,
    }
    impl AuthorizationEvaluator for Policy {
        fn strict_sigv4_required(&self) -> bool {
            true
        }
        fn resolve_ec2_instance_profile(
            &self,
            account: &str,
            selector: &str,
        ) -> Result<Ec2InstanceProfile, AuthorizationError> {
            self.profile
                .lock()
                .unwrap()
                .as_ref()
                .filter(|profile| {
                    account == "111" && (selector == "web" || selector == profile.arn)
                })
                .cloned()
                .ok_or(AuthorizationError::InvalidRequest)
        }
        fn authorize_service_role_assignment(
            &self,
            request: ServiceRoleAuthorizationRequest,
        ) -> Result<(), AuthorizationError> {
            self.assignments.lock().unwrap().push(request);
            if self.pass_role.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        }
        fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
            let role_ok = !self.require_role.load(Ordering::SeqCst)
                || matches!(&request.delegated_identity,Some(CallerIdentity::AssumedRole {role_arn,..}) if role_arn=="arn:aws:iam::111:role/operator");
            let allowed = role_ok
                && self
                    .allowed
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(action, resource)| {
                        action == &request.action
                            && (resource == &request.resource
                                || resource
                                    .strip_suffix('*')
                                    .is_some_and(|prefix| request.resource.starts_with(prefix)))
                    });
            self.calls.lock().unwrap().push(request);
            if allowed {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        }
    }
    fn request(form: &str) -> ServiceRequest {
        let mut request = crate::tests::request("111", "us-east-1", form);
        request.headers.insert(http::header::AUTHORIZATION,http::HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=AKIALOW/20261019/us-east-1/ec2/aws4_request, SignedHeaders=host, Signature=unchecked-unit-fixture"));
        request.headers.insert(
            "x-locallycloud-verified-external-sigv4",
            http::HeaderValue::from_static("1"),
        );
        request
    }
    async fn response(handler: &Ec2Handler, request: ServiceRequest) -> (u16, String) {
        let response = handler.handle(request).await;
        let status = response.status().as_u16();
        let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
    fn policy(registry: &Arc<ServiceRegistry>, handler: Arc<Ec2Handler>) -> Arc<Policy> {
        let policy = Arc::new(Policy {
            allowed: Mutex::new(Vec::new()),
            require_role: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
            profile: Mutex::new(None),
            pass_role: AtomicBool::new(false),
            assignments: Mutex::new(Vec::new()),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            handler,
            policy.clone(),
        );
        policy
    }

    #[tokio::test]
    async fn replacing_subnet_route_table_requires_authority_for_both_tables_and_subnet() {
        let registry = Arc::new(ServiceRegistry::new());
        let handler = register(&registry);
        let describe = "Action=DescribeRouteTables";
        let create =
            async |form: &str| crate::tests::call(&handler, "111", "us-east-1", form).await;
        let (_, xml) = create("Action=CreateVpc&CidrBlock=10.88.0.0%2F16").await;
        let vpc = crate::tests::id(&xml, "vpcId");
        let (_, xml) = create(describe).await;
        let source = crate::tests::id(&xml, "routeTableId");
        let (_, xml) = create(&format!("Action=CreateRouteTable&VpcId={vpc}")).await;
        let target = crate::tests::id(&xml, "routeTableId");
        let (_, xml) = create(&format!(
            "Action=CreateSubnet&VpcId={vpc}&CidrBlock=10.88.1.0%2F24"
        ))
        .await;
        let subnet = crate::tests::id(&xml, "subnetId");
        let (_, xml) = create(&format!(
            "Action=AssociateRouteTable&RouteTableId={source}&SubnetId={subnet}"
        ))
        .await;
        let association = crate::tests::id(&xml, "associationId");
        let replace = format!(
            "Action=ReplaceRouteTableAssociation&AssociationId={association}&RouteTableId={target}"
        );
        let policy = policy(&registry, handler.clone());
        let action = "ec2:ReplaceRouteTableAssociation";
        for resource in [
            format!("route-table/{source}"),
            format!("route-table/{target}"),
            format!("subnet/{subnet}"),
        ] {
            let (status, body) = response(&handler, request(&replace)).await;
            assert_eq!(status, 403, "{body}");
            assert!(body.contains("UnauthorizedOperation"));
            policy.allowed.lock().unwrap().push((
                action.into(),
                format!("arn:aws:ec2:us-east-1:111:{resource}"),
            ));
        }
        let (status, body) = response(&handler, request(&replace)).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains("<newAssociationId>"));
    }

    #[tokio::test]
    async fn ec2_operator_denies_unsigned_and_requires_exact_group_permission() {
        let registry = Arc::new(ServiceRegistry::new());
        let handler = register(&registry);
        let (_, vpc) = crate::tests::call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.88.0.0%2F16",
        )
        .await;
        let vpc = crate::tests::id(&vpc, "vpcId");
        let (_, group) = crate::tests::call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=app&GroupDescription=app"),
        )
        .await;
        let group = crate::tests::id(&group, "groupId");
        let policy = policy(&registry, handler.clone());
        let mutation=format!("Action=AuthorizeSecurityGroupIngress&GroupId={group}&IpProtocol=tcp&FromPort=8080&ToPort=8080&CidrIp=10.88.0.0%2F16");
        let (status, body) = response(&handler, request(&mutation)).await;
        assert_eq!(status, 403, "{body}");
        assert!(body.contains("UnauthorizedOperation"));
        {
            let state = handler.scopes.lock().unwrap();
            assert!(
                state[&("111".into(), "us-east-1".into())].security_groups[&group]
                    .ingress
                    .is_empty()
            );
        }
        let mut unsigned = request(&mutation);
        unsigned
            .headers
            .remove("x-locallycloud-verified-external-sigv4");
        assert_eq!(response(&handler, unsigned).await.0, 403);
        let arn = format!("arn:aws:ec2:us-east-1:111:security-group/{group}");
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:AuthorizeSecurityGroupIngress".into(), arn.clone()));
        assert_eq!(response(&handler, request(&mutation)).await.0, 200);
        let call = policy.calls.lock().unwrap().last().cloned().unwrap();
        assert_eq!(call.resource, arn);
        assert_eq!(
            call.context["ec2:Vpc"],
            vec![format!("arn:aws:ec2:us-east-1:111:vpc/{vpc}")]
        );
        assert_eq!(
            call.request_identity.access_key_id.as_deref(),
            Some("AKIALOW")
        );
        assert!(call.delegated_identity.is_none());
        assert_eq!(
            response(&handler, request("Action=DescribeSubnets"))
                .await
                .0,
            403
        );
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:DescribeSubnets".into(), "*".into()));
        assert_eq!(
            response(&handler, request("Action=DescribeSubnets"))
                .await
                .0,
            200
        );
        assert_eq!(policy.calls.lock().unwrap().last().unwrap().resource, "*");
    }

    #[tokio::test]
    async fn instance_attribute_authorizes_the_requested_instance() {
        let registry = Arc::new(ServiceRegistry::new());
        let mut handler =
            Ec2Handler::with_instance_runtime(crate::tests::mock_runtime(false).await);
        let (_, subnet, _) = crate::tests::instance_network(&handler).await;
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}");
        let (status, body) = crate::tests::call(&handler, "111", "us-east-1", &launch).await;
        assert_eq!(status, 200, "{body}");
        let id = crate::tests::id(&body, "instanceId");
        handler.registry = Some(Arc::downgrade(&registry));
        let handler = Arc::new(handler);
        let policy = policy(&registry, handler.clone());
        let arn = format!("arn:aws:ec2:us-east-1:111:instance/{id}");
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:DescribeInstanceAttribute".into(), arn.clone()));
        let read =
            format!("Action=DescribeInstanceAttribute&attribute=disableApiStop&instanceId={id}");
        assert_eq!(response(&handler, request(&read)).await.0, 200);
        assert_eq!(policy.calls.lock().unwrap().last().unwrap().resource, arn);
        let (status, body) = response(&handler, request(&format!("{read}&InstanceId={id}"))).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains("<Code>InvalidParameterValue</Code>"));
        assert_eq!(policy.calls.lock().unwrap().len(), 1);

        let write =
            format!("Action=ModifyInstanceAttribute&InstanceId={id}&SourceDestCheck.Value=false");
        assert_eq!(response(&handler, request(&write)).await.0, 403);
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:ModifyInstanceAttribute".into(), arn.clone()));
        assert_eq!(response(&handler, request(&write)).await.0, 200);
        let calls = policy.calls.lock().unwrap();
        let write = calls.last().unwrap();
        assert_eq!(write.resource, arn);
        assert_eq!(write.context["ec2:Attribute"], ["sourceDestCheck"]);
        assert_eq!(write.context["ec2:Attribute/sourceDestCheck"], ["false"]);
    }

    #[tokio::test]
    async fn creations_authorize_actual_ids_and_delegation_requires_core_attestation() {
        let registry = Arc::new(ServiceRegistry::new());
        let handler = register(&registry);
        let policy = policy(&registry, handler.clone());
        policy.allowed.lock().unwrap().push((
            "ec2:CreateVpc".into(),
            "arn:aws:ec2:us-east-1:111:vpc/*".into(),
        ));
        let (status, body) = response(
            &handler,
            request("Action=CreateVpc&CidrBlock=10.89.0.0%2F16"),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let created = crate::tests::id(&body, "vpcId");
        assert_eq!(
            policy.calls.lock().unwrap().last().unwrap().resource,
            format!("arn:aws:ec2:us-east-1:111:vpc/{created}")
        );
        policy.require_role.store(true, Ordering::SeqCst);
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:DescribeVpcs".into(), "*".into()));
        let mut delegated = request("Action=DescribeVpcs");
        delegated.headers.insert(
            PRINCIPAL_HEADER,
            http::HeaderValue::from_static("arn:aws:iam::111:role/operator/session"),
        );
        assert_eq!(response(&handler, delegated.clone()).await.0, 403);
        assert!(policy
            .calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .delegated_identity
            .is_none());
        delegated
            .headers
            .remove("x-locallycloud-verified-external-sigv4");
        delegated.headers.remove(http::header::AUTHORIZATION);
        delegated.headers.insert(
            "x-locallycloud-verified-internal-scope",
            http::HeaderValue::from_static("1"),
        );
        locallycloud_core::integration::identity::IdentityPropagator::attach(
            &mut delegated.headers,
            &CallerIdentity::AssumedRole {
                role_arn: "arn:aws:iam::111:role/operator".into(),
                session_name: "session".into(),
            },
        );
        assert_eq!(response(&handler, delegated.clone()).await.0, 200);
        assert!(matches!(
            policy
                .calls
                .lock()
                .unwrap()
                .last()
                .unwrap()
                .delegated_identity,
            Some(CallerIdentity::AssumedRole { .. })
        ));
        delegated.headers.insert(
            PRINCIPAL_HEADER,
            http::HeaderValue::from_static("arn:aws:iam::222:role/operator/session"),
        );
        assert_eq!(response(&handler, delegated).await.0, 403);
    }
    #[tokio::test]
    async fn instance_profile_requires_pass_role_without_effects_and_retains_immutable_binding() {
        let registry = Arc::new(ServiceRegistry::new());
        let runtime = crate::tests::mock_runtime(false).await;
        let database = crate::durability_tests::TestDb::new();
        let mut handler = database.handler(7).unwrap();
        handler.runtime = Some(runtime.clone());
        let (_, subnet, group) = crate::tests::instance_network(&handler).await;
        handler.registry = Some(Arc::downgrade(&registry));
        let handler = Arc::new(handler);
        let policy = policy(&registry, handler.clone());
        policy.allowed.lock().unwrap().extend(
            ["RunInstances", "DescribeInstances", "StartInstances"]
                .map(|action| (format!("ec2:{action}"), "*".into())),
        );
        let profile = Ec2InstanceProfile {
            arn: "arn:aws:iam::111:instance-profile/team/web".into(),
            id: "AIPAORIGINAL".into(),
            role_arn: "arn:aws:iam::111:role/team/web".into(),
            role_name: "web".into(),
            role_id: "AROAORIGINAL".into(),
        };
        *policy.profile.lock().unwrap() = Some(profile.clone());
        let launch = format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&SecurityGroupId.1={group}");
        let by_name = format!("{launch}&IamInstanceProfile.Name=web");
        let invalid = format!("{by_name}&IamInstanceProfile.Arn={}", profile.arn);
        assert_eq!(response(&handler, request(&invalid)).await.0, 400);
        assert_eq!(response(&handler, request(&by_name)).await.0, 403);
        assert_eq!(runtime.starts.load(Ordering::SeqCst), 0);
        {
            let scopes = handler.scopes.lock().unwrap();
            assert!(scopes
                .values()
                .all(|scope| scope.instances.is_empty() && scope.network_interfaces.is_empty()));
        }

        policy.pass_role.store(true, Ordering::SeqCst);
        let by_arn = format!("{launch}&IamInstanceProfile.Arn={}", profile.arn);
        let (status, body) = response(&handler, request(&by_arn)).await;
        assert_eq!(status, 200, "{body}");
        let instance = crate::tests::id(&body, "instanceId");
        {
            let calls = policy.calls.lock().unwrap();
            let arn = format!("arn:aws:ec2:us-east-1:111:instance/{instance}");
            let launch = calls.iter().find(|call| call.resource == arn).unwrap();
            assert_eq!(launch.context["ec2:MetadataHttpTokens"], ["required"]);
            assert_eq!(launch.context["ec2:MetadataHttpEndpoint"], ["enabled"]);
        }
        let context = policy.assignments.lock().unwrap().last().cloned().unwrap();
        assert_eq!(
            context.source_arn,
            Some(format!("arn:aws:ec2:us-east-1:111:instance/{instance}"))
        );
        assert_eq!(context.role_arn, profile.role_arn);
        assert_eq!(context.service_principal, "ec2.amazonaws.com");
        assert_eq!(*runtime.profile.lock().unwrap(), Some(profile.clone()));

        let metadata = format!(
            "Action=ModifyInstanceMetadataOptions&InstanceId={instance}&HttpTokens=optional"
        );
        assert_eq!(response(&handler, request(&metadata)).await.0, 403);
        assert!(runtime.applied_metadata.lock().unwrap().is_none());
        let arn = format!("arn:aws:ec2:us-east-1:111:instance/{instance}");
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:ModifyInstanceMetadataOptions".into(), arn.clone()));
        assert_eq!(response(&handler, request(&metadata)).await.0, 200);
        {
            let calls = policy.calls.lock().unwrap();
            let modification = calls.last().unwrap();
            assert_eq!(modification.resource, arn);
            assert_eq!(modification.context["ec2:MetadataHttpTokens"], ["optional"]);
            assert!(!modification
                .context
                .contains_key("ec2:MetadataHttpEndpoint"));
        }
        handler.shutdown().await;

        let mut restored = database.handler(7).unwrap();
        restored.registry = Some(Arc::downgrade(&registry));
        restored.runtime = Some(runtime.clone());
        let (status, body) = response(&restored, request("Action=DescribeInstances")).await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(&format!(
            "<iamInstanceProfile><arn>{}</arn><id>{}</id></iamInstanceProfile>",
            profile.arn, profile.id
        )));
        let start = format!("Action=StartInstances&InstanceId.1={instance}");
        let mut replaced = profile.clone();
        replaced.role_id = "AROARECREATED".into();
        *policy.profile.lock().unwrap() = Some(replaced);
        assert_eq!(response(&restored, request(&start)).await.0, 400);
        assert_eq!(runtime.starts.load(Ordering::SeqCst), 1);
        policy.pass_role.store(false, Ordering::SeqCst);
        *policy.profile.lock().unwrap() = Some(profile.clone());
        assert_eq!(response(&restored, request(&start)).await.0, 200);
        assert_eq!(runtime.starts.load(Ordering::SeqCst), 2);
        assert_eq!(*runtime.profile.lock().unwrap(), Some(profile));
        restored.shutdown().await;
    }

    #[tokio::test]
    async fn start_instances_requires_exact_instance_authority_before_runtime_launch() {
        let registry = Arc::new(ServiceRegistry::new());
        let runtime = crate::tests::mock_runtime(false).await;
        let handler = register_with_instance_runtime(&registry, runtime.clone());
        let (vpc, subnet, group) = crate::tests::instance_network(&handler).await;
        let form=format!("Action=RunInstances&ImageId=ami-locallycloud-http&InstanceType={TEST_INSTANCE_TYPE}&MinCount=1&MaxCount=1&SubnetId={subnet}&SecurityGroupId.1={group}");
        let req = crate::tests::request("111", "us-east-1", &form);
        let spec = match handler
            .prepare_instance(&req, &Input::parse(&req).unwrap(), None)
            .unwrap()
        {
            PreparedInstance::Launch(spec) => spec,
            _ => panic!("new instance"),
        };
        handler
            .scopes
            .lock()
            .unwrap()
            .get_mut(&("111".into(), "us-east-1".into()))
            .unwrap()
            .instances
            .get_mut(&spec.instance_id)
            .unwrap()
            .state = InstanceState::Stopped;
        let policy = policy(&registry, handler.clone());
        let start = format!("Action=StartInstances&InstanceId.1={}", spec.instance_id);
        assert_eq!(response(&handler, request(&start)).await.0, 403);
        assert_eq!(runtime.starts.load(Ordering::SeqCst), 0);
        let resource = format!("arn:aws:ec2:us-east-1:111:instance/{}", spec.instance_id);
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:StartInstances".into(), resource.clone()));
        assert_eq!(response(&handler, request(&start)).await.0, 200);
        let call = policy.calls.lock().unwrap().last().cloned().unwrap();
        assert_eq!(call.resource, resource);
        assert_eq!(
            call.context["ec2:Vpc"],
            vec![format!("arn:aws:ec2:us-east-1:111:vpc/{vpc}")]
        );
        let stop = format!("Action=StopInstances&InstanceId.1={}", spec.instance_id);
        assert_eq!(response(&handler, request(&stop)).await.0, 403);
        assert!(runtime.has_running_instances());
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:StopInstances".into(), resource.clone()));
        assert_eq!(response(&handler, request(&stop)).await.0, 200);
        assert!(!runtime.has_running_instances());
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:TerminateInstances".into(), resource));
        assert_eq!(
            response(
                &handler,
                request(&format!(
                    "Action=TerminateInstances&InstanceId.1={}",
                    spec.instance_id
                ))
            )
            .await
            .0,
            200
        );
    }
    #[tokio::test]
    async fn security_group_tag_on_create_requires_create_tags_permission() {
        let registry = Arc::new(ServiceRegistry::new());
        let handler = register(&registry);
        let (_, vpc) = crate::tests::call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.89.0.0%2F16",
        )
        .await;
        let vpc = crate::tests::id(&vpc, "vpcId");
        let policy = policy(&registry, handler.clone());
        let group_prefix = "arn:aws:ec2:us-east-1:111:security-group/*";
        policy.allowed.lock().unwrap().extend([
            ("ec2:CreateSecurityGroup".into(), group_prefix.into()),
            (
                "ec2:CreateSecurityGroup".into(),
                format!("arn:aws:ec2:us-east-1:111:vpc/{vpc}"),
            ),
        ]);
        let form = format!("Action=CreateSecurityGroup&VpcId={vpc}&GroupName=iam-tagged&GroupDescription=tagged&TagSpecification.1.ResourceType=security-group&TagSpecification.1.Tag.1.Key=Owner&TagSpecification.1.Tag.1.Value=Accounting");
        let (status, body) = response(&handler, request(&form)).await;
        assert_eq!(status, 403, "{body}");
        assert!(!handler
            .scopes
            .lock()
            .unwrap()
            .get(&("111".into(), "us-east-1".into()))
            .unwrap()
            .security_groups
            .values()
            .any(|group| group.name == "iam-tagged"));
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:CreateTags".into(), group_prefix.into()));
        let (status, body) = response(&handler, request(&form)).await;
        assert_eq!(status, 200, "{body}");
        let id = crate::tests::id(&body, "groupId");
        let calls = policy.calls.lock().unwrap();
        let tags = calls
            .iter()
            .rev()
            .find(|call| call.action == "ec2:CreateTags")
            .unwrap();
        assert_eq!(
            tags.resource,
            format!("arn:aws:ec2:us-east-1:111:security-group/{id}")
        );
        assert_eq!(
            tags.context.get("ec2:CreateAction"),
            Some(&vec!["CreateSecurityGroup".into()])
        );
        assert_eq!(
            tags.context.get("aws:RequestTag/Owner"),
            Some(&vec!["Accounting".into()])
        );
        assert_eq!(tags.context.get("aws:TagKeys"), Some(&vec!["Owner".into()]));
    }
    #[tokio::test]
    async fn endpoint_tags_require_resource_permissions_before_publishing() {
        let registry = Arc::new(ServiceRegistry::new());
        let handler = register(&registry);
        let (_, created) = crate::tests::call(
            &handler,
            "111",
            "us-east-1",
            "Action=CreateVpc&CidrBlock=10.96.0.0%2F16",
        )
        .await;
        let vpc = crate::tests::id(&created, "vpcId");
        let (_, created) = crate::tests::call(
            &handler,
            "111",
            "us-east-1",
            &format!("Action=CreateRouteTable&VpcId={vpc}"),
        )
        .await;
        let table = crate::tests::id(&created, "routeTableId");
        let policy = policy(&registry, handler.clone());
        let prefix = "arn:aws:ec2:us-east-1:111";
        policy.allowed.lock().unwrap().extend([
            (
                "ec2:CreateVpcEndpoint".into(),
                format!("{prefix}:vpc-endpoint/*"),
            ),
            (
                "ec2:CreateVpcEndpoint".into(),
                format!("{prefix}:vpc/{vpc}"),
            ),
        ]);
        let create = format!("Action=CreateVpcEndpoint&VpcId={vpc}&ServiceName=com.amazonaws.us-east-1.s3&RouteTableId.1={table}&TagSpecification.1.ResourceType=vpc-endpoint&TagSpecification.1.Tag.1.Key=Owner&TagSpecification.1.Tag.1.Value=Accounting");
        let (status, _) = response(&handler, request(&create)).await;
        assert_eq!(status, 403);
        assert!(
            handler.scopes.lock().unwrap()[&("111".into(), "us-east-1".into())]
                .vpc_endpoints
                .is_empty()
        );
        policy
            .allowed
            .lock()
            .unwrap()
            .push(("ec2:CreateTags".into(), format!("{prefix}:vpc-endpoint/*")));
        let (status, created) = response(&handler, request(&create)).await;
        assert_eq!(status, 200, "{created}");
        let endpoint = crate::tests::id(&created, "vpcEndpointId");
        let update = format!(
            "Action=CreateTags&ResourceId.1={endpoint}&Tag.1.Key=Owner&Tag.1.Value=Platform"
        );
        assert_eq!(response(&handler, request(&update)).await.0, 200);
        let calls = policy.calls.lock().unwrap();
        let tagged = calls
            .iter()
            .rev()
            .find(|call| call.action == "ec2:CreateTags")
            .unwrap();
        assert_eq!(tagged.resource, format!("{prefix}:vpc-endpoint/{endpoint}"));
        assert_eq!(tagged.context["aws:ResourceTag/Owner"], vec!["Accounting"]);
    }

    #[tokio::test]
    async fn vpc_and_subnet_tag_on_create_require_create_tags_before_mutation() {
        for (action, resource_type, id_kind) in [
            ("CreateVpc", "vpc", "vpcId"),
            ("CreateSubnet", "subnet", "subnetId"),
        ] {
            let registry = Arc::new(ServiceRegistry::new());
            let handler = register(&registry);
            let (_, base) = crate::tests::call(
                &handler,
                "111",
                "us-east-1",
                "Action=CreateVpc&CidrBlock=10.94.0.0%2F16",
            )
            .await;
            let vpc = crate::tests::id(&base, "vpcId");
            let policy = policy(&registry, handler.clone());
            policy.allowed.lock().unwrap().extend([
                (
                    format!("ec2:{action}"),
                    format!("arn:aws:ec2:us-east-1:111:{resource_type}/*"),
                ),
                (
                    format!("ec2:{action}"),
                    format!("arn:aws:ec2:us-east-1:111:vpc/{vpc}"),
                ),
            ]);
            let params = if action == "CreateSubnet" {
                format!("VpcId={vpc}&CidrBlock=10.94.1.0%2F24")
            } else {
                "CidrBlock=10.95.0.0%2F16".into()
            };
            let form = format!("Action={action}&{params}&TagSpecification.1.ResourceType={resource_type}&TagSpecification.1.Tag.1.Key=Owner&TagSpecification.1.Tag.1.Value=Accounting");
            let (status, body) = response(&handler, request(&form)).await;
            assert_eq!(status, 403, "{body}");
            {
                let state = handler.scopes.lock().unwrap();
                let scope = &state[&("111".into(), "us-east-1".into())];
                assert_eq!(scope.vpcs.len(), 1);
                assert!(scope.subnets.is_empty());
            }
            policy.allowed.lock().unwrap().push((
                "ec2:CreateTags".into(),
                format!("arn:aws:ec2:us-east-1:111:{resource_type}/*"),
            ));
            let (status, body) = response(&handler, request(&form)).await;
            assert_eq!(status, 200, "{body}");
            let id = crate::tests::id(&body, id_kind);
            {
                let calls = policy.calls.lock().unwrap();
                let tag_call = calls
                    .iter()
                    .rev()
                    .find(|call| call.action == "ec2:CreateTags")
                    .unwrap();
                assert_eq!(
                    tag_call.resource,
                    format!("arn:aws:ec2:us-east-1:111:{resource_type}/{id}")
                );
                assert_eq!(
                    tag_call.context["ec2:CreateAction"],
                    vec![action.to_string()]
                );
                assert!(!calls
                    .iter()
                    .filter(|call| call.resource.ends_with(&id))
                    .any(|call| call.context.contains_key("aws:ResourceTag/Owner")));
            }
            let delete_action = action.replace("Create", "Delete");
            policy.allowed.lock().unwrap().push((
                format!("ec2:{delete_action}"),
                format!("arn:aws:ec2:us-east-1:111:{resource_type}/{id}"),
            ));
            let parameter = if resource_type == "vpc" {
                "VpcId"
            } else {
                "SubnetId"
            };
            let (status, body) = response(
                &handler,
                request(&format!("Action={delete_action}&{parameter}={id}")),
            )
            .await;
            assert_eq!(status, 200, "{body}");
            let calls = policy.calls.lock().unwrap();
            let deletion = calls
                .iter()
                .rev()
                .find(|call| call.action == format!("ec2:{delete_action}"))
                .unwrap();
            assert_eq!(
                deletion.context["aws:ResourceTag/Owner"],
                vec!["Accounting".to_string()]
            );
            assert_eq!(
                deletion.context["ec2:ResourceTag/Owner"],
                vec!["Accounting".to_string()]
            );
        }
    }
}
