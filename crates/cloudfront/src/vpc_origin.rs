//! Account-scoped VPC origin configuration and lifecycle.
use super::{
    error, escape, only_children, optional_default, parse_xml, timestamp, xml_response,
    CloudFrontHandler, Config, ListPage, Method, Response, ServiceName, ServiceRequest, State,
    Uuid, NS,
};
use serde::{Deserialize, Serialize};

const COLLECTION: &str = "/2020-05-31/vpc-origin";
const ACCOUNT_QUOTA: usize = 25;
const MAX_LIST_ITEMS: usize = 100;

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum Protocol {
    Http,
    Https,
}

impl Protocol {
    fn wire(self) -> &'static str {
        match self {
            Self::Http => "http-only",
            Self::Https => "https-only",
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct EndpointConfig {
    name: String,
    pub(super) arn: String,
    http_port: u16,
    https_port: u16,
    pub(super) protocol: Protocol,
    explicit_tls: bool,
}

impl EndpointConfig {
    fn parse(body: &[u8], op: Operation<'_>) -> Result<Self, &'static str> {
        let root = parse_xml(body)?;
        let config = match op {
            Operation::Create if root.name == "CreateVpcOriginRequest" => {
                only_children(&root, &["VpcOriginEndpointConfig", "Tags"])?;
                if root.child("Tags").is_some_and(|tags| {
                    tags.children.iter().any(|item| {
                        item.name != "Items" || !item.children.is_empty() || !item.text.is_empty()
                    }) || !tags.text.is_empty()
                }) {
                    return Err("UnsupportedOperation");
                }
                root.child("VpcOriginEndpointConfig")
                    .ok_or("InvalidArgument")?
            }
            Operation::Update(_) if root.name == "VpcOriginEndpointConfig" => &root,
            _ => return Err("InvalidArgument"),
        };
        only_children(
            config,
            &[
                "Name",
                "Arn",
                "HTTPPort",
                "HTTPSPort",
                "OriginProtocolPolicy",
                "OriginSslProtocols",
                "IpAddressType",
            ],
        )?;
        optional_default(config, "IpAddressType", "ipv4").map_err(|_| "UnsupportedOperation")?;
        let name = config.value("Name")?;
        let arn = config.value("Arn")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            || arn.len() > 256
            || arn.is_empty()
        {
            return Err("InvalidArgument");
        }
        let protocol = match config.value("OriginProtocolPolicy")? {
            "http-only" => Protocol::Http,
            "https-only" => Protocol::Https,
            "match-viewer" => return Err("UnsupportedOperation"),
            _ => return Err("InvalidArgument"),
        };
        let ssl = config.child("OriginSslProtocols");
        if let Some(ssl) = ssl {
            only_children(ssl, &["Quantity", "Items"])?;
            let items = ssl.child("Items").ok_or("InvalidArgument")?;
            if ssl.quantity()? != items.children.len() {
                return Err("InconsistentQuantities");
            }
            let [item] = items.children.as_slice() else {
                return Err("UnsupportedOperation");
            };
            if item.name != "SslProtocol" || !item.children.is_empty() {
                return Err("InvalidArgument");
            }
            if item.text != "TLSv1.2" {
                return Err("UnsupportedOperation");
            }
        }
        Ok(Self {
            name: name.into(),
            arn: arn.into(),
            http_port: super::origin::parse_port(config.value("HTTPPort")?)?,
            https_port: super::origin::parse_port(config.value("HTTPSPort")?)?,
            protocol,
            explicit_tls: ssl.is_some(),
        })
    }

    pub(super) fn port(&self) -> u16 {
        match self.protocol {
            Protocol::Http => self.http_port,
            Protocol::Https => self.https_port,
        }
    }

    fn xml(&self) -> String {
        let tls = if self.explicit_tls {
            "<OriginSslProtocols><Quantity>1</Quantity><Items><SslProtocol>TLSv1.2</SslProtocol></Items></OriginSslProtocols>"
        } else {
            ""
        };
        format!("<VpcOriginEndpointConfig><Arn>{}</Arn><HTTPPort>{}</HTTPPort><HTTPSPort>{}</HTTPSPort><IpAddressType>ipv4</IpAddressType><Name>{}</Name><OriginProtocolPolicy>{}</OriginProtocolPolicy>{tls}</VpcOriginEndpointConfig>",
            escape(&self.arn), self.http_port, self.https_port, escape(&self.name), self.protocol.wire())
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct VpcOrigin {
    pub(super) config: EndpointConfig,
    etag: String,
    created: String,
    modified: String,
}

impl VpcOrigin {
    fn identity_xml(&self, account: &str, id: &str, status: &str) -> String {
        format!("<AccountId>{}</AccountId><Arn>{}</Arn><CreatedTime>{}</CreatedTime><Id>{}</Id><LastModifiedTime>{}</LastModifiedTime><Status>{status}</Status>",
            escape(account), escape(&arn(account, id)), self.created, escape(id), self.modified)
    }

    fn response(
        &self,
        account: &str,
        id: &str,
        code: u16,
        status: &str,
        location: Option<&str>,
    ) -> Response {
        let xml = format!(
            "<VpcOrigin xmlns=\"{NS}\">{}{}</VpcOrigin>",
            self.identity_xml(account, id, status),
            self.config.xml()
        );
        xml_response(code, &xml, Some(&self.etag), location, None)
    }
}

fn arn(account: &str, id: &str) -> String {
    format!("arn:aws:cloudfront::{account}:vpcorigin/{id}")
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Create,
    List,
    Get(&'a str),
    Update(&'a str),
    Delete(&'a str),
}

impl Operation<'_> {
    fn action(self) -> &'static str {
        match self {
            Self::Create => "cloudfront:CreateVpcOrigin",
            Self::List => "cloudfront:ListVpcOrigins",
            Self::Get(_) => "cloudfront:GetVpcOrigin",
            Self::Update(_) => "cloudfront:UpdateVpcOrigin",
            Self::Delete(_) => "cloudfront:DeleteVpcOrigin",
        }
    }

    fn resource(self, account: &str) -> String {
        match self {
            Self::Create | Self::List => "*".into(),
            Self::Get(id) | Self::Update(id) | Self::Delete(id) => arn(account, id),
        }
    }
}

impl State {
    pub(super) fn accepts_vpc_origin(&self, account: &str, config: &Config) -> bool {
        config.origin.vpc_origin_id().is_none_or(|id| {
            config
                .origin
                .vpc_origin_owner()
                .is_none_or(|owner| owner == account)
                && self.vpc_origin(account, id).is_some()
        })
    }

    pub(super) fn vpc_origin(&self, account: &str, id: &str) -> Option<&VpcOrigin> {
        self.vpc_origins.get(account)?.get(id)
    }

    fn vpc_origin_in_use(&self, account: &str, id: &str) -> bool {
        self.distributions
            .values()
            .any(|dist| dist.account == account && dist.config.origin.vpc_origin_id() == Some(id))
    }
}

impl CloudFrontHandler {
    pub(super) fn vpc_origin_control(
        &self,
        request: &ServiceRequest,
        path: &str,
    ) -> Option<Response> {
        let suffix = path.strip_prefix(COLLECTION)?;
        let op = if suffix.is_empty() {
            match request.method {
                Method::POST => Operation::Create,
                Method::GET => Operation::List,
                _ => return Some(error("InvalidArgument", 400)),
            }
        } else {
            let id = suffix.strip_prefix('/')?;
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Some(error("EntityNotFound", 404));
            }
            match request.method {
                Method::GET => Operation::Get(id),
                Method::PUT => Operation::Update(id),
                Method::DELETE => Operation::Delete(id),
                _ => return Some(error("InvalidArgument", 400)),
            }
        };
        let account = &request.account_id;
        if !self.authorize_control_plane(request, op.action(), op.resource(account)) {
            return Some(error("AccessDenied", 403));
        }
        if !matches!(op, Operation::List) && request.uri.query().is_some() {
            return Some(error("InvalidArgument", 400));
        }
        Some(match op {
            Operation::Create => self.put_vpc_origin(request, None),
            Operation::Update(id) => self.put_vpc_origin(request, Some(id)),
            Operation::Delete(id) => self.delete_vpc_origin(request, id),
            Operation::List => self.list_vpc_origins(request),
            Operation::Get(id) => self
                .state
                .blocking_lock()
                .vpc_origin(account, id)
                .map_or_else(
                    || error("EntityNotFound", 404),
                    |origin| origin.response(account, id, 200, "Deployed", None),
                ),
        })
    }

    fn put_vpc_origin(&self, request: &ServiceRequest, id: Option<&str>) -> Response {
        let account = &request.account_id;
        let config = match EndpointConfig::parse(
            &request.body,
            id.map_or(Operation::Create, Operation::Update),
        ) {
            Ok(config) => config,
            Err(code) => return error(code, 400),
        };
        let mut state = self.state.blocking_lock();
        let now = timestamp();
        let created = if let Some(id) = id {
            let Some(current) = state.vpc_origin(account, id) else {
                return error("EntityNotFound", 404);
            };
            if let Err((code, status)) = check_revision(request, current) {
                return error(code, status);
            }
            if state.vpc_origin_in_use(account, id) {
                return error("CannotUpdateEntityWhileInUse", 409);
            }
            current.created.clone()
        } else {
            now.clone()
        };
        if let Some(origins) = state.vpc_origins.get(account) {
            if origins.iter().any(|(other, origin)| {
                Some(other.as_str()) != id && origin.config.name == config.name
            }) {
                return error("EntityAlreadyExists", 409);
            }
            if id.is_none() && origins.len() >= ACCOUNT_QUOTA {
                return error("EntityLimitExceeded", 400);
            }
        }
        let available = self
            .registry
            .upgrade()
            .and_then(|registry| registry.alb_origin_api(&ServiceName::new("elasticloadbalancing")))
            .is_some_and(|alb| alb.vpc_origin_available(account, &config.arn));
        if !available {
            return super::error_with_message("InvalidArgument", 400, "The origin must be an owned internal ALB in a VPC with an internet gateway and an available private IPv4 address.");
        }
        let new_id = id
            .map(str::to_owned)
            .unwrap_or_else(|| format!("VO{}", Uuid::new_v4().simple()));
        let origin = VpcOrigin {
            config,
            etag: Uuid::new_v4().simple().to_string(),
            created,
            modified: now,
        };
        let op = if id.is_some() {
            "UpdateVpcOrigin"
        } else {
            "CreateVpcOrigin"
        };
        if !self.commit(request, op, |store| {
            store.save_vpc_origin(account, &new_id, &origin)
        }) {
            return error("InternalError", 500);
        }
        let location = id.is_none().then(|| format!("{COLLECTION}/{new_id}"));
        let response = origin.response(account, &new_id, 202, "Deployed", location.as_deref());
        state
            .vpc_origins
            .entry(account.clone())
            .or_default()
            .insert(new_id, origin);
        response
    }

    fn delete_vpc_origin(&self, request: &ServiceRequest, id: &str) -> Response {
        let account = &request.account_id;
        let mut state = self.state.blocking_lock();
        let in_use = state.vpc_origin_in_use(account, id);
        let Some(origins) = state.vpc_origins.get_mut(account) else {
            return error("EntityNotFound", 404);
        };
        let Some(origin) = origins.get(id) else {
            return error("EntityNotFound", 404);
        };
        if let Err((code, status)) = check_revision(request, origin) {
            return error(code, status);
        }
        if in_use {
            return error("CannotDeleteEntityWhileInUse", 409);
        }
        if !self.commit(request, "DeleteVpcOrigin", |store| {
            store.delete_vpc_origin(account, id)
        }) {
            return error("InternalError", 500);
        }
        let response = origin.response(account, id, 202, "Deleting", None);
        origins.remove(id);
        if origins.is_empty() {
            state.vpc_origins.remove(account);
        }
        response
    }

    fn list_vpc_origins(&self, request: &ServiceRequest) -> Response {
        let Some(page) =
            ListPage::parse(request.uri.query(), MAX_LIST_ITEMS).filter(|page| page.max_items > 0)
        else {
            return error("InvalidArgument", 400);
        };
        let account = &request.account_id;
        let max_items = page.max_items.min(MAX_LIST_ITEMS);
        let state = self.state.blocking_lock();
        let mut origins = state
            .vpc_origins
            .get(account)
            .into_iter()
            .flat_map(|map| map.iter())
            .filter(|(id, _)| id.as_str() > page.marker);
        let entries: Vec<_> = origins.by_ref().take(max_items).collect();
        let truncated = origins.next().is_some();
        let mut items = String::new();
        for (id, origin) in &entries {
            use std::fmt::Write;
            let _ = write!(items, "<VpcOriginSummary>{}<Name>{}</Name><OriginEndpointArn>{}</OriginEndpointArn></VpcOriginSummary>",
                origin.identity_xml(account, id, "Deployed"), escape(&origin.config.name), escape(&origin.config.arn));
        }
        if !items.is_empty() {
            items = format!("<Items>{items}</Items>");
        }
        let next = entries
            .last()
            .filter(|_| truncated)
            .map(|(id, _)| format!("<NextMarker>{}</NextMarker>", escape(id)))
            .unwrap_or_default();
        let xml = format!("<VpcOriginList xmlns=\"{NS}\"><Marker>{}</Marker><MaxItems>{max_items}</MaxItems><IsTruncated>{truncated}</IsTruncated><Quantity>{}</Quantity>{items}{next}</VpcOriginList>",
            escape(page.marker), entries.len());
        xml_response(200, &xml, None, None, None)
    }
}

fn check_revision(request: &ServiceRequest, origin: &VpcOrigin) -> Result<(), (&'static str, u16)> {
    let supplied =
        super::origin_access_control::if_match(request).ok_or(("InvalidIfMatchVersion", 400))?;
    if supplied == origin.etag {
        Ok(())
    } else {
        Err(("PreconditionFailed", 412))
    }
}

#[cfg(test)]
mod tests {
    use super::{EndpointConfig, Operation};

    #[test]
    fn sdk_uses_distinct_vpc_origin_create_and_update_roots() {
        let config = concat!(
            "<VpcOriginEndpointConfig>",
            "<Arn>arn:aws:elasticloadbalancing:us-east-1:000000000000:loadbalancer/app/private/1234</Arn>",
            "<Name>private-alb</Name><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>",
            "<OriginProtocolPolicy>http-only</OriginProtocolPolicy>",
            "</VpcOriginEndpointConfig>"
        );
        let create = format!("<CreateVpcOriginRequest>{config}</CreateVpcOriginRequest>");
        assert!(EndpointConfig::parse(create.as_bytes(), Operation::Create).is_ok());
        assert!(EndpointConfig::parse(config.as_bytes(), Operation::Update("vo_demo")).is_ok());
        assert!(EndpointConfig::parse(create.as_bytes(), Operation::Update("vo_demo")).is_err());
    }
}
