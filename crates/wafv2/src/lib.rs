//! WAFv2 control plane for regional and CloudFront resources.
//! Request evaluation is limited to regional API Gateway associations.

mod managed_rules;
mod persistence;
use locallycloud_state::{StateCipher, StateDb};
use persistence::Persistence;
use serde::{Deserialize, Serialize};

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use base64::Engine;
use locallycloud_core::error_mapping::AwsError;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::arn::Arn;
use locallycloud_core::registry::{AwsProtocol, ServiceRegistry};
use serde_json::{json, Map, Value};
use uuid::Uuid;

const PREFIX: &str = "AWSWAF_20190729.";
const MAX_BODY: usize = 256 * 1024;
const MAX_RESOURCES: usize = 1000;
const MAX_RULES: usize = 100;
const MAX_LIST_RESULTS: u64 = 100;
const MAX_ADDRESSES: usize = 10_000;
const MAX_BYTE_MATCH_SEARCH_BYTES: usize = 200;
const CLOUDFRONT_SCOPE_REGION: &str = "us-east-1";
const SCOPE_VALUE_FIELD: &str = "SCOPE_VALUE";
const INVALID_SCOPE_REASON: &str = "The scope is not valid.";
// https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html
const ANCHORED_BYTE_MATCH_WCU: u64 = 2;
const SCANNING_BYTE_MATCH_WCU: u64 = 10;
// https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-ipset-match.html
const IP_SET_REFERENCE_WCU: u64 = 1;

#[derive(Clone, Copy)]
enum Scope {
    Regional,
    CloudFront,
}

impl Scope {
    fn parse(req: &ServiceRequest, body: &Map<String, Value>) -> Result<Self, WafError> {
        match string(body, "Scope")? {
            "REGIONAL" => Ok(Self::Regional),
            "CLOUDFRONT" if req.region == CLOUDFRONT_SCOPE_REGION => Ok(Self::CloudFront),
            "CLOUDFRONT" => Err(WafError::invalid_scope("CLOUDFRONT")),
            "GLOBAL" => Err(WafError::invalid_scope("GLOBAL")),
            _ => Err(WafError::validation("Scope must be REGIONAL or CLOUDFRONT")),
        }
    }

    fn namespace(self) -> &'static str {
        match self {
            Self::Regional => "regional",
            Self::CloudFront => "global",
        }
    }

    fn owns(self, arn: &str) -> bool {
        arn.splitn(6, ':')
            .nth(5)
            .and_then(|resource| resource.split_once('/'))
            .is_some_and(|(namespace, _)| namespace == self.namespace())
    }

    fn arn(self, req: &ServiceRequest, kind: &str, name: &str, id: &str) -> String {
        Arn::for_resource(
            "wafv2",
            &req.region,
            &req.account_id,
            &format!("{}/{kind}/{name}/{id}", self.namespace()),
        )
        .to_arn_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WafDecision {
    Unassociated,
    Allow,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WafEvaluationError {
    StateUnavailable,
    MissingWebAcl,
    InvalidSourceIp,
}

pub struct WafRequest<'a> {
    pub account_id: &'a str,
    pub region: &'a str,
    pub resource_arn: &'a str,
    pub source_ip: &'a str,
    pub method: &'a str,
    pub uri_path: &'a str,
    pub headers: &'a http::HeaderMap,
}

#[async_trait]
pub trait WafEvaluator: Send + Sync {
    fn evaluate(&self, request: &WafRequest<'_>) -> Result<WafDecision, WafEvaluationError>;
    async fn detach_stage(
        &self,
        account_id: &str,
        region: &str,
        resource_arn: &str,
    ) -> Result<(), WafEvaluationError>;
}

/// The API Gateway owner validates stage existence without sharing its store with WAF.
pub trait StageResolver: Send + Sync {
    fn stage_exists(&self, account_id: &str, region: &str, stage_arn: &str) -> bool;
}

#[derive(Clone, Serialize, Deserialize)]
struct IpSet {
    id: String,
    name: String,
    description: Option<String>,
    arn: String,
    lock: String,
    version: String,
    addresses: Vec<String>,
    cidrs: Vec<Cidr>,
}

#[derive(Clone, Serialize, Deserialize)]
struct WebAcl {
    id: String,
    name: String,
    description: Option<String>,
    arn: String,
    lock: String,
    default: Action,
    rules: Vec<Rule>,
    visibility: Value,
}

#[derive(Clone, Serialize, Deserialize)]
struct Rule {
    priority: u64,
    action: Action,
    statement: Statement,
    wire: Value,
}

#[derive(Clone, Serialize, Deserialize)]
enum Statement {
    IpSet(String),
    ByteMatch {
        field: Field,
        search: Vec<u8>,
        position: Position,
    },
}

#[derive(Clone, Serialize, Deserialize)]
enum Field {
    UriPath,
    Method,
    Header(String),
}
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Position {
    Exact,
    StartsWith,
    EndsWith,
    Contains,
}
#[derive(Clone, Copy, Serialize, Deserialize)]
enum Action {
    Allow,
    Block,
}

#[derive(Clone, Serialize, Deserialize)]
struct Cidr {
    ip: IpAddr,
    prefix: u8,
}

#[derive(Clone, Default)]
struct State {
    ipsets: HashMap<(String, String, String), IpSet>,
    webacls: HashMap<(String, String, String), WebAcl>,
    associations: HashMap<(String, String, String), String>,
}

struct StateWriter<'a> {
    guard: MutexGuard<'a, State>,
    published: &'a RwLock<Arc<State>>,
}

impl std::ops::Deref for StateWriter<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.guard
    }
}

impl std::ops::DerefMut for StateWriter<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.guard
    }
}

impl Drop for StateWriter<'_> {
    fn drop(&mut self) {
        if let Ok(mut published) = self.published.write() {
            *published = Arc::new(self.guard.clone());
        }
    }
}

#[derive(Clone)]
pub struct WafHandler {
    state: Arc<Mutex<State>>,
    /// Read copy for request-path evaluation, replaced after each write. Evaluation never
    /// waits on a write, which holds `state` while it persists.
    published: Arc<RwLock<Arc<State>>>,
    persistence: Option<Arc<Persistence>>,
    stage_resolver: Option<Arc<dyn StageResolver>>,
    registry: Weak<ServiceRegistry>,
}

impl WafHandler {
    pub fn new() -> Arc<Self> {
        Self::in_memory(None)
    }

    pub fn new_with_stage_resolver(resolver: Arc<dyn StageResolver>) -> Arc<Self> {
        Self::in_memory(Some(resolver))
    }

    fn in_memory(stage_resolver: Option<Arc<dyn StageResolver>>) -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(Mutex::new(State::default())),
            published: Arc::default(),
            persistence: None,
            stage_resolver,
            registry: Weak::new(),
        })
    }

    pub fn with_state(
        db: Arc<StateDb>,
        resolver: Arc<dyn StageResolver>,
        registry: Weak<ServiceRegistry>,
    ) -> Result<Arc<Self>, String> {
        Self::with_cipher(
            db,
            resolver,
            registry,
            StateCipher::from_env().map_err(|_| "WAF state key is unavailable")?,
        )
        .map_err(|_| "WAF durable state could not be loaded".into())
    }

    fn with_cipher(
        db: Arc<StateDb>,
        resolver: Arc<dyn StageResolver>,
        registry: Weak<ServiceRegistry>,
        cipher: StateCipher,
    ) -> Result<Arc<Self>, WafError> {
        let persistence = Arc::new(Persistence::new(db, cipher)?);
        let state = persistence.restore()?;
        Ok(Arc::new(Self {
            published: Arc::new(RwLock::new(Arc::new(state.clone()))),
            state: Arc::new(Mutex::new(state)),
            persistence: Some(persistence),
            stage_resolver: Some(resolver),
            registry,
        }))
    }

    /// Exclusive access for a mutation; the read copy is republished when it is released.
    fn write(&self) -> Option<StateWriter<'_>> {
        Some(StateWriter {
            guard: self.state.lock().ok()?,
            published: &self.published,
        })
    }

    fn snapshot(&self) -> Option<Arc<State>> {
        self.published.read().ok().map(|state| Arc::clone(&state))
    }

    fn save<T: Serialize>(
        &self,
        kind: &str,
        key: &(String, String, String),
        value: &T,
    ) -> Result<(), WafError> {
        if let Some(persistence) = &self.persistence {
            persistence.save(kind, key, value)?;
        }
        Ok(())
    }
    fn remove(&self, kind: &str, key: &(String, String, String)) -> Result<(), WafError> {
        if let Some(persistence) = &self.persistence {
            persistence.remove(kind, key)?;
        }
        Ok(())
    }

    fn execute(
        &self,
        operation: &str,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        match operation {
            "CreateIPSet" => self.create_ipset(req, body),
            "GetIPSet" => self.get_ipset(req, body),
            "UpdateIPSet" => self.update_ipset(req, body),
            "DeleteIPSet" => self.delete_ipset(req, body),
            "ListIPSets" => self.list_ipsets(req, body),
            "CreateWebACL" => self.create_webacl(req, body),
            "GetWebACL" => self.get_webacl(req, body),
            "UpdateWebACL" => self.update_webacl(req, body),
            "DeleteWebACL" => self.delete_webacl(req, body),
            "ListWebACLs" => self.list_webacls(req, body),
            "CheckCapacity" => self.check_capacity(req, body),
            "ListAvailableManagedRuleGroups" => managed_rules::list(req, body),
            "AssociateWebACL" => self.associate_webacl(req, body),
            "DisassociateWebACL" => self.disassociate_webacl(req, body),
            "GetWebACLForResource" => self.get_webacl_for_resource(req, body),
            "ListResourcesForWebACL" => self.list_resources_for_webacl(req, body),
            _ => Err(WafError::unsupported()),
        }
    }

    fn create_ipset(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(
            body,
            &[
                "Name",
                "Scope",
                "IPAddressVersion",
                "Addresses",
                "Description",
            ],
        )?;
        let scope = Scope::parse(req, body)?;
        let name = name(body)?;
        let version = string(body, "IPAddressVersion")?;
        if version != "IPV4" && version != "IPV6" {
            return Err(WafError::invalid());
        }
        let (addresses, cidrs) = addresses(body, version)?;
        let description = optional_string(body, "Description", 256)?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        if state.ipsets.iter().any(|((account, region, _), item)| {
            account == &req.account_id
                && region == &req.region
                && scope.owns(&item.arn)
                && item.name == name
        }) {
            return Err(WafError::duplicate());
        }
        if state.ipsets.len() >= MAX_RESOURCES {
            return Err(WafError::limit());
        }
        let id = Uuid::new_v4().to_string();
        let arn = scope.arn(req, "ipset", name, &id);
        let set = IpSet {
            id: id.clone(),
            name: name.into(),
            description,
            arn,
            lock: token(),
            version: version.into(),
            addresses,
            cidrs,
        };
        let result = json!({"Summary": ip_summary(&set)});
        self.save("ipset", &key(req, &id), &set)?;
        state.ipsets.insert(key(req, &id), set);
        Ok(result)
    }

    fn get_ipset(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Name", "Scope", "Id"])?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        let set = state
            .ipsets
            .get(&key(req, id))
            .filter(|set| scope.owns(&set.arn) && set.name == name)
            .ok_or_else(WafError::not_found)?;
        Ok(json!({"IPSet": ip_full(set), "LockToken": set.lock}))
    }

    fn update_ipset(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(
            body,
            &[
                "Name",
                "Scope",
                "Id",
                "LockToken",
                "Addresses",
                "Description",
            ],
        )?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let lock = string(body, "LockToken")?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        let set = state
            .ipsets
            .get(&key(req, id))
            .filter(|set| scope.owns(&set.arn) && set.name == name)
            .ok_or_else(WafError::not_found)?;
        if lock != set.lock {
            return Err(WafError::stale());
        }
        let (addresses, cidrs) = addresses(body, &set.version)?;
        let description = optional_string(body, "Description", 256)?;
        let mut set = set.clone();
        set.addresses = addresses;
        set.cidrs = cidrs;
        set.description = description;
        set.lock = token();
        self.save("ipset", &key(req, id), &set)?;
        let result = json!({"NextLockToken": set.lock});
        state.ipsets.insert(key(req, id), set);
        Ok(result)
    }

    fn delete_ipset(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Name", "Scope", "Id", "LockToken"])?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let lock = string(body, "LockToken")?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        let set = state
            .ipsets
            .get(&key(req, id))
            .filter(|set| scope.owns(&set.arn) && set.name == name)
            .ok_or_else(WafError::not_found)?;
        if lock != set.lock {
            return Err(WafError::stale());
        }
        if state.webacls.iter().any(|((account, region, _), acl)| {
            account == &req.account_id
                && region == &req.region
                && acl
                    .rules
                    .iter()
                    .any(|rule| matches!(&rule.statement, Statement::IpSet(arn) if arn == &set.arn))
        }) {
            return Err(WafError::associated());
        }
        self.remove("ipset", &key(req, id))?;
        state.ipsets.remove(&key(req, id));
        Ok(json!({}))
    }

    fn list_ipsets(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Scope", "Limit", "NextMarker"])?;
        let scope = Scope::parse(req, body)?;
        let limit = list_limit(body)?;
        if body.contains_key("NextMarker") {
            return Err(WafError::unsupported());
        }
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        let mut items: Vec<Value> = state
            .ipsets
            .iter()
            .filter(|((account, region, _), set)| {
                account == &req.account_id && region == &req.region && scope.owns(&set.arn)
            })
            .map(|(_, set)| ip_summary(set))
            .collect();
        items.sort_by(|a, b| a["Name"].as_str().cmp(&b["Name"].as_str()));
        if items.len() > limit {
            return Err(WafError::unsupported());
        }
        Ok(json!({"IPSets": items}))
    }

    fn create_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(
            body,
            &[
                "Name",
                "Scope",
                "DefaultAction",
                "Rules",
                "VisibilityConfig",
                "Description",
            ],
        )?;
        let scope = Scope::parse(req, body)?;
        let name = name(body)?;
        let default = action(body.get("DefaultAction"))?;
        let visibility = visibility(body.get("VisibilityConfig"))?;
        let rules = parse_rules(body.get("Rules"))?;
        let description = optional_string(body, "Description", 256)?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        validate_references(&state, req, scope, &rules)?;
        if state.webacls.iter().any(|((account, region, _), item)| {
            account == &req.account_id
                && region == &req.region
                && scope.owns(&item.arn)
                && item.name == name
        }) {
            return Err(WafError::duplicate());
        }
        if state.webacls.len() >= MAX_RESOURCES {
            return Err(WafError::limit());
        }
        let id = Uuid::new_v4().to_string();
        let acl = WebAcl {
            id: id.clone(),
            name: name.into(),
            description,
            arn: scope.arn(req, "webacl", name, &id),
            lock: token(),
            default,
            rules,
            visibility,
        };
        let result = json!({"Summary": web_summary(&acl)});
        self.save("webacl", &key(req, &id), &acl)?;
        state.webacls.insert(key(req, &id), acl);
        Ok(result)
    }

    fn get_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Name", "Scope", "Id"])?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        let acl = state
            .webacls
            .get(&key(req, id))
            .filter(|acl| scope.owns(&acl.arn) && acl.name == name)
            .ok_or_else(WafError::not_found)?;
        Ok(json!({"WebACL": web_full(acl), "LockToken": acl.lock}))
    }

    fn update_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(
            body,
            &[
                "Name",
                "Scope",
                "Id",
                "LockToken",
                "DefaultAction",
                "Rules",
                "VisibilityConfig",
                "Description",
            ],
        )?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let lock = string(body, "LockToken")?;
        let default = action(body.get("DefaultAction"))?;
        let visibility = visibility(body.get("VisibilityConfig"))?;
        let rules = parse_rules(body.get("Rules"))?;
        let description = optional_string(body, "Description", 256)?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        validate_references(&state, req, scope, &rules)?;
        let acl = state
            .webacls
            .get(&key(req, id))
            .filter(|acl| scope.owns(&acl.arn) && acl.name == name)
            .ok_or_else(WafError::not_found)?;
        if lock != acl.lock {
            return Err(WafError::stale());
        }
        let mut acl = acl.clone();
        acl.default = default;
        acl.visibility = visibility;
        acl.rules = rules;
        acl.description = description;
        acl.lock = token();
        self.save("webacl", &key(req, id), &acl)?;
        let result = json!({"NextLockToken": acl.lock});
        state.webacls.insert(key(req, id), acl);
        Ok(result)
    }

    fn delete_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Name", "Scope", "Id", "LockToken"])?;
        let scope = Scope::parse(req, body)?;
        let id = string(body, "Id")?;
        let name = name(body)?;
        let lock = string(body, "LockToken")?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        let acl = state
            .webacls
            .get(&key(req, id))
            .filter(|acl| scope.owns(&acl.arn) && acl.name == name)
            .ok_or_else(WafError::not_found)?;
        if lock != acl.lock {
            return Err(WafError::stale());
        }
        if state
            .associations
            .iter()
            .any(|((account, region, _), arn)| {
                account == &req.account_id && region == &req.region && arn == &acl.arn
            })
        {
            return Err(WafError::associated());
        }
        self.remove("webacl", &key(req, id))?;
        state.webacls.remove(&key(req, id));
        Ok(json!({}))
    }

    fn list_webacls(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Scope", "Limit", "NextMarker"])?;
        let scope = Scope::parse(req, body)?;
        let limit = list_limit(body)?;
        if body.contains_key("NextMarker") {
            return Err(WafError::unsupported());
        }
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        let mut items: Vec<Value> = state
            .webacls
            .iter()
            .filter(|((account, region, _), acl)| {
                account == &req.account_id && region == &req.region && scope.owns(&acl.arn)
            })
            .map(|(_, acl)| web_summary(acl))
            .collect();
        items.sort_by(|a, b| a["Name"].as_str().cmp(&b["Name"].as_str()));
        if items.len() > limit {
            return Err(WafError::unsupported());
        }
        Ok(json!({"WebACLs": items}))
    }

    fn check_capacity(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["Scope", "Rules"])?;
        let scope = Scope::parse(req, body)?;
        let rules = parse_rules(Some(body.get("Rules").ok_or_else(WafError::invalid)?))?;
        let state = self.snapshot().ok_or_else(WafError::internal)?;
        validate_references(&state, req, scope, &rules)?;
        Ok(json!({"Capacity": capacity(&rules)}))
    }

    fn associate_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["WebACLArn", "ResourceArn"])?;
        let acl_arn = string(body, "WebACLArn")?;
        if !Scope::Regional.owns(acl_arn) {
            return Err(WafError::invalid());
        }
        let resource = string(body, "ResourceArn")?;
        stage_arn(req, resource)?;
        let resolver = self
            .stage_resolver
            .as_ref()
            .ok_or_else(WafError::unavailable)?;
        // StageResolver rejects associations during API Gateway configuration changes.
        // Its write gate remains held through committed stage removal and detachment.
        let mut state = self.write().ok_or_else(WafError::internal)?;
        if !resolver.stage_exists(&req.account_id, &req.region, resource) {
            return Err(WafError::unavailable());
        }
        if !state.webacls.iter().any(|((account, region, _), acl)| {
            account == &req.account_id && region == &req.region && acl.arn == acl_arn
        }) {
            return Err(WafError::not_found());
        }
        let key = key(req, resource);
        self.save("association", &key, &acl_arn)?;
        state.associations.insert(key, acl_arn.into());
        Ok(json!({}))
    }

    fn disassociate_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["ResourceArn"])?;
        let resource = string(body, "ResourceArn")?;
        stage_arn(req, resource)?;
        let mut state = self.write().ok_or_else(WafError::internal)?;
        let key = key(req, resource);
        if !state.associations.contains_key(&key) {
            return Err(WafError::not_found());
        }
        self.remove("association", &key)?;
        state.associations.remove(&key);
        Ok(json!({}))
    }

    fn get_webacl_for_resource(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["ResourceArn"])?;
        let resource = string(body, "ResourceArn")?;
        stage_arn(req, resource)?;
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        let arn = state
            .associations
            .get(&(req.account_id.clone(), req.region.clone(), resource.into()))
            .ok_or_else(WafError::not_found)?;
        let acl = state
            .webacls
            .iter()
            .find(|((account, region, _), acl)| {
                account == &req.account_id && region == &req.region && acl.arn == arn.as_str()
            })
            .map(|(_, acl)| acl)
            .ok_or_else(WafError::internal)?;
        Ok(json!({"WebACL": web_full(acl)}))
    }

    fn list_resources_for_webacl(
        &self,
        req: &ServiceRequest,
        body: &Map<String, Value>,
    ) -> Result<Value, WafError> {
        fields(body, &["WebACLArn", "ResourceType"])?;
        let arn = string(body, "WebACLArn")?;
        if !Scope::Regional.owns(arn) {
            return Err(WafError::invalid());
        }
        if body.get("ResourceType").and_then(Value::as_str) != Some("API_GATEWAY") {
            return Err(WafError::unsupported());
        }
        let state = self.state.lock().map_err(|_| WafError::internal())?;
        if !state.webacls.iter().any(|((account, region, _), acl)| {
            account == &req.account_id && region == &req.region && acl.arn == arn
        }) {
            return Err(WafError::not_found());
        }
        let mut resources: Vec<&String> = state
            .associations
            .iter()
            .filter(|((account, region, _), linked)| {
                account == &req.account_id && region == &req.region && linked == &arn
            })
            .map(|((_, _, resource), _)| resource)
            .collect();
        resources.sort();
        Ok(json!({"ResourceArns": resources}))
    }
}

#[async_trait]
impl WafEvaluator for WafHandler {
    async fn detach_stage(
        &self,
        account_id: &str,
        region: &str,
        resource_arn: &str,
    ) -> Result<(), WafEvaluationError> {
        let handler = self.clone();
        let key = (
            account_id.to_owned(),
            region.to_owned(),
            resource_arn.to_owned(),
        );
        tokio::task::spawn_blocking(move || {
            let mut state = handler
                .write()
                .ok_or(WafEvaluationError::StateUnavailable)?;
            handler
                .remove("association", &key)
                .map_err(|_| WafEvaluationError::StateUnavailable)?;
            state.associations.remove(&key);
            Ok(())
        })
        .await
        .map_err(|_| WafEvaluationError::StateUnavailable)?
    }

    fn evaluate(&self, req: &WafRequest<'_>) -> Result<WafDecision, WafEvaluationError> {
        let state = self
            .snapshot()
            .ok_or(WafEvaluationError::StateUnavailable)?;
        let key = (
            req.account_id.into(),
            req.region.into(),
            req.resource_arn.into(),
        );
        let Some(arn) = state.associations.get(&key) else {
            return Ok(WafDecision::Unassociated);
        };
        let acl = state
            .webacls
            .iter()
            .find(|((account, region, _), acl)| {
                account == req.account_id && region == req.region && &acl.arn == arn
            })
            .map(|(_, acl)| acl)
            .ok_or(WafEvaluationError::MissingWebAcl)?;
        let ip: IpAddr = req
            .source_ip
            .parse()
            .map_err(|_| WafEvaluationError::InvalidSourceIp)?;
        for rule in &acl.rules {
            if rule_matches(rule, &state, req, ip)? {
                return Ok(match rule.action {
                    Action::Allow => WafDecision::Allow,
                    Action::Block => WafDecision::Block,
                });
            }
        }
        Ok(match acl.default {
            Action::Allow => WafDecision::Allow,
            Action::Block => WafDecision::Block,
        })
    }
}

#[async_trait]
impl NativeHandler for WafHandler {
    async fn resource_regions(&self, account: &str) -> Result<Vec<String>, &'static str> {
        let state = self.snapshot().ok_or("WAF inventory unavailable")?;
        Ok(state
            .ipsets
            .keys()
            .chain(state.webacls.keys())
            .filter(|k| k.0 == account)
            .map(|k| k.1.clone())
            .collect())
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        if request.method != http::Method::POST {
            return WafError::invalid().render(&request.request_id);
        }
        if !request
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.eq_ignore_ascii_case("application/x-amz-json-1.1"))
            })
        {
            return WafError::invalid().render(&request.request_id);
        }
        let target = request
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok());
        let Some(operation) = target.and_then(|value| value.strip_prefix(PREFIX)) else {
            return WafError::unsupported().render(&request.request_id);
        };
        if operation.is_empty() || !operation.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return WafError::unsupported().render(&request.request_id);
        }
        if request.body.len() > MAX_BODY {
            return WafError::limit().render(&request.request_id);
        }
        let body: Value = match serde_json::from_slice(&request.body) {
            Ok(value) => value,
            Err(_) => return WafError::invalid().render(&request.request_id),
        };
        let Some(body) = body.as_object() else {
            return WafError::invalid().render(&request.request_id);
        };
        let Some(resource) = authorization_resource(operation, &request, body) else {
            return WafError::unsupported().render(&request.request_id);
        };
        if let Err(refusal) =
            locallycloud_core::integration::authorization::authorize_native_read_explained(
                &self.registry,
                &request,
                "wafv2",
                &format!("wafv2:{operation}"),
                &resource,
            )
        {
            return WafError::from(refusal).render(&request.request_id);
        }
        let handler = self.clone();
        let operation = operation.to_owned();
        let owned_request = request.clone();
        let body = body.clone();
        let result =
            tokio::task::spawn_blocking(move || handler.execute(&operation, &owned_request, &body))
                .await
                .unwrap_or_else(|_| Err(WafError::internal()));
        match result {
            Ok(value) => Response::builder()
                .status(200)
                .header("content-type", "application/x-amz-json-1.1")
                .header("x-amzn-RequestId", request.request_id.as_str())
                .body(Body::from(value.to_string()))
                .expect("static response"),
            Err(error) => error.render(&request.request_id),
        }
    }
}

/// IAM resource of each supported operation; `None` for an unsupported operation.
fn authorization_resource(
    operation: &str,
    req: &ServiceRequest,
    body: &Map<String, Value>,
) -> Option<String> {
    let text = |name: &str| body.get(name).and_then(Value::as_str).unwrap_or("*");
    let named = |kind: &str, id: &str| {
        Scope::parse(req, body)
            .map(|scope| scope.arn(req, kind, text("Name"), id))
            .unwrap_or_else(|_| "*".into())
    };
    Some(match operation {
        "CreateIPSet" => named("ipset", "*"),
        "GetIPSet" | "UpdateIPSet" | "DeleteIPSet" => named("ipset", text("Id")),
        "CreateWebACL" => named("webacl", "*"),
        "GetWebACL" | "UpdateWebACL" | "DeleteWebACL" => named("webacl", text("Id")),
        "ListIPSets" | "ListWebACLs" | "CheckCapacity" | "ListAvailableManagedRuleGroups" => {
            "*".into()
        }
        "AssociateWebACL" | "ListResourcesForWebACL" => text("WebACLArn").into(),
        "DisassociateWebACL" | "GetWebACLForResource" => text("ResourceArn").into(),
        _ => return None,
    })
}

fn fields(body: &Map<String, Value>, accepted: &[&str]) -> Result<(), WafError> {
    if body.keys().any(|key| !accepted.contains(&key.as_str())) {
        return Err(WafError::unsupported());
    }
    Ok(())
}
fn string<'a>(body: &'a Map<String, Value>, name: &str) -> Result<&'a str, WafError> {
    body.get(name)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(WafError::invalid)
}
fn name(body: &Map<String, Value>) -> Result<&str, WafError> {
    let name = string(body, "Name")?;
    if name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(WafError::invalid());
    }
    Ok(name)
}
fn optional_string(
    body: &Map<String, Value>,
    key: &str,
    limit: usize,
) -> Result<Option<String>, WafError> {
    match body.get(key) {
        None => Ok(None),
        Some(Value::String(value)) if !value.is_empty() && value.len() <= limit => {
            Ok(Some(value.clone()))
        }
        _ => Err(WafError::invalid()),
    }
}
fn token() -> String {
    Uuid::new_v4().to_string()
}
fn key(req: &ServiceRequest, id: &str) -> (String, String, String) {
    (req.account_id.clone(), req.region.clone(), id.into())
}
fn ip_summary(set: &IpSet) -> Value {
    let mut value = json!({"ARN": set.arn, "Id": set.id, "LockToken": set.lock, "Name": set.name});
    if let Some(description) = &set.description {
        value["Description"] = json!(description);
    }
    value
}
fn ip_full(set: &IpSet) -> Value {
    let mut value = json!({"ARN": set.arn, "Id": set.id, "Name": set.name, "IPAddressVersion": set.version, "Addresses": set.addresses});
    if let Some(description) = &set.description {
        value["Description"] = json!(description);
    }
    value
}
fn web_summary(acl: &WebAcl) -> Value {
    let mut value = json!({"ARN": acl.arn, "Id": acl.id, "LockToken": acl.lock, "Name": acl.name});
    if let Some(description) = &acl.description {
        value["Description"] = json!(description);
    }
    value
}
fn web_full(acl: &WebAcl) -> Value {
    let rules: Vec<Value> = acl.rules.iter().map(|rule| rule.wire.clone()).collect();
    let mut value = json!({"ARN": acl.arn, "Id": acl.id, "Name": acl.name,
    "DefaultAction": action_wire(acl.default), "Rules": rules, "VisibilityConfig": acl.visibility,
    "Capacity": capacity(&acl.rules),
    });
    if let Some(description) = &acl.description {
        value["Description"] = json!(description);
    }
    value
}
fn action_wire(action: Action) -> Value {
    match action {
        Action::Allow => json!({"Allow":{}}),
        Action::Block => json!({"Block":{}}),
    }
}
fn action(value: Option<&Value>) -> Result<Action, WafError> {
    let value = value
        .and_then(Value::as_object)
        .ok_or_else(WafError::invalid)?;
    if value.len() != 1 {
        return Err(WafError::invalid());
    }
    match value.keys().next().map(String::as_str) {
        Some("Allow") if value["Allow"].as_object().is_some_and(Map::is_empty) => Ok(Action::Allow),
        Some("Block") if value["Block"].as_object().is_some_and(Map::is_empty) => Ok(Action::Block),
        _ => Err(WafError::unsupported()),
    }
}
fn visibility(value: Option<&Value>) -> Result<Value, WafError> {
    let value = value
        .and_then(Value::as_object)
        .ok_or_else(WafError::invalid)?;
    if value.len() != 3
        || value
            .get("CloudWatchMetricsEnabled")
            .and_then(Value::as_bool)
            .is_none()
        || value
            .get("SampledRequestsEnabled")
            .and_then(Value::as_bool)
            .is_none()
        || value
            .get("MetricName")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty() && name.len() <= 128)
            .is_none()
    {
        return Err(WafError::invalid());
    }
    Ok(Value::Object(value.clone()))
}
fn addresses(
    body: &Map<String, Value>,
    version: &str,
) -> Result<(Vec<String>, Vec<Cidr>), WafError> {
    let values = body
        .get("Addresses")
        .and_then(Value::as_array)
        .ok_or_else(WafError::invalid)?;
    if values.len() > MAX_ADDRESSES {
        return Err(WafError::limit());
    }
    let mut strings = Vec::with_capacity(values.len());
    let mut cidrs = Vec::with_capacity(values.len());
    let mut seen = HashSet::new();
    for value in values {
        let text = value.as_str().ok_or_else(WafError::invalid)?;
        let cidr = parse_cidr(text, version)?;
        if !seen.insert(text) {
            return Err(WafError::invalid());
        }
        strings.push(text.into());
        cidrs.push(cidr);
    }
    Ok((strings, cidrs))
}
fn parse_cidr(text: &str, version: &str) -> Result<Cidr, WafError> {
    let (ip, prefix) = text.split_once('/').ok_or_else(WafError::invalid)?;
    let ip: IpAddr = ip.parse().map_err(|_| WafError::invalid())?;
    let prefix: u8 = prefix.parse().map_err(|_| WafError::invalid())?;
    if prefix == 0
        || match ip {
            IpAddr::V4(_) => version != "IPV4" || prefix > 32,
            IpAddr::V6(_) => version != "IPV6" || prefix > 128,
        }
    {
        return Err(WafError::invalid());
    }
    Ok(Cidr { ip, prefix })
}
impl Cidr {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.ip, ip) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX.checked_shl((32 - self.prefix) as u32).unwrap_or(0);
                (u32::from(network) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl((128 - self.prefix) as u32)
                    .unwrap_or(0);
                (u128::from(network) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}
fn parse_rules(value: Option<&Value>) -> Result<Vec<Rule>, WafError> {
    // Rules is optional on both CreateWebACL and UpdateWebACL (AWS WAF API reference).
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let values = value.as_array().ok_or_else(WafError::invalid)?;
    if values.len() > MAX_RULES {
        return Err(WafError::limit());
    }
    let mut rules = Vec::new();
    let mut priorities = HashSet::new();
    let mut names = HashSet::new();
    for value in values {
        let rule = value.as_object().ok_or_else(WafError::invalid)?;
        fields(
            rule,
            &[
                "Name",
                "Priority",
                "Statement",
                "Action",
                "VisibilityConfig",
            ],
        )?;
        let name = name(rule)?;
        let priority = rule
            .get("Priority")
            .and_then(Value::as_u64)
            .ok_or_else(WafError::invalid)?;
        if !names.insert(name) || !priorities.insert(priority) {
            return Err(WafError::invalid());
        }
        let action = action(rule.get("Action"))?;
        visibility(rule.get("VisibilityConfig"))?;
        let statement = parse_statement(rule.get("Statement"))?;
        rules.push(Rule {
            priority,
            action,
            statement,
            wire: value.clone(),
        });
    }
    rules.sort_by_key(|rule| rule.priority);
    Ok(rules)
}
fn parse_statement(value: Option<&Value>) -> Result<Statement, WafError> {
    let value = value
        .and_then(Value::as_object)
        .ok_or_else(WafError::invalid)?;
    if value.len() != 1 {
        return Err(WafError::invalid());
    }
    if let Some(reference) = value.get("IPSetReferenceStatement") {
        let reference = reference.as_object().ok_or_else(WafError::invalid)?;
        fields(reference, &["ARN"])?;
        return Ok(Statement::IpSet(string(reference, "ARN")?.into()));
    }
    if let Some(spec) = value.get("ByteMatchStatement") {
        let spec = spec.as_object().ok_or_else(WafError::invalid)?;
        fields(
            spec,
            &[
                "SearchString",
                "FieldToMatch",
                "TextTransformations",
                "PositionalConstraint",
            ],
        )?;
        let search = string(spec, "SearchString")?;
        let search = base64::engine::general_purpose::STANDARD
            .decode(search)
            .map_err(|_| WafError::invalid())?;
        if search.is_empty() || search.len() > MAX_BYTE_MATCH_SEARCH_BYTES {
            return Err(WafError::invalid());
        }
        let field = spec
            .get("FieldToMatch")
            .and_then(Value::as_object)
            .ok_or_else(WafError::invalid)?;
        if field.len() != 1 {
            return Err(WafError::invalid());
        }
        let (field_name, field_value) = field.iter().next().ok_or_else(WafError::invalid)?;
        let component = field_value.as_object().ok_or_else(WafError::invalid)?;
        let field = match field_name.as_str() {
            "UriPath" if component.is_empty() => Field::UriPath,
            "Method" if component.is_empty() => Field::Method,
            "SingleHeader" if component.len() == 1 => {
                let name = string(component, "Name")?.to_ascii_lowercase();
                if !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return Err(WafError::invalid());
                }
                Field::Header(name)
            }
            "UriPath" | "Method" | "SingleHeader" => return Err(WafError::invalid()),
            _ => return Err(WafError::unsupported()),
        };
        validate_transformations(spec.get("TextTransformations"))?;
        let position = match string(spec, "PositionalConstraint")? {
            "EXACTLY" => Position::Exact,
            "STARTS_WITH" => Position::StartsWith,
            "ENDS_WITH" => Position::EndsWith,
            "CONTAINS" => Position::Contains,
            "CONTAINS_WORD" => return Err(WafError::unsupported()),
            _ => return Err(WafError::validation("Invalid PositionalConstraint")),
        };
        return Ok(Statement::ByteMatch {
            field,
            search,
            position,
        });
    }
    Err(WafError::unsupported())
}

fn validate_transformations(value: Option<&Value>) -> Result<(), WafError> {
    let transformations = value
        .and_then(Value::as_array)
        .filter(|items| !items.is_empty())
        .ok_or_else(WafError::invalid)?;
    let mut priorities = HashSet::new();
    let mut supported = transformations.len() == 1;
    for transform in transformations {
        let transform = transform.as_object().ok_or_else(WafError::invalid)?;
        fields(transform, &["Priority", "Type"])?;
        let priority = transform
            .get("Priority")
            .and_then(Value::as_i64)
            .and_then(|priority| i32::try_from(priority).ok())
            .filter(|priority| *priority >= 0)
            .ok_or_else(WafError::invalid)?;
        if !priorities.insert(priority) {
            return Err(WafError::invalid());
        }
        match string(transform, "Type")? {
            "NONE" => {}
            // TextTransformationType from the AWS WAF Smithy model.
            "BASE64_DECODE"
            | "BASE64_DECODE_EXT"
            | "CMD_LINE"
            | "CMD_LINE_UNIX"
            | "CMD_LINE_WIN"
            | "COMPRESS_WHITE_SPACE"
            | "CSS_DECODE"
            | "ESCAPE_SEQ_DECODE"
            | "HEX_DECODE"
            | "HTML_ENTITY_DECODE"
            | "JS_DECODE"
            | "JS_DECODE_EXT"
            | "LOWERCASE"
            | "MD5"
            | "NORMALIZE_PATH"
            | "NORMALIZE_PATH_WIN"
            | "REMOVE_COMMENTS_CHAR"
            | "REMOVE_NULLS"
            | "REMOVE_WHITESPACE"
            | "REPLACE_COMMENTS"
            | "REPLACE_NULLS"
            | "SHA256"
            | "SQL_HEX_DECODE"
            | "TRIM"
            | "TRIM_LEFT"
            | "TRIM_RIGHT"
            | "UPPERCASE"
            | "URL_DECODE"
            | "URL_DECODE_UNI"
            | "UTF8_TO_UNICODE" => supported = false,
            _ => return Err(WafError::validation("Unknown text transformation type")),
        }
    }
    if !supported {
        return Err(WafError::unsupported());
    }
    Ok(())
}

fn capacity(rules: &[Rule]) -> u64 {
    rules
        .iter()
        .map(|rule| match &rule.statement {
            Statement::IpSet(_) => IP_SET_REFERENCE_WCU,
            Statement::ByteMatch { position, .. } => match position {
                Position::Exact | Position::StartsWith | Position::EndsWith => {
                    ANCHORED_BYTE_MATCH_WCU
                }
                Position::Contains => SCANNING_BYTE_MATCH_WCU,
            },
        })
        .sum()
}

fn validate_references(
    state: &State,
    req: &ServiceRequest,
    scope: Scope,
    rules: &[Rule],
) -> Result<(), WafError> {
    for rule in rules {
        if let Statement::IpSet(arn) = &rule.statement {
            if !state.ipsets.iter().any(|((account, region, _), set)| {
                account == &req.account_id
                    && region == &req.region
                    && scope.owns(&set.arn)
                    && &set.arn == arn
            }) {
                return Err(WafError::not_found());
            }
        }
    }
    Ok(())
}
fn rule_matches(
    rule: &Rule,
    state: &State,
    req: &WafRequest<'_>,
    ip: IpAddr,
) -> Result<bool, WafEvaluationError> {
    match &rule.statement {
        Statement::IpSet(arn) => {
            let set = state
                .ipsets
                .iter()
                .find(|((account, region, _), set)| {
                    account == req.account_id && region == req.region && &set.arn == arn
                })
                .map(|(_, set)| set)
                .ok_or(WafEvaluationError::MissingWebAcl)?;
            Ok(set.cidrs.iter().any(|cidr| cidr.contains(ip)))
        }
        Statement::ByteMatch {
            field,
            search,
            position,
        } => {
            let data: &[u8] = match field {
                Field::UriPath => req.uri_path.as_bytes(),
                Field::Method => req.method.as_bytes(),
                Field::Header(name) => req
                    .headers
                    .get(name.as_str())
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .as_bytes(),
            };
            Ok(match position {
                Position::Exact => data == search,
                Position::StartsWith => data.starts_with(search),
                Position::EndsWith => data.ends_with(search),
                Position::Contains => data.windows(search.len()).any(|window| window == search),
            })
        }
    }
}
fn stage_arn(req: &ServiceRequest, arn: &str) -> Result<(), WafError> {
    let prefix = format!("arn:aws:apigateway:{}::/restapis/", req.region);
    let Some(tail) = arn.strip_prefix(&prefix) else {
        return Err(WafError::unsupported());
    };
    let Some((api, stage)) = tail.split_once("/stages/") else {
        return Err(WafError::invalid());
    };
    if api.is_empty() || stage.is_empty() || stage.contains('/') || api.contains('/') {
        return Err(WafError::invalid());
    }
    Ok(())
}
fn list_limit(body: &Map<String, Value>) -> Result<usize, WafError> {
    match body.get("Limit") {
        None => Ok(MAX_LIST_RESULTS as usize),
        Some(value) => value
            .as_u64()
            .filter(|limit| (1..=MAX_LIST_RESULTS).contains(limit))
            .map(|limit| limit as usize)
            .ok_or_else(WafError::invalid),
    }
}
#[derive(Debug)]
struct WafError {
    code: &'static str,
    message: std::borrow::Cow<'static, str>,
    status: u16,
    invalid_scope: Option<&'static str>,
}
const ACCESS_DENIED: &str = "AccessDeniedException";
const UNEXPLAINED_DENIAL: &str = "Not authorized for this WAFV2 operation";
/// WAFV2 reports AccessDeniedException with HTTP 400.
const ACCESS_DENIED_STATUS: u16 = 400;

/// AWS explains same-account IAM denials; other refusals keep the generic message.
impl From<locallycloud_core::integration::authorization::Refusal> for WafError {
    fn from(refusal: locallycloud_core::integration::authorization::Refusal) -> Self {
        Self {
            code: ACCESS_DENIED,
            message: refusal.message_or(UNEXPLAINED_DENIAL).into(),
            status: ACCESS_DENIED_STATUS,
            invalid_scope: None,
        }
    }
}
impl WafError {
    fn new(code: &'static str, message: &'static str, status: u16) -> Self {
        Self {
            code,
            message: message.into(),
            status,
            invalid_scope: None,
        }
    }
    fn invalid() -> Self {
        Self::new("WAFInvalidParameterException", "Invalid WAF parameter", 400)
    }
    fn validation(message: &'static str) -> Self {
        Self::new("ValidationException", message, 400)
    }
    fn invalid_scope(parameter: &'static str) -> Self {
        let mut error = Self::invalid();
        error.message = format!(
            "Error reason: {INVALID_SCOPE_REASON}, field: {SCOPE_VALUE_FIELD}, parameter: {parameter}"
        ).into();
        error.invalid_scope = Some(parameter);
        error
    }
    fn unsupported() -> Self {
        Self::new(
            "WAFInvalidOperationException",
            "WAF operation or feature is unavailable",
            400,
        )
    }
    fn duplicate() -> Self {
        Self::new(
            "WAFDuplicateItemException",
            "WAF resource already exists",
            400,
        )
    }
    fn not_found() -> Self {
        Self::new(
            "WAFNonexistentItemException",
            "WAF resource does not exist",
            400,
        )
    }
    fn stale() -> Self {
        Self::new("WAFOptimisticLockException", "WAF lock token is stale", 400)
    }
    fn associated() -> Self {
        Self::new("WAFAssociatedItemException", "WAF resource is in use", 400)
    }
    fn unavailable() -> Self {
        Self::new(
            "WAFUnavailableEntityException",
            "Protected stage is unavailable",
            400,
        )
    }
    fn limit() -> Self {
        Self::new(
            "WAFLimitsExceededException",
            "WAF resource limit exceeded",
            400,
        )
    }
    fn internal() -> Self {
        Self::new("WAFInternalErrorException", "WAF state is unavailable", 500)
    }
    fn render(self, request_id: &str) -> Response {
        let mut response = AwsError::new(self.code, self.message, self.status)
            .with_request_id(request_id)
            .render(AwsProtocol::Json11);
        if let Some(parameter) = self.invalid_scope {
            if let Ok(mut body) = serde_json::from_str::<Value>(&response.body) {
                body["Field"] = json!(SCOPE_VALUE_FIELD);
                body["Parameter"] = json!(parameter);
                body["Reason"] = json!(INVALID_SCOPE_REASON);
                response.body = body.to_string();
            }
        }
        response.into_response()
    }
}

#[cfg(test)]
mod persistence_tests;
#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    pub(super) struct ExistingStage;
    impl StageResolver for ExistingStage {
        fn stage_exists(&self, account: &str, region: &str, arn: &str) -> bool {
            account == "111111111111" && region == "us-east-1" && arn.ends_with("/stages/prod")
        }
    }

    pub(super) fn request(account: &str, region: &str) -> ServiceRequest {
        ServiceRequest {
            method: http::Method::POST,
            uri: "/".parse().unwrap(),
            headers: http::HeaderMap::new(),
            body: Bytes::new(),
            account_id: account.into(),
            region: region.into(),
            request_id: "test-request".into(),
        }
    }
    pub(super) fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }
    pub(super) fn visibility() -> Value {
        json!({"CloudWatchMetricsEnabled":false,"SampledRequestsEnabled":false,"MetricName":"test"})
    }

    struct OnlyListing(Mutex<Vec<(String, String)>>);
    impl locallycloud_core::integration::authorization::AuthorizationEvaluator for OnlyListing {
        fn strict_sigv4_required(&self) -> bool {
            true
        }
        fn authorize(
            &self,
            request: locallycloud_core::integration::authorization::AuthorizationRequest,
        ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
            let allowed = request.action == "wafv2:ListIPSets";
            self.0
                .lock()
                .unwrap()
                .push((request.action, request.resource));
            if allowed {
                Ok(())
            } else {
                Err(locallycloud_core::integration::authorization::AuthorizationError::Denied)
            }
        }
    }

    async fn call(waf: &WafHandler, operation: &str, body: Value, verified: bool) -> (u16, Value) {
        let mut req = request("111111111111", "us-east-1");
        req.body = Bytes::from(body.to_string());
        req.headers.insert(
            "content-type",
            http::HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        req.headers.insert(
            "x-amz-target",
            format!("{PREFIX}{operation}").parse().unwrap(),
        );
        req.headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=AKIDNOPOLICY/20261126/us-east-1/wafv2/aws4_request, SignedHeaders=host, Signature=not-a-transport-signature".parse().unwrap());
        if verified {
            req.headers.insert(
                "x-locallycloud-verified-external-sigv4",
                http::HeaderValue::from_static("1"),
            );
        }
        let response = waf.handle(req).await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn check_capacity_prices_supported_rules_and_refuses_other_transformations() {
        let waf = WafHandler::new();
        // Homelab CheckCapacity probe: an exact HTTP method match with NONE costs 2 WCUs.
        let mut body = json!({"Scope":"CLOUDFRONT","Rules":[{
            "Name":"method", "Priority":0,"Action":{"Block":{}},"VisibilityConfig":visibility(),
            "Statement":{"ByteMatchStatement":{"SearchString":"R0VU","PositionalConstraint":"EXACTLY",
                "FieldToMatch":{"Method":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}]}}
        }]});
        assert_eq!(
            call(&waf, "CheckCapacity", body.clone(), false).await,
            (200, json!({"Capacity": 2}))
        );
        let statement = &mut body["Rules"][0]["Statement"]["ByteMatchStatement"];
        statement["PositionalConstraint"] = json!("CONTAINS");
        assert_eq!(
            call(&waf, "CheckCapacity", body.clone(), false).await,
            (200, json!({"Capacity": 10}))
        );
        let path = "/Rules/0/Statement/ByteMatchStatement/TextTransformations/0/Type";
        for (transform, error) in [
            ("NONEXISTENT", "ValidationException"),
            ("LOWERCASE", "WAFInvalidOperationException"),
        ] {
            *body.pointer_mut(path).unwrap() = json!(transform);
            let (status, response) = call(&waf, "CheckCapacity", body.clone(), false).await;
            assert_eq!(status, 400);
            assert_eq!(response["__type"], error);
        }
    }

    #[tokio::test]
    async fn managed_rule_catalog_pages_in_both_scopes() {
        let waf = WafHandler::new();
        // The published first-party groups are offered for both supported scopes.
        let (status, all) = call(
            &waf,
            "ListAvailableManagedRuleGroups",
            json!({"Scope":"REGIONAL"}),
            false,
        )
        .await;
        assert_eq!(status, 200);
        let groups = all["ManagedRuleGroups"].as_array().unwrap();
        assert!(groups.iter().any(|group| group["Name"]
            == "AWSManagedRulesAmazonIpReputationList"
            && group["VendorName"] == "AWS"
            && group["VersioningSupported"] == false));
        let (status, first) = call(
            &waf,
            "ListAvailableManagedRuleGroups",
            json!({"Scope":"CLOUDFRONT","Limit":1}),
            false,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(first["ManagedRuleGroups"], json!(groups[..1]));
        let (status, rest) = call(
            &waf,
            "ListAvailableManagedRuleGroups",
            json!({"Scope":"CLOUDFRONT","NextMarker":first["NextMarker"]}),
            false,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(rest["ManagedRuleGroups"], json!(groups[1..]));
        assert!(rest.get("NextMarker").is_none());
        let (status, restart) = call(
            &waf,
            "ListAvailableManagedRuleGroups",
            json!({"Scope":"CLOUDFRONT","Limit":1,"NextMarker":"unknown"}),
            false,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(restart, first);
    }

    #[tokio::test]
    async fn strict_iam_denies_control_plane_before_mutation() {
        use locallycloud_core::registry::{ServiceMetadata, ServiceName};
        let registry = Arc::new(ServiceRegistry::new());
        let evaluator = Arc::new(OnlyListing(Mutex::new(Vec::new())));
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            WafHandler::new(),
            evaluator.clone(),
        );
        let waf = WafHandler {
            state: Arc::new(Mutex::new(State::default())),
            published: Arc::default(),
            persistence: None,
            stage_resolver: None,
            registry: Arc::downgrade(&registry),
        };
        let create = json!({"Name":"blocked","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["192.0.2.0/24"]});
        let (status, error) = call(&waf, "CreateIPSet", create.clone(), true).await;
        assert_eq!(
            (status, error["__type"].as_str()),
            (400, Some("AccessDeniedException"))
        );
        assert!(waf.state.lock().unwrap().ipsets.is_empty());
        assert_eq!(
            call(&waf, "ListIPSets", json!({"Scope":"REGIONAL"}), false)
                .await
                .1["__type"],
            "AccessDeniedException"
        );
        let (status, listed) = call(&waf, "ListIPSets", json!({"Scope":"REGIONAL"}), true).await;
        assert_eq!((status, &listed["IPSets"]), (200, &json!([])));
        let stage = "arn:aws:apigateway:us-east-1::/restapis/abc/stages/prod";
        call(
            &waf,
            "DeleteIPSet",
            json!({"Name":"blocked","Scope":"REGIONAL","Id":"abc","LockToken":"t"}),
            true,
        )
        .await;
        call(
            &waf,
            "GetWebACLForResource",
            json!({"ResourceArn":stage}),
            true,
        )
        .await;
        assert_eq!(
            *evaluator.0.lock().unwrap(),
            [
                (
                    "wafv2:CreateIPSet",
                    "arn:aws:wafv2:us-east-1:111111111111:regional/ipset/blocked/*"
                ),
                ("wafv2:ListIPSets", "*"),
                (
                    "wafv2:DeleteIPSet",
                    "arn:aws:wafv2:us-east-1:111111111111:regional/ipset/blocked/abc"
                ),
                ("wafv2:GetWebACLForResource", stage),
            ]
            .map(|(action, resource)| (action.to_owned(), resource.to_owned()))
        );
    }

    #[test]
    fn ipset_lock_tokens_and_scope_are_atomic() {
        let waf = WafHandler::new();
        let req = request("111111111111", "us-east-1");
        let created = waf.create_ipset(&req, &object(json!({
            "Name":"test-ip", "Scope":"REGIONAL", "IPAddressVersion":"IPV4", "Addresses":["192.0.2.0/24"]
        }))).unwrap();
        let id = created["Summary"]["Id"].as_str().unwrap();
        let lock = created["Summary"]["LockToken"].as_str().unwrap();
        let mut update = object(json!({"Name":"test-ip","Scope":"REGIONAL","Id":id,
            "LockToken":lock,"Addresses":["198.51.100.0/24"]}));
        let next = waf.update_ipset(&req, &update).unwrap()["NextLockToken"]
            .as_str()
            .unwrap()
            .to_string();
        assert_ne!(lock, next);
        assert!(waf.update_ipset(&req, &update).is_err());
        update.insert("LockToken".into(), json!(next));
        let east = waf
            .get_ipset(
                &req,
                &object(json!({"Name":"test-ip","Scope":"REGIONAL","Id":id})),
            )
            .unwrap();
        assert_eq!(east["IPSet"]["Addresses"], json!(["198.51.100.0/24"]));
        assert!(waf
            .get_ipset(
                &request("222222222222", "us-east-1"),
                &object(json!({"Name":"test-ip","Scope":"REGIONAL","Id":id}))
            )
            .is_err());
        assert!(waf
            .get_ipset(
                &request("111111111111", "us-west-2"),
                &object(json!({"Name":"test-ip","Scope":"REGIONAL","Id":id}))
            )
            .is_err());
        assert_eq!(
            waf.create_ipset(
                &request("111111111111", "us-west-2"),
                &object(json!({"Name":"other","Scope":"CLOUDFRONT","IPAddressVersion":"IPV4","Addresses":[]})),
            )
            .unwrap_err()
            .code,
            "WAFInvalidParameterException"
        );
    }

    #[test]
    fn optional_rules_are_empty_on_create_and_replace_on_update() {
        // https://docs.aws.amazon.com/waf/latest/APIReference/API_CreateWebACL.html
        // https://docs.aws.amazon.com/waf/latest/APIReference/API_UpdateWebACL.html
        let waf = WafHandler::new();
        let req = request("111111111111", "us-east-1");
        let mut input = object(json!({"Name":"optional-rules", "Scope":"REGIONAL",
            "DefaultAction":{"Allow":{}}, "VisibilityConfig":visibility()}));
        let created = waf.create_webacl(&req, &input).unwrap();
        let summary = &created["Summary"];
        input.insert("Id".into(), summary["Id"].clone());
        input.insert("LockToken".into(), summary["LockToken"].clone());
        waf.update_webacl(&req, &input).unwrap();
        let found = waf
            .get_webacl(
                &req,
                &object(json!({"Name":"optional-rules", "Scope":"REGIONAL", "Id":summary["Id"]})),
            )
            .unwrap();
        assert_eq!(found["WebACL"]["Rules"], json!([]));
        assert!(parse_rules(Some(&Value::Null)).is_err());
        assert!(parse_rules(Some(&json!({}))).is_err());
        assert!(parse_rules(Some(&json!([]))).unwrap().is_empty());
    }

    #[test]
    fn associated_acl_blocks_matching_ip_and_keeps_references() {
        let waf = WafHandler::new_with_stage_resolver(Arc::new(ExistingStage));
        let req = request("111111111111", "us-east-1");
        let ipset = waf.create_ipset(&req, &object(json!({
            "Name":"blocked-ip", "Scope":"REGIONAL", "IPAddressVersion":"IPV4", "Addresses":["192.0.2.0/24"]
        }))).unwrap();
        let ip_arn = ipset["Summary"]["ARN"].as_str().unwrap();
        let acl = waf
            .create_webacl(
                &req,
                &object(json!({
                    "Name":"test-acl", "Scope":"REGIONAL", "DefaultAction":{"Allow":{}},
                    "VisibilityConfig":visibility(),
                    "Rules":[{"Name":"block-ip","Priority":0,"Action":{"Block":{}},
                        "Statement":{"IPSetReferenceStatement":{"ARN":ip_arn}},
                        "VisibilityConfig":visibility()}]
                })),
            )
            .unwrap();
        let arn = acl["Summary"]["ARN"].as_str().unwrap();
        let stage = "arn:aws:apigateway:us-east-1::/restapis/abc/stages/prod";
        waf.associate_webacl(&req, &object(json!({"WebACLArn":arn,"ResourceArn":stage})))
            .unwrap();
        let headers = http::HeaderMap::new();
        let mut eval = WafRequest {
            account_id: "111111111111",
            region: "us-east-1",
            resource_arn: stage,
            source_ip: "192.0.2.42",
            method: "GET",
            uri_path: "/",
            headers: &headers,
        };
        assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Block));
        {
            // A write in progress (persisting under the state lock) never fails evaluation.
            let _writing = waf.write().unwrap();
            assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Block));
        }
        eval.source_ip = "198.51.100.3";
        assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Allow));
        assert!(waf
            .delete_ipset(
                &req,
                &object(json!({"Name":"blocked-ip","Scope":"REGIONAL",
            "Id":ipset["Summary"]["Id"],"LockToken":ipset["Summary"]["LockToken"]}))
            )
            .is_err());
        waf.disassociate_webacl(&req, &object(json!({"ResourceArn":stage})))
            .unwrap();
        assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Unassociated));
    }

    #[test]
    fn unsupported_statement_and_missing_stage_fail_before_commit() {
        let waf = WafHandler::new();
        let req = request("111111111111", "us-east-1");
        let candidate = object(
            json!({"Name":"bad","Scope":"REGIONAL","DefaultAction":{"Allow":{}},
            "VisibilityConfig":visibility(), "Rules":[{"Name":"bad","Priority":0,
                "Action":{"Block":{}},"Statement":{"RateBasedStatement":{"Limit":100}},
                "VisibilityConfig":visibility()}]}),
        );
        assert!(waf.create_webacl(&req, &candidate).is_err());
        assert!(waf
            .list_webacls(&req, &object(json!({"Scope":"REGIONAL"})))
            .unwrap()["WebACLs"]
            .as_array()
            .unwrap()
            .is_empty());
        let candidate = object(
            json!({"Name":"good","Scope":"REGIONAL","DefaultAction":{"Allow":{}},
            "VisibilityConfig":visibility(),"Rules":[]}),
        );
        let created = waf.create_webacl(&req, &candidate).unwrap();
        let stage = "arn:aws:apigateway:us-east-1::/restapis/abc/stages/prod";
        assert!(waf
            .associate_webacl(
                &req,
                &object(json!({"WebACLArn":created["Summary"]["ARN"],"ResourceArn":stage}))
            )
            .is_err());
        assert!(waf
            .get_webacl_for_resource(&req, &object(json!({"ResourceArn":stage})))
            .is_err());
    }

    #[test]
    fn byte_match_uri_and_header() {
        let req = request("111111111111", "us-east-1");
        let waf = WafHandler::new_with_stage_resolver(Arc::new(ExistingStage));
        let encoded = base64::engine::general_purpose::STANDARD.encode("/admin");
        let acl = waf.create_webacl(&req, &object(json!({"Name":"uri-acl","Scope":"REGIONAL",
            "DefaultAction":{"Allow":{}},"VisibilityConfig":visibility(),"Rules":[{
            "Name":"admin", "Priority":0,"Action":{"Block":{}},"VisibilityConfig":visibility(),
            "Statement":{"ByteMatchStatement":{"SearchString":encoded,"PositionalConstraint":"STARTS_WITH",
              "FieldToMatch":{"UriPath":{}},"TextTransformations":[{"Priority":0,"Type":"NONE"}]}}
        }]}))).unwrap();
        let stage = "arn:aws:apigateway:us-east-1::/restapis/abc/stages/prod";
        waf.associate_webacl(
            &req,
            &object(json!({"WebACLArn":acl["Summary"]["ARN"],"ResourceArn":stage})),
        )
        .unwrap();
        let headers = http::HeaderMap::new();
        let mut eval = WafRequest {
            account_id: "111111111111",
            region: "us-east-1",
            resource_arn: stage,
            source_ip: "192.0.2.42",
            method: "GET",
            uri_path: "/admin/jobs",
            headers: &headers,
        };
        assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Block));
        eval.uri_path = "/public";
        assert_eq!(waf.evaluate(&eval), Ok(WafDecision::Allow));
    }
}
