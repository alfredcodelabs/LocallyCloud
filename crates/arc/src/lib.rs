//! Amazon ARC routing controls. Configuration and cluster calls share one resource store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

mod persistence;
use persistence::Entry;

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use http::{header, Method, StatusCode};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use serde_json::{json, Value};
use uuid::Uuid;

const CONFIG: &str = "route53-recovery-control-config";
const CLUSTER: &str = "route53-recovery-cluster";
const CLUSTER_TARGET_PREFIX: &str = "ToggleCustomerAPI";
const MAX_RESOURCE_NAME_BYTES: usize = 64;
const MAX_ROUTING_CONTROL_UPDATES: usize = 10;
const MIN_ASSERTED_CONTROLS: usize = 2;
const SUPPORTED_ASSERTION_THRESHOLD: u64 = 1;
// Local request safeguard, separate from ARC resource quotas.
const MAX_REQUEST_BYTES: usize = 128 * 1024;
const REGIONS: [&str; 5] = [
    "us-east-1",
    "us-west-2",
    "eu-west-1",
    "ap-northeast-1",
    "ap-southeast-2",
];

#[derive(Default)]
struct State {
    clusters: BTreeMap<String, Cluster>,
    panels: BTreeMap<String, Panel>,
    controls: BTreeMap<String, Control>,
    rules: BTreeMap<String, Rule>,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Cluster {
    account: String,
    name: String,
    arn: String,
    default_panel: String,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Panel {
    account: String,
    cluster: String,
    name: String,
    arn: String,
    is_default: bool,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Control {
    account: String,
    panel: String,
    name: String,
    arn: String,
    on: bool,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Rule {
    account: String,
    panel: String,
    name: String,
    arn: String,
    asserted: Vec<String>,
}

/// Clonable handle for Route 53 ARC health checks.
#[derive(Default)]
pub struct ArcService {
    state: Mutex<State>,
    commit_gate: Mutex<()>,
    database: Option<Arc<locallycloud_state::StateDb>>,
}

impl ArcService {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Apply an internal state update with the same account and safety checks as the AWS API.
    pub fn set_state(&self, routing_control_arn: &str, on: bool) -> Result<(), String> {
        let account = routing_control_arn
            .split(':')
            .nth(4)
            .ok_or("Invalid routing control ARN")?;
        self.apply_updates(account, &[(routing_control_arn.to_owned(), on)])
            .map_err(|error| error.message)
    }

    /// Returns `None` for an unknown routing control. Route 53 should treat that as unhealthy.
    pub fn is_on(&self, routing_control_arn: &str) -> Option<bool> {
        self.state
            .lock()
            .ok()?
            .controls
            .get(routing_control_arn)
            .map(|c| c.on)
    }

    fn publish<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        entries: Vec<Entry>,
    ) -> Result<MutexGuard<'a, State>, Error> {
        drop(state);
        if let Some(database) = &self.database {
            persistence::save(database, &entries)?;
        }
        let mut state = self.state.lock().map_err(|_| Error::internal())?;
        for entry in entries {
            entry.publish(&mut state);
        }
        Ok(state)
    }

    fn apply_updates(&self, account: &str, updates: &[(String, bool)]) -> Result<(), Error> {
        let _commit = self.commit_gate.lock().map_err(|_| Error::internal())?;
        let state = self.state.lock().map_err(|_| Error::internal())?;
        validate_update(&state, account, updates)?;
        let entries = updates
            .iter()
            .map(|(arn, on)| {
                let mut control = state
                    .controls
                    .get(arn)
                    .ok_or_else(Error::not_found)?
                    .clone();
                control.on = *on;
                Ok(Entry::Control(control))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        drop(self.publish(state, entries)?);
        Ok(())
    }

    fn handle_config(&self, request: ServiceRequest) -> Result<Value, Error> {
        let path = request.uri.path();
        let method = &request.method;
        let body = parse_body(&request)?;
        let _commit = if *method == Method::GET {
            None
        } else {
            Some(self.commit_gate.lock().map_err(|_| Error::internal())?)
        };
        let state = self.state.lock().map_err(|_| Error::internal())?;
        let account = request.account_id.as_str();
        match (method, path) {
            (&Method::POST, "/cluster") => {
                let name = required(&body, "ClusterName")?;
                valid_name(name)?;
                if state
                    .clusters
                    .values()
                    .any(|c| c.account == account && c.name == name)
                {
                    return Err(Error::conflict("Cluster name already exists"));
                }
                let id = Uuid::new_v4().to_string();
                let arn = format!("arn:aws:route53-recovery-control::{account}:cluster/{id}");
                let panel = format!(
                    "arn:aws:route53-recovery-control::{account}:controlpanel/{}",
                    Uuid::new_v4().simple()
                );
                let panel_resource = Panel {
                    account: account.into(),
                    cluster: arn.clone(),
                    name: "DefaultControlPanel".into(),
                    arn: panel.clone(),
                    is_default: true,
                };
                let cluster = Cluster {
                    account: account.into(),
                    name: name.into(),
                    arn: arn.clone(),
                    default_panel: panel,
                };
                let state = self.publish(
                    state,
                    vec![Entry::Panel(panel_resource), Entry::Cluster(cluster)],
                )?;
                Ok(json!({"Cluster": cluster_json(state.clusters.get(&arn).unwrap())}))
            }
            (&Method::GET, "/cluster") => Ok(
                json!({"Clusters": state.clusters.values().filter(|c| c.account == account).map(cluster_json).collect::<Vec<_>>() }),
            ),
            (&Method::POST, "/controlpanel") => {
                let cluster = required(&body, "ClusterArn")?;
                let name = required(&body, "ControlPanelName")?;
                valid_name(name)?;
                if state
                    .clusters
                    .get(cluster)
                    .is_none_or(|c| c.account != account)
                {
                    return Err(Error::not_found());
                }
                if state
                    .panels
                    .values()
                    .any(|p| p.cluster == cluster && p.name == name)
                {
                    return Err(Error::conflict("Control panel name already exists"));
                }
                let arn = format!(
                    "arn:aws:route53-recovery-control::{account}:controlpanel/{}",
                    Uuid::new_v4().simple()
                );
                let resource = Panel {
                    account: account.into(),
                    cluster: cluster.into(),
                    name: name.into(),
                    arn: arn.clone(),
                    is_default: false,
                };
                let state = self.publish(state, vec![Entry::Panel(resource)])?;
                Ok(json!({"ControlPanel": panel_json(state.panels.get(&arn).unwrap(), &state)}))
            }
            (&Method::POST, "/routingcontrol") => {
                let cluster = required(&body, "ClusterArn")?;
                let name = required(&body, "RoutingControlName")?;
                valid_name(name)?;
                let default_panel = state
                    .clusters
                    .get(cluster)
                    .filter(|c| c.account == account)
                    .ok_or_else(Error::not_found)?
                    .default_panel
                    .clone();
                let panel = body
                    .get("ControlPanelArn")
                    .and_then(Value::as_str)
                    .unwrap_or(&default_panel);
                if !state
                    .panels
                    .get(panel)
                    .is_some_and(|p| p.account == account && p.cluster == cluster)
                {
                    return Err(Error::not_found());
                }
                if state
                    .controls
                    .values()
                    .any(|c| c.panel == panel && c.name == name)
                {
                    return Err(Error::conflict("Routing control name already exists"));
                }
                let arn = format!("{panel}/routingcontrol/{}", Uuid::new_v4().simple());
                let resource = Control {
                    account: account.into(),
                    panel: panel.into(),
                    name: name.into(),
                    arn: arn.clone(),
                    on: false,
                };
                let state = self.publish(state, vec![Entry::Control(resource)])?;
                Ok(json!({"RoutingControl": control_json(state.controls.get(&arn).unwrap())}))
            }
            (&Method::POST, "/safetyrule") => {
                if body.get("GatingRule").is_some() {
                    return Err(Error::invalid("Gating rules are not supported"));
                }
                let rule = body
                    .get("AssertionRule")
                    .ok_or_else(|| Error::invalid("AssertionRule is required"))?;
                let panel = required(rule, "ControlPanelArn")?;
                let name = required(rule, "Name")?;
                valid_name(name)?;
                if state.panels.get(panel).is_none_or(|p| p.account != account) {
                    return Err(Error::not_found());
                }
                let config = rule
                    .get("RuleConfig")
                    .ok_or_else(|| Error::invalid("RuleConfig is required"))?;
                if config.get("Type").and_then(Value::as_str) != Some("ATLEAST")
                    || config.get("Threshold").and_then(Value::as_u64)
                        != Some(SUPPORTED_ASSERTION_THRESHOLD)
                    || config
                        .get("Inverted")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    return Err(Error::invalid(
                        format!("Only ATLEAST {SUPPORTED_ASSERTION_THRESHOLD} assertion rules are supported"),
                    ));
                }
                let asserted = rule
                    .get("AssertedControls")
                    .and_then(Value::as_array)
                    .ok_or_else(|| Error::invalid("AssertedControls is required"))?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| Error::invalid("Invalid asserted control"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if asserted.len() < MIN_ASSERTED_CONTROLS
                    || asserted.iter().collect::<BTreeSet<_>>().len() != asserted.len()
                    || asserted.iter().any(|arn| {
                        !state
                            .controls
                            .get(arn)
                            .is_some_and(|c| c.panel == panel && c.account == account)
                    })
                {
                    return Err(Error::invalid(
                        "Asserted controls must be distinct controls in the panel",
                    ));
                }
                if state
                    .rules
                    .values()
                    .any(|r| r.panel == panel && r.name == name)
                {
                    return Err(Error::conflict("Safety rule name already exists"));
                }
                let arn = format!("{panel}/safetyrule/{}", Uuid::new_v4().simple());
                let resource = Rule {
                    account: account.into(),
                    panel: panel.into(),
                    name: name.into(),
                    arn: arn.clone(),
                    asserted,
                };
                let state = self.publish(state, vec![Entry::Rule(resource)])?;
                Ok(json!({"AssertionRule": rule_json(state.rules.get(&arn).unwrap())}))
            }
            _ => {
                if method == Method::GET {
                    if let Some(arn) = path.strip_prefix("/cluster/") {
                        return state
                            .clusters
                            .get(&decode_arn(arn))
                            .filter(|c| c.account == account)
                            .map(|c| json!({"Cluster": cluster_json(c)}))
                            .ok_or_else(Error::not_found);
                    }
                    if let Some(arn) = path.strip_prefix("/controlpanel/") {
                        return state
                            .panels
                            .get(&decode_arn(arn))
                            .filter(|p| p.account == account)
                            .map(|p| json!({"ControlPanel": panel_json(p, &state)}))
                            .ok_or_else(Error::not_found);
                    }
                    if let Some(arn) = path.strip_prefix("/routingcontrol/") {
                        return state
                            .controls
                            .get(&decode_arn(arn))
                            .filter(|c| c.account == account)
                            .map(|c| json!({"RoutingControl": control_json(c)}))
                            .ok_or_else(Error::not_found);
                    }
                }
                Err(Error::invalid("Unsupported ARC configuration operation"))
            }
        }
    }

    fn handle_cluster(&self, request: ServiceRequest) -> Result<Value, Error> {
        if request.method != Method::POST || request.uri.path() != "/" {
            return Err(Error::invalid("Unsupported ARC cluster operation"));
        }
        let target = request
            .headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .and_then(|target| {
                target
                    .strip_prefix(CLUSTER_TARGET_PREFIX)?
                    .strip_prefix('.')
            })
            .ok_or_else(|| Error::invalid("Invalid X-Amz-Target"))?;
        let body = parse_body(&request)?;
        let account = request.account_id.as_str();
        match target {
            "GetRoutingControlState" => {
                let arn = required(&body, "RoutingControlArn")?;
                let state = self.state.lock().map_err(|_| Error::internal())?;
                let control = state
                    .controls
                    .get(arn)
                    .filter(|c| c.account == account)
                    .ok_or_else(Error::not_found)?;
                Ok(
                    json!({"RoutingControlArn": control.arn, "RoutingControlName": control.name, "RoutingControlState": if control.on { "On" } else { "Off" }}),
                )
            }
            "UpdateRoutingControlState" => {
                let arn = required(&body, "RoutingControlArn")?;
                let on = parse_state(required(&body, "RoutingControlState")?)?;
                self.apply_updates(account, &[(arn.to_owned(), on)])?;
                Ok(json!({}))
            }
            "UpdateRoutingControlStates" => {
                let entries = body
                    .get("UpdateRoutingControlStateEntries")
                    .and_then(Value::as_array)
                    .ok_or_else(|| {
                        Error::invalid("UpdateRoutingControlStateEntries is required")
                    })?;
                if entries.is_empty() || entries.len() > MAX_ROUTING_CONTROL_UPDATES {
                    return Err(Error::invalid(format!(
                        "Expected 1 to {MAX_ROUTING_CONTROL_UPDATES} routing control updates"
                    )));
                }
                let updates = entries
                    .iter()
                    .map(|entry| {
                        Ok((
                            required(entry, "RoutingControlArn")?.to_owned(),
                            parse_state(required(entry, "RoutingControlState")?)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                self.apply_updates(account, &updates)?;
                Ok(json!({}))
            }
            _ => Err(Error::invalid("Unsupported ARC cluster operation")),
        }
    }
}

fn validate_update(state: &State, account: &str, updates: &[(String, bool)]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for (arn, _) in updates {
        if !seen.insert(arn) {
            return Err(Error::invalid("Duplicate routing control update"));
        }
        if state.controls.get(arn).is_none_or(|c| c.account != account) {
            return Err(Error::not_found());
        }
    }
    // Evaluate the proposed transaction before changing any state.
    for rule in state
        .rules
        .values()
        .filter(|r| r.account == account && r.asserted.iter().any(|arn| seen.contains(arn)))
    {
        let on = rule.asserted.iter().any(|arn| {
            updates
                .iter()
                .find(|(key, _)| key == arn)
                .map(|(_, value)| *value)
                .unwrap_or_else(|| state.controls.get(arn).is_some_and(|c| c.on))
        });
        if !on {
            return Err(Error::conflict(
                "Safety assertion requires at least one routing control On",
            ));
        }
    }
    Ok(())
}

fn decode_arn(path: &str) -> String {
    path.replace("%3A", ":")
        .replace("%3a", ":")
        .replace("%2F", "/")
        .replace("%2f", "/")
}

fn parse_state(value: &str) -> Result<bool, Error> {
    match value {
        "On" => Ok(true),
        "Off" => Ok(false),
        _ => Err(Error::invalid("RoutingControlState must be On or Off")),
    }
}

fn parse_body(request: &ServiceRequest) -> Result<Value, Error> {
    if request.body.len() > MAX_REQUEST_BYTES {
        return Err(Error::invalid("Request body is too large"));
    }
    if request.body.is_empty() {
        Ok(json!({}))
    } else {
        let value: Value = serde_json::from_slice(&request.body)
            .map_err(|_| Error::invalid("Invalid JSON request"))?;
        if !value.is_object() {
            return Err(Error::invalid("JSON object is required"));
        }
        Ok(value)
    }
}

fn required<'a>(value: &'a Value, key: &str) -> Result<&'a str, Error> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::invalid(format!("{key} is required")))
}

fn valid_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_RESOURCE_NAME_BYTES
        || !name.is_ascii()
        || name.chars().any(char::is_whitespace)
    {
        return Err(Error::invalid("Invalid resource name"));
    }
    Ok(())
}

fn cluster_json(c: &Cluster) -> Value {
    json!({"ClusterArn": c.arn, "Name": c.name, "Status": "DEPLOYED", "Owner": c.account, "NetworkType": "IPV4", "ClusterEndpoints": REGIONS.iter().map(|region| json!({"Region": region, "Endpoint": format!("https://{}.route53-recovery-cluster.{region}.amazonaws.com", c.arn.rsplit('/').next().unwrap_or(""))})).collect::<Vec<_>>()})
}

fn panel_json(p: &Panel, state: &State) -> Value {
    json!({"ControlPanelArn": p.arn, "ClusterArn": p.cluster, "Name": p.name, "Status": "DEPLOYED", "DefaultControlPanel": p.is_default, "RoutingControlCount": state.controls.values().filter(|c| c.panel == p.arn).count(), "Owner": p.account})
}

fn control_json(c: &Control) -> Value {
    json!({"RoutingControlArn": c.arn, "ControlPanelArn": c.panel, "Name": c.name, "Status": "DEPLOYED", "Owner": c.account})
}

fn rule_json(r: &Rule) -> Value {
    json!({"SafetyRuleArn": r.arn, "ControlPanelArn": r.panel, "Name": r.name, "Status": "DEPLOYED", "Owner": r.account, "AssertedControls": r.asserted, "RuleConfig": {"Type": "ATLEAST", "Threshold": SUPPORTED_ASSERTION_THRESHOLD, "Inverted": false}, "WaitPeriodMs": 0})
}

#[derive(Debug)]
struct Error {
    kind: &'static str,
    status: StatusCode,
    message: String,
}
impl Error {
    fn invalid(message: impl Into<String>) -> Self {
        Self {
            kind: "ValidationException",
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn conflict(message: impl Into<String>) -> Self {
        Self {
            kind: "ConflictException",
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn not_found() -> Self {
        Self {
            kind: "ResourceNotFoundException",
            status: StatusCode::BAD_REQUEST,
            message: "ARC resource not found".into(),
        }
    }
    fn internal() -> Self {
        Self {
            kind: "InternalServerException",
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "ARC state is unavailable".into(),
        }
    }
}

fn response(result: Result<Value, Error>, config: bool) -> Response {
    match result {
        Ok(value) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        Err(err) => {
            let body = if config {
                json!({"message": err.message})
            } else {
                json!({"__type": err.kind, "message": err.message})
            };
            Response::builder()
                .status(err.status)
                .header(header::CONTENT_TYPE, "application/json")
                .header("x-amzn-errortype", err.kind)
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    }
}

struct Handler {
    service: Arc<ArcService>,
    config: bool,
}
#[async_trait]
impl NativeHandler for Handler {
    async fn has_global_resources(&self, account: &str) -> Result<bool, &'static str> {
        let state = self
            .service
            .state
            .lock()
            .map_err(|_| "ARC inventory unavailable")?;
        Ok(state
            .clusters
            .values()
            .any(|value| value.account == account)
            || state.panels.values().any(|value| value.account == account)
            || state
                .controls
                .values()
                .any(|value| value.account == account)
            || state.rules.values().any(|value| value.account == account))
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let service = self.service.clone();
        let config = self.config;
        let result = tokio::task::spawn_blocking(move || {
            if config {
                service.handle_config(request)
            } else {
                service.handle_cluster(request)
            }
        })
        .await
        .unwrap_or_else(|_| Err(Error::internal()));
        response(result, config)
    }
}

pub fn register(registry: &Arc<ServiceRegistry>) -> Arc<ArcService> {
    let service = ArcService::new();
    register_service(registry, service)
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    database: Arc<locallycloud_state::StateDb>,
) -> Result<Arc<ArcService>, String> {
    let state = persistence::restore(&database)?;
    Ok(register_service(
        registry,
        Arc::new(ArcService {
            state: Mutex::new(state),
            database: Some(database),
            commit_gate: Mutex::new(()),
        }),
    ))
}

fn register_service(registry: &Arc<ServiceRegistry>, service: Arc<ArcService>) -> Arc<ArcService> {
    registry.register_native(
        ServiceName::new(CONFIG),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        Arc::new(Handler {
            service: service.clone(),
            config: true,
        }),
    );
    registry.register_native(
        ServiceName::new(CLUSTER),
        ServiceMetadata::new(AwsProtocol::Json10, Some(CLUSTER_TARGET_PREFIX)),
        Arc::new(Handler {
            service: service.clone(),
            config: false,
        }),
    );
    service
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Uri};

    fn req(
        account: &str,
        method: Method,
        path: &str,
        body: Value,
        target: Option<&str>,
    ) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        if let Some(target) = target {
            headers.insert("x-amz-target", target.parse().unwrap());
        }
        ServiceRequest {
            method,
            uri: path.parse::<Uri>().unwrap(),
            headers,
            body: body.to_string().into(),
            region: "us-west-2".into(),
            account_id: account.into(),
            request_id: "test".into(),
        }
    }

    fn durable_fixture() -> (
        std::path::PathBuf,
        Arc<locallycloud_state::StateDb>,
        Arc<ArcService>,
    ) {
        let root = std::env::temp_dir().join(format!("lc-arc-durable-{}", Uuid::new_v4()));
        let database =
            Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let registry = Arc::new(ServiceRegistry::new());
        let service = register_with_state(&registry, database.clone()).unwrap();
        (root, database, service)
    }

    fn durable_control(service: &ArcService) -> String {
        let cluster = service
            .handle_config(req(
                "111111111111",
                Method::POST,
                "/cluster",
                json!({"ClusterName":"durable"}),
                None,
            ))
            .unwrap()["Cluster"]["ClusterArn"]
            .as_str()
            .unwrap()
            .to_owned();
        service
            .handle_config(req(
                "111111111111",
                Method::POST,
                "/routingcontrol",
                json!({"ClusterArn":cluster,"RoutingControlName":"primary"}),
                None,
            ))
            .unwrap()["RoutingControl"]["RoutingControlArn"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn durable_updates_restore_and_failed_commits_do_not_publish() {
        let (root, database, service) = durable_fixture();
        let arn = durable_control(&service);
        service.set_state(&arn, true).unwrap();
        let (cluster, panel) = {
            let state = service.state.lock().unwrap();
            let panel = state.controls[&arn].panel.clone();
            (state.panels[&panel].cluster.clone(), panel)
        };
        let second = service.handle_config(req("111111111111", Method::POST, "/routingcontrol", json!({"ClusterArn":cluster,"ControlPanelArn":panel,"RoutingControlName":"secondary"}), None)).unwrap()["RoutingControl"]["RoutingControlArn"].as_str().unwrap().to_owned();
        service.handle_config(req("111111111111", Method::POST, "/safetyrule", json!({"AssertionRule":{"ControlPanelArn":panel,"Name":"durable-one-on","AssertedControls":[arn,second],"RuleConfig":{"Type":"ATLEAST","Threshold":1}}}), None)).unwrap();
        let restored =
            register_with_state(&Arc::new(ServiceRegistry::new()), database.clone()).unwrap();
        assert_eq!(restored.is_on(&arn), Some(true));
        assert!(restored
            .set_state(&arn, false)
            .unwrap_err()
            .contains("Safety assertion"));
        restored
            .apply_updates(
                "111111111111",
                &[(arn.clone(), false), (second.clone(), true)],
            )
            .unwrap();
        restored
            .apply_updates(
                "111111111111",
                &[(arn.clone(), true), (second.clone(), false)],
            )
            .unwrap();
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_arc BEFORE UPDATE ON arc_resources BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
        assert!(restored
            .apply_updates(
                "111111111111",
                &[(arn.clone(), false), (second.clone(), true)]
            )
            .is_err());
        assert_eq!(restored.is_on(&arn), Some(true));
        assert!(restored
            .apply_updates("222222222222", &[(arn.clone(), false)])
            .is_err());
        let again =
            register_with_state(&Arc::new(ServiceRegistry::new()), database.clone()).unwrap();
        assert_eq!(again.is_on(&arn), Some(true));
        assert_eq!(again.is_on(&second), Some(false));
        assert!(again
            .set_state(&arn, false)
            .unwrap_err()
            .contains("Safety assertion"));
        drop(again);
        drop(restored);
        drop(service);
        drop(database);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cluster_and_default_panel_commit_atomically_and_retry_after_failure() {
        let (root, database, service) = durable_fixture();
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_cluster BEFORE INSERT ON arc_resources WHEN NEW.arn LIKE '%:cluster/%' BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
        assert!(service
            .handle_config(req(
                "111111111111",
                Method::POST,
                "/cluster",
                json!({"ClusterName":"durable"}),
                None
            ))
            .is_err());
        assert!(service.state.lock().unwrap().panels.is_empty());
        assert!(service.state.lock().unwrap().clusters.is_empty());
        let count: i64 = database
            .connection()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM arc_resources", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_cluster")
            .unwrap();
        durable_control(&service);
        drop(service);
        drop(database);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn health_reads_progress_while_a_durable_writer_waits_on_sqlite() {
        let (root, database, service) = durable_fixture();
        let arn = durable_control(&service);
        let blocker = database.connection().unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let writing = service.clone();
        let key = arn.clone();
        let writer = std::thread::spawn(move || writing.set_state(&key, true));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while service.commit_gate.try_lock().is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "writer did not enter mutation gate"
            );
            std::thread::yield_now();
        }
        let reading = service.clone();
        let key = arn.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || sender.send(reading.is_on(&key)).unwrap());
        assert_eq!(
            receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap(),
            Some(false)
        );
        reader.join().unwrap();
        blocker.execute_batch("ROLLBACK").unwrap();
        writer.join().unwrap().unwrap();
        assert_eq!(service.is_on(&arn), Some(true));
        drop(blocker);
        drop(service);
        drop(database);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn switching_respects_assertion_and_batch_is_atomic() {
        let arc = ArcService::new();
        let account = "111111111111";
        let cluster = arc
            .handle_config(req(
                account,
                Method::POST,
                "/cluster",
                json!({"ClusterName":"app"}),
                None,
            ))
            .unwrap()["Cluster"]["ClusterArn"]
            .as_str()
            .unwrap()
            .to_owned();
        let panel = arc
            .handle_config(req(
                account,
                Method::POST,
                "/controlpanel",
                json!({"ClusterArn":cluster,"ControlPanelName":"prod"}),
                None,
            ))
            .unwrap()["ControlPanel"]["ControlPanelArn"]
            .as_str()
            .unwrap()
            .to_owned();
        let a = arc
            .handle_config(req(
                account,
                Method::POST,
                "/routingcontrol",
                json!({"ClusterArn":cluster,"ControlPanelArn":panel,"RoutingControlName":"east"}),
                None,
            ))
            .unwrap()["RoutingControl"]["RoutingControlArn"]
            .as_str()
            .unwrap()
            .to_owned();
        let b = arc
            .handle_config(req(
                account,
                Method::POST,
                "/routingcontrol",
                json!({"ClusterArn":cluster,"ControlPanelArn":panel,"RoutingControlName":"west"}),
                None,
            ))
            .unwrap()["RoutingControl"]["RoutingControlArn"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(arc.is_on(&a), Some(false));
        arc.handle_config(req(account, Method::POST, "/safetyrule", json!({"AssertionRule":{"ControlPanelArn":panel,"Name":"one-open","AssertedControls":[a,b],"RuleConfig":{"Type":"ATLEAST","Threshold":1,"Inverted":false},"WaitPeriodMs":0}}), None)).unwrap();
        let set = |entries: Value| {
            arc.handle_cluster(req(
                account,
                Method::POST,
                "/",
                json!({"UpdateRoutingControlStateEntries":entries}),
                Some("ToggleCustomerAPI.UpdateRoutingControlStates"),
            ))
        };
        set(json!([{"RoutingControlArn":a,"RoutingControlState":"On"}])).unwrap();
        assert!(set(json!([{"RoutingControlArn":a,"RoutingControlState":"Off"}])).is_err());
        assert_eq!(arc.is_on(&a), Some(true));
        set(json!([{"RoutingControlArn":a,"RoutingControlState":"Off"},{"RoutingControlArn":b,"RoutingControlState":"On"}])).unwrap();
        assert_eq!((arc.is_on(&a), arc.is_on(&b)), (Some(false), Some(true)));
        assert!(set(json!([{"RoutingControlArn":a,"RoutingControlState":"Off"},{"RoutingControlArn":b,"RoutingControlState":"Off"}])).is_err());
        assert_eq!(arc.is_on(&b), Some(true));
        assert!(arc
            .handle_cluster(req(
                "222222222222",
                Method::POST,
                "/",
                json!({"RoutingControlArn":b}),
                Some("ToggleCustomerAPI.GetRoutingControlState")
            ))
            .is_err());
    }
}
