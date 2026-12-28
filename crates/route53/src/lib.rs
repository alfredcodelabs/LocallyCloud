//! Account-global Route 53 public zones and simple record sets.
//! Unsupported Route 53 operations fail with an XML error.

use std::collections::{BTreeMap, BTreeSet};

mod persistence;
mod tags;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::{StateCipher, StateDb};
use quick_xml::events::Event;
use quick_xml::Reader;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const DEFAULT_HEALTH_CHECK_PAGE_SIZE: usize = 100;
const MAX_HEALTH_CHECK_PAGE_SIZE: usize = 1000;
const MAX_HEALTH_CHECK_MARKER_BYTES: usize = 64;

mod config;
pub use config::Route53Config;
pub mod dns;
pub use dns::DnsServer;

const XMLNS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";
const ROOT: &str = "/2013-04-01";
const MAX_XML: usize = 1024 * 1024;

#[derive(Clone, Debug, Default)]
struct Node {
    name: String,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn one(&self, name: &str) -> Result<Option<&Node>, Error> {
        let mut found = self.children.iter().filter(|child| child.name == name);
        let first = found.next();
        if found.next().is_some() {
            return Err(Error::invalid("Duplicate XML element"));
        }
        Ok(first)
    }

    fn required(&self, name: &str) -> Result<&Node, Error> {
        self.one(name)?
            .ok_or_else(|| Error::invalid("Missing required XML element"))
    }

    fn value(&self, name: &str) -> Result<Option<&str>, Error> {
        Ok(self.one(name)?.map(|node| node.text.as_str()))
    }

    fn required_value(&self, name: &str) -> Result<&str, Error> {
        Ok(self.required(name)?.text.as_str())
    }

    fn only(&self, allowed: &[&str]) -> Result<(), Error> {
        if self
            .children
            .iter()
            .any(|child| !allowed.contains(&child.name.as_str()))
        {
            return Err(Error::invalid("Unsupported XML element"));
        }
        Ok(())
    }
}

fn parse_xml(bytes: &[u8], root: &str) -> Result<Node, Error> {
    if bytes.len() > MAX_XML {
        return Err(Error::invalid("XML request is too large"));
    }
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<Node> = Vec::new();
    let mut complete = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                let name = String::from_utf8(start.name().as_ref().as_bytes().to_vec())
                    .map_err(|_| Error::invalid("Invalid XML name"))?;
                if name.contains(':') || stack.len() > 12 {
                    return Err(Error::invalid("Unsupported XML namespace or depth"));
                }
                if stack.is_empty() {
                    let mut namespace = None;
                    for attr in start.attributes() {
                        let attr = attr.map_err(|_| Error::invalid("Invalid XML attribute"))?;
                        if attr.key.as_ref() != "xmlns" {
                            return Err(Error::invalid("Unsupported XML attribute"));
                        }
                        namespace = Some(
                            attr.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                                .map_err(|_| Error::invalid("Invalid XML namespace"))?
                                .into_owned(),
                        );
                    }
                    if namespace.as_deref() != Some(XMLNS) {
                        return Err(Error::invalid("Invalid XML namespace"));
                    }
                } else if start.attributes().next().is_some() {
                    return Err(Error::invalid("Unsupported XML attribute"));
                }
                stack.push(Node {
                    name,
                    ..Node::default()
                });
            }
            Ok(Event::Empty(start)) => {
                let name = String::from_utf8(start.name().as_ref().as_bytes().to_vec())
                    .map_err(|_| Error::invalid("Invalid XML name"))?;
                if start.attributes().next().is_some() || stack.is_empty() {
                    return Err(Error::invalid("Unsupported empty XML element"));
                }
                stack.last_mut().unwrap().children.push(Node {
                    name,
                    ..Node::default()
                });
            }
            Ok(Event::Text(text)) => {
                let text = quick_xml::escape::unescape(text.as_ref())
                    .map_err(|_| Error::invalid("Invalid XML text"))?;
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&text);
                } else if !text.trim().is_empty() {
                    return Err(Error::invalid("Text outside XML document"));
                }
            }
            Ok(Event::End(end)) => {
                let node = stack
                    .pop()
                    .ok_or_else(|| Error::invalid("Unexpected XML close"))?;
                if node.name != end.name().as_ref() {
                    return Err(Error::invalid("Mismatched XML close"));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(node);
                } else if complete.replace(node).is_some() {
                    return Err(Error::invalid("Multiple XML roots"));
                }
            }
            Ok(Event::GeneralRef(reference)) => {
                let encoded = format!("&{};", reference.as_ref());
                let value = quick_xml::escape::unescape(&encoded)
                    .map_err(|_| Error::invalid("Invalid XML reference"))?;
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(&value);
                } else {
                    return Err(Error::invalid("Reference outside XML document"));
                }
            }
            Ok(Event::Eof) => break,
            Ok(Event::Decl(_)) => {}
            Ok(Event::DocType(_))
            | Ok(Event::PI(_))
            | Ok(Event::CData(_))
            | Ok(Event::Comment(_)) => {
                return Err(Error::invalid("Unsupported XML construct"));
            }
            Err(_) => return Err(Error::invalid("Malformed XML")),
        }
    }
    if !stack.is_empty() {
        return Err(Error::invalid("Unclosed XML element"));
    }
    let node = complete.ok_or_else(|| Error::invalid("Empty XML request"))?;
    if node.name != root {
        return Err(Error::invalid("Unexpected XML root"));
    }
    Ok(node)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
struct RecordKey {
    name: String,
    record_type: String,
    identifier: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Record {
    key: RecordKey,
    ttl: u32,
    values: Vec<String>,
    failover: Option<String>,
    health_check_id: Option<String>,
    alias: Option<AliasTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct AliasTarget {
    dns_name: String,
    hosted_zone_id: String,
    evaluate_target_health: bool,
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct HealthCheck {
    id: String,
    caller_reference: String,
    routing_control_arn: String,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[cfg_attr(test, derive(Clone))]
struct Zone {
    id: String,
    name: String,
    caller_reference: String,
    comment: String,
    records: BTreeMap<RecordKey, Record>,
    tags: BTreeMap<String, String>,
}

struct Change {
    sequence: u64,
    id: String,
    submitted_at: String,
}

enum ChangeStatus {
    Pending,
    InSync,
}

#[derive(Default)]
struct Account {
    next_zone: u64,
    next_change: u64,
    zones: BTreeMap<String, Zone>,
    caller_refs: BTreeMap<String, String>,
    changes: BTreeMap<String, Change>,
    next_health_check: u64,
    health_checks: BTreeMap<String, HealthCheck>,
}

/// Resolves only registered local AWS endpoint targets, scoped by owning account.
pub type AliasTargetResolver =
    Arc<dyn Fn(&str, &str, &str) -> Option<Vec<std::net::IpAddr>> + Send + Sync>;

pub type RoutingControlResolver = Arc<dyn Fn(&str) -> Option<bool> + Send + Sync>;

#[derive(Clone)]
pub struct Route53Service {
    accounts: Arc<Mutex<BTreeMap<String, Account>>>,
    routing_control: Arc<Mutex<Option<RoutingControlResolver>>>,
    alias_target: Arc<Mutex<Option<AliasTargetResolver>>>,
    mutation_gate: Arc<Mutex<()>>,
    persistence: Option<Arc<persistence::Persistence>>,
    registry: Option<Weak<ServiceRegistry>>,
}

impl Default for Route53Service {
    fn default() -> Self {
        Self {
            accounts: Arc::new(Mutex::new(BTreeMap::new())),
            routing_control: Arc::new(Mutex::new(None)),
            alias_target: Arc::new(Mutex::new(None)),
            mutation_gate: Arc::new(Mutex::new(())),
            persistence: None,
            registry: None,
        }
    }
}

impl Route53Service {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_alias_target_resolver(&self, resolver: AliasTargetResolver) {
        *self.alias_target.lock().expect("alias-target lock") = Some(resolver);
    }

    fn record_values(&self, account: &str, record: &Record) -> Vec<String> {
        let Some(alias) = &record.alias else {
            return record.values.clone();
        };
        let resolver = self
            .alias_target
            .lock()
            .ok()
            .and_then(|resolver| resolver.clone());
        resolver
            .and_then(|resolver| resolver(account, &alias.dns_name, &alias.hosted_zone_id))
            .unwrap_or_default()
            .into_iter()
            .filter(|address| {
                matches!(
                    (record.key.record_type.as_str(), address),
                    ("A", std::net::IpAddr::V4(_)) | ("AAAA", std::net::IpAddr::V6(_))
                )
            })
            .map(|address| address.to_string())
            .collect()
    }

    /// Attach an ARC routing-control state reader. Unknown controls fail closed.
    pub fn set_routing_control_resolver(&self, resolver: RoutingControlResolver) {
        *self.routing_control.lock().expect("routing-control lock") = Some(resolver);
    }

    fn healthy(&self, account: &Account, record: &Record) -> bool {
        let Some(id) = &record.health_check_id else {
            return true;
        };
        let Some(check) = account.health_checks.get(id) else {
            return false;
        };
        self.check_healthy(check)
    }

    fn check_healthy(&self, check: &HealthCheck) -> bool {
        self.routing_control
            .lock()
            .ok()
            .and_then(|reader| {
                reader
                    .as_ref()
                    .and_then(|reader| reader(&check.routing_control_arn))
            })
            .unwrap_or(false)
    }

    fn selected<'a>(
        &self,
        account: &Account,
        records: impl Iterator<Item = &'a Record>,
    ) -> Option<Record> {
        let records: Vec<_> = records.collect();
        if records.iter().any(|r| r.failover.is_some()) {
            let primary = records
                .iter()
                .find(|r| r.failover.as_deref() == Some("PRIMARY"));
            let secondary = records
                .iter()
                .find(|r| r.failover.as_deref() == Some("SECONDARY"));
            return primary
                .filter(|r| self.healthy(account, r))
                .or_else(|| secondary.filter(|r| self.healthy(account, r)))
                .or(primary)
                .map(|record| (*record).clone());
        }
        records.first().map(|r| (*r).clone())
    }

    /// Resolve a single authoritative A record for an in-process origin consumer.
    pub fn origin_ipv4(&self, account: &str, hostname: &str) -> Option<std::net::Ipv4Addr> {
        let name = canonical_name(hostname).ok()?;
        let (records, _) = dns::select_records(self, account, &name)?;
        let record = records
            .iter()
            .find(|record| record.key.record_type == "A")?;
        let values = self.record_values(account, record);
        let [address] = values.as_slice() else {
            return None;
        };
        address.parse().ok()
    }

    #[cfg(test)]
    fn resolve_records(&self, account_id: &str, name: &str, record_type: &str) -> Vec<String> {
        let Ok(name) = canonical_name(name) else {
            return Vec::new();
        };
        let Ok(accounts) = self.accounts.lock() else {
            return Vec::new();
        };
        let Some(account) = accounts.get(account_id) else {
            return Vec::new();
        };
        let records = account
            .zones
            .values()
            .filter(|zone| name == zone.name || name.ends_with(&format!(".{}", zone.name)))
            .flat_map(|zone| {
                zone.records.values().filter(|record| {
                    record.key.name == name && record.key.record_type == record_type
                })
            });
        let record = self.selected(account, records);
        drop(accounts);
        record
            .map(|record| self.record_values(account_id, &record))
            .unwrap_or_default()
    }

    fn dispatch(&self, request: &ServiceRequest) -> Result<Output, Error> {
        let path = request.uri.path();
        let segments: Vec<_> = path.trim_matches('/').split('/').collect();
        if segments.first() != Some(&"2013-04-01") {
            return Err(Error::new(
                "InvalidInput",
                400,
                "Unsupported Route 53 operation",
            ));
        }
        let account_id = request.account_id.as_str();
        match (request.method.as_str(), segments.as_slice()) {
            ("POST", ["2013-04-01", "hostedzone"]) => self.create_zone(account_id, &request.body),
            ("GET", ["2013-04-01", "hostedzone"]) => {
                self.list_zones(account_id, request.uri.query())
            }
            ("GET", ["2013-04-01", "hostedzone", id]) => self.get_zone(account_id, id),
            ("DELETE", ["2013-04-01", "hostedzone", id]) => self.delete_zone(account_id, id),
            ("POST", ["2013-04-01", "hostedzone", id, "rrset"]) => {
                self.change_records(account_id, id, &request.body)
            }
            ("GET", ["2013-04-01", "hostedzone", id, "rrset"]) => {
                self.list_records(account_id, id, request.uri.query())
            }
            ("GET", ["2013-04-01", "tags", kind, id]) => self.list_tags(request, kind, id),
            ("POST", ["2013-04-01", "tags", kind, id]) => self.change_tags(request, kind, id),
            ("GET", ["2013-04-01", "change", id]) => self.get_change(account_id, id),
            ("POST", ["2013-04-01", "healthcheck"]) => {
                self.create_health_check(account_id, &request.body)
            }
            ("GET", ["2013-04-01", "healthcheck"]) => {
                self.list_health_checks(account_id, request.uri.query())
            }
            ("GET", ["2013-04-01", "healthcheck", id, "status"]) => {
                self.health_check_status(account_id, id)
            }
            ("GET", ["2013-04-01", "healthcheck", id]) => self.get_health_check(account_id, id),
            ("DELETE", ["2013-04-01", "healthcheck", id]) => {
                self.delete_health_check(account_id, id)
            }
            _ => Err(Error::new(
                "InvalidInput",
                400,
                "Unsupported Route 53 operation",
            )),
        }
    }

    fn create_health_check(&self, account_id: &str, body: &[u8]) -> Result<Output, Error> {
        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let root = parse_xml(body, "CreateHealthCheckRequest")?;
        root.only(&["CallerReference", "HealthCheckConfig"])?;
        let caller = root.required_value("CallerReference")?;
        if caller.is_empty() || caller.len() > 64 {
            return Err(Error::invalid("Invalid CallerReference"));
        }
        let config = root.required("HealthCheckConfig")?;
        config.only(&["Type", "RoutingControlArn"])?;
        if config.required_value("Type")? != "RECOVERY_CONTROL" {
            return Err(Error::invalid(
                "Only RECOVERY_CONTROL health checks are supported",
            ));
        }
        let arn = config.required_value("RoutingControlArn")?;
        let parts: Vec<_> = arn.splitn(6, ':').collect();
        if parts.len() != 6
            || parts[0] != "arn"
            || parts[1] != "aws"
            || parts[2] != "route53-recovery-control"
            || !parts[3].is_empty()
            || parts[4] != account_id
            || !parts[5].starts_with("controlpanel/")
            || !parts[5].contains("/routingcontrol/")
            || arn.len() > 255
        {
            return Err(Error::invalid("Invalid RoutingControlArn"));
        }
        let exists = self
            .routing_control
            .lock()
            .map_err(|_| Error::internal())?
            .as_ref()
            .is_some_and(|resolve| resolve(arn).is_some());
        if !exists {
            return Err(Error::invalid(
                "RoutingControlArn does not identify an ARC routing control",
            ));
        }
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.entry(account_id.to_owned()).or_default();
        if account
            .health_checks
            .values()
            .any(|check| check.caller_reference == caller)
        {
            return Err(Error::new(
                "HealthCheckAlreadyExists",
                409,
                "CallerReference already exists",
            ));
        }
        let next = account
            .next_health_check
            .checked_add(1)
            .ok_or_else(Error::internal)?;
        let id = format!("{:08x}-0000-4000-8000-{:012x}", next, next);
        let check = HealthCheck {
            id: id.clone(),
            caller_reference: caller.to_owned(),
            routing_control_arn: arn.to_owned(),
            tags: BTreeMap::new(),
        };
        let xml = format!("<HealthCheck>{}</HealthCheck>", health_check_fields(&check));
        drop(accounts);
        if let Some(store) = &self.persistence {
            persistence::create(&store.database, account_id, next, &check)?;
        }
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.entry(account_id.to_owned()).or_default();
        account.next_health_check = next;
        account.health_checks.insert(id.clone(), check);
        Ok(Output::new(201, "CreateHealthCheckResponse", xml)
            .header("Location", format!("{ROOT}/healthcheck/{id}")))
    }

    fn list_health_checks(&self, account_id: &str, query: Option<&str>) -> Result<Output, Error> {
        let params = query_params(query)?;
        if params
            .keys()
            .any(|key| !matches!(key.as_str(), "marker" | "maxitems"))
        {
            return Err(Error::invalid("Unsupported ListHealthChecks filter"));
        }
        let max_items = params
            .get("maxitems")
            .map_or(Some(DEFAULT_HEALTH_CHECK_PAGE_SIZE), |value| {
                value.parse::<usize>().ok().filter(|value| *value > 0)
            })
            .ok_or_else(|| Error::invalid("Invalid MaxItems"))?;
        let limit = max_items.min(MAX_HEALTH_CHECK_PAGE_SIZE);
        let marker = params.get("marker").map(String::as_str);
        if marker.is_some_and(|value| value.len() > MAX_HEALTH_CHECK_MARKER_BYTES) {
            return Err(Error::invalid("Invalid Marker"));
        }
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let mut checks = accounts.get(account_id).into_iter().flat_map(|account| {
            account
                .health_checks
                .range::<str, _>((
                    marker.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Included),
                    std::ops::Bound::Unbounded,
                ))
                .map(|(_, check)| check)
        });
        let listed = checks
            .by_ref()
            .take(limit)
            .map(|check| format!("<HealthCheck>{}</HealthCheck>", health_check_fields(check)))
            .collect::<String>();
        let next = checks.next().map(|check| check.id.as_str());
        let mut xml = format!(
            "<HealthChecks>{listed}</HealthChecks><IsTruncated>{}</IsTruncated>",
            next.is_some()
        );
        if let Some(marker) = marker {
            xml.push_str(&format!("<Marker>{}</Marker>", escape(marker)));
        }
        xml.push_str(&format!("<MaxItems>{max_items}</MaxItems>"));
        if let Some(next) = next {
            xml.push_str(&format!("<NextMarker>{}</NextMarker>", escape(next)));
        }
        Ok(Output::new(200, "ListHealthChecksResponse", xml))
    }

    fn health_check_status(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts
            .get(account_id)
            .ok_or_else(Error::no_health_check)?;
        let check = account
            .health_checks
            .get(id)
            .ok_or_else(Error::no_health_check)?;
        let healthy = self.check_healthy(check);
        let status = if healthy {
            "Success: routing control is ON"
        } else {
            "Failure: routing control is OFF or unavailable"
        };
        let checked = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| Error::internal())?;
        Ok(Output::new(200, "GetHealthCheckStatusResponse", format!("<HealthCheckObservations><HealthCheckObservation><StatusReport><Status>{status}</Status><CheckedTime>{checked}</CheckedTime></StatusReport></HealthCheckObservation></HealthCheckObservations>")))
    }

    fn get_health_check(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let check = accounts
            .get(account_id)
            .and_then(|a| a.health_checks.get(id))
            .ok_or_else(Error::no_health_check)?;
        Ok(Output::new(
            200,
            "GetHealthCheckResponse",
            format!("<HealthCheck>{}</HealthCheck>", health_check_fields(check)),
        ))
    }

    fn delete_health_check(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts
            .get_mut(account_id)
            .ok_or_else(Error::no_health_check)?;
        if !account.health_checks.contains_key(id) {
            return Err(Error::no_health_check());
        }
        if account
            .zones
            .values()
            .flat_map(|zone| zone.records.values())
            .any(|record| record.health_check_id.as_deref() == Some(id))
        {
            return Err(Error::new(
                "HealthCheckInUse",
                400,
                "Health check is referenced by a record",
            ));
        }
        drop(accounts);
        if let Some(store) = &self.persistence {
            persistence::delete(&store.database, account_id, id)?;
        }
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        accounts
            .entry(account_id.to_owned())
            .or_default()
            .health_checks
            .remove(id);
        Ok(Output::new(200, "DeleteHealthCheckResponse", String::new()))
    }

    fn create_zone(&self, account_id: &str, body: &[u8]) -> Result<Output, Error> {
        let root = parse_xml(body, "CreateHostedZoneRequest")?;
        root.only(&[
            "Name",
            "CallerReference",
            "HostedZoneConfig",
            "DelegationSetId",
            "VPC",
        ])?;
        if root.one("DelegationSetId")?.is_some() || root.one("VPC")?.is_some() {
            return Err(Error::invalid(
                "Delegation sets and private zones are not supported",
            ));
        }
        let name = canonical_name(root.required_value("Name")?)?;
        let caller = root.required_value("CallerReference")?;
        if caller.is_empty() || caller.len() > 128 {
            return Err(Error::invalid("Invalid CallerReference"));
        }
        let mut comment = String::new();
        if let Some(config) = root.one("HostedZoneConfig")? {
            config.only(&["Comment", "PrivateZone"])?;
            if config.value("PrivateZone")? == Some("true") {
                return Err(Error::invalid("Private hosted zones are not supported"));
            }
            comment = config.value("Comment")?.unwrap_or("").to_owned();
        }
        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.get(account_id);
        if account.is_some_and(|account| account.caller_refs.contains_key(caller)) {
            return Err(Error::new(
                "HostedZoneAlreadyExists",
                409,
                "CallerReference already exists",
            ));
        }
        let sequence = account
            .map_or(0, |account| account.next_zone)
            .checked_add(1)
            .ok_or_else(Error::internal)?;
        let id = format!("Z{sequence:013X}");
        let change = new_change(account.map_or(0, |account| account.next_change))?;
        let zone = Zone {
            id: id.clone(),
            name: name.clone(),
            caller_reference: caller.to_owned(),
            comment,
            records: default_records(&name),
            tags: BTreeMap::new(),
        };
        let xml = format!(
            "<HostedZone>{}</HostedZone><ChangeInfo>{}</ChangeInfo>{}",
            zone_fields(&zone),
            change_fields(&change.id, &change.submitted_at, ChangeStatus::Pending),
            delegation_set(&zone)
        );
        drop(accounts);
        self.persist_zone_change(
            account_id,
            sequence,
            &change,
            persistence::HostedZoneWrite::Create(&zone),
        )?;
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.entry(account_id.to_owned()).or_default();
        account.next_zone = sequence;
        self.publish_zone_change(account, change);
        account.caller_refs.insert(caller.to_owned(), id.clone());
        account.zones.insert(id.clone(), zone);
        Ok(Output::new(201, "CreateHostedZoneResponse", xml)
            .header("Location", format!("{ROOT}/hostedzone/{id}")))
    }

    fn get_zone(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let zone = find_zone(&accounts, account_id, id)?;
        let xml = format!(
            "<HostedZone>{}</HostedZone>{}",
            zone_fields(zone),
            delegation_set(zone)
        );
        Ok(Output::new(200, "GetHostedZoneResponse", xml))
    }

    fn list_zones(&self, account_id: &str, query: Option<&str>) -> Result<Output, Error> {
        let params = query_params(query)?;
        if params
            .keys()
            .any(|key| key != "marker" && key != "maxitems")
        {
            return Err(Error::invalid("Unsupported ListHostedZones filter"));
        }
        let max = parse_max(params.get("maxitems"), 100)?;
        let marker = params.get("marker").map(String::as_str);
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let zones = accounts.get(account_id).map(|a| &a.zones);
        let all: Vec<_> = zones
            .into_iter()
            .flat_map(|z| z.values())
            .filter(|zone| marker.is_none_or(|marker| zone.id.as_str() >= marker))
            .collect();
        let next = all.get(max).map(|zone| zone.id.as_str());
        let listed = all
            .iter()
            .take(max)
            .map(|zone| format!("<HostedZone>{}</HostedZone>", zone_fields(zone)))
            .collect::<String>();
        let mut xml = format!(
            "<HostedZones>{listed}</HostedZones><IsTruncated>{}</IsTruncated>",
            next.is_some()
        );
        if let Some(marker) = marker {
            xml.push_str(&format!("<Marker>{}</Marker>", escape(marker)));
        }
        if let Some(next) = next {
            xml.push_str(&format!("<NextMarker>{}</NextMarker>", escape(next)));
        }
        xml.push_str(&format!("<MaxItems>{max}</MaxItems>"));
        Ok(Output::new(200, "ListHostedZonesResponse", xml))
    }

    fn delete_zone(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.get(account_id).ok_or_else(Error::no_zone)?;
        let id = zone_id(id);
        let zone = account.zones.get(id).ok_or_else(Error::no_zone)?;
        if zone.records.len() > 2 {
            return Err(Error::new(
                "HostedZoneNotEmpty",
                400,
                "Hosted zone contains non-default records",
            ));
        }
        let caller = zone.caller_reference.clone();
        let sequence = account.next_zone;
        let change = new_change(account.next_change)?;
        drop(accounts);
        self.persist_zone_change(
            account_id,
            sequence,
            &change,
            persistence::HostedZoneWrite::Delete(id),
        )?;
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.get_mut(account_id).ok_or_else(Error::no_zone)?;
        account.zones.remove(id);
        account.caller_refs.remove(&caller);
        let response = change_fields(&change.id, &change.submitted_at, ChangeStatus::Pending);
        self.publish_zone_change(account, change);
        Ok(Output::new(
            200,
            "DeleteHostedZoneResponse",
            format!("<ChangeInfo>{response}</ChangeInfo>"),
        ))
    }

    fn change_records(&self, account_id: &str, id: &str, body: &[u8]) -> Result<Output, Error> {
        let root = parse_xml(body, "ChangeResourceRecordSetsRequest")?;
        root.only(&["ChangeBatch"])?;
        let batch = root.required("ChangeBatch")?;
        batch.only(&["Comment", "Changes"])?;
        let changes = batch.required("Changes")?;
        if changes.children.is_empty() || changes.children.len() > 1000 {
            return Err(Error::change("Change batch must contain 1 to 1000 changes"));
        }
        if changes.children.iter().any(|child| child.name != "Change") {
            return Err(Error::change("Unsupported change element"));
        }

        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.get(account_id).ok_or_else(Error::no_zone)?;
        let id = zone_id(id);
        let zone = account.zones.get(id).ok_or_else(Error::no_zone)?;
        let mut candidate = zone.records.clone();
        let mut seen = BTreeSet::new();
        for item in &changes.children {
            item.only(&["Action", "ResourceRecordSet"])?;
            let action = item.required_value("Action")?;
            let record = parse_record(item.required("ResourceRecordSet")?, &zone.name)?;
            if action != "DELETE" {
                if let Some(alias) = &record.alias {
                    let resolver = self
                        .alias_target
                        .lock()
                        .map_err(|_| Error::internal())?
                        .clone();
                    if resolver
                        .and_then(|resolve| {
                            resolve(account_id, &alias.dns_name, &alias.hosted_zone_id)
                        })
                        .is_none()
                    {
                        return Err(Error::change("Alias target and hosted zone must identify a registered regional API Gateway domain in this account"));
                    }
                }
            }
            if !seen.insert(record.key.clone()) {
                return Err(Error::change(
                    "Repeated record identity in one change batch",
                ));
            }
            if record.key.name == zone.name
                && (record.key.record_type == "NS" || record.key.record_type == "SOA")
            {
                return Err(Error::change("Default apex records cannot be changed"));
            }
            match action {
                "CREATE" => {
                    if candidate.contains_key(&record.key) {
                        return Err(Error::change("Record already exists"));
                    }
                    candidate.insert(record.key.clone(), record);
                }
                "UPSERT" => {
                    candidate.insert(record.key.clone(), record);
                }
                "DELETE" => {
                    if candidate.get(&record.key) != Some(&record) {
                        return Err(Error::change("Record does not match existing record"));
                    }
                    candidate.remove(&record.key);
                }
                _ => return Err(Error::change("Unsupported change action")),
            }
        }
        validate_cname_conflicts(&candidate, &zone.name)?;
        validate_failover(&candidate, &account.health_checks)?;
        let sequence = account.next_zone;
        let change = new_change(account.next_change)?;
        drop(accounts);
        self.persist_zone_change(
            account_id,
            sequence,
            &change,
            persistence::HostedZoneWrite::Records {
                zone_id: id,
                seen: &seen,
                candidate: &candidate,
            },
        )?;
        let mut accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let account = accounts.get_mut(account_id).ok_or_else(Error::no_zone)?;
        account
            .zones
            .get_mut(id)
            .ok_or_else(Error::no_zone)?
            .records = candidate;
        let response = change_fields(&change.id, &change.submitted_at, ChangeStatus::Pending);
        self.publish_zone_change(account, change);
        Ok(Output::new(
            200,
            "ChangeResourceRecordSetsResponse",
            format!("<ChangeInfo>{response}</ChangeInfo>"),
        ))
    }

    fn list_records(
        &self,
        account_id: &str,
        id: &str,
        query: Option<&str>,
    ) -> Result<Output, Error> {
        let params = query_params(query)?;
        if params
            .keys()
            .any(|key| key != "name" && key != "type" && key != "maxitems")
        {
            return Err(Error::invalid("Unsupported ListResourceRecordSets cursor"));
        }
        let max = parse_max(params.get("maxitems"), 300)?;
        let start_name = params
            .get("name")
            .map(|name| canonical_name(name))
            .transpose()?;
        let start_type = params.get("type");
        let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
        let zone = find_zone(&accounts, account_id, id)?;
        let mut records: Vec<_> = zone.records.values().collect();
        records.sort_by_key(|record| {
            (
                reverse_labels(&record.key.name),
                record.key.record_type.clone(),
                record.key.identifier.clone(),
            )
        });
        if let Some(name) = &start_name {
            let start = reverse_labels(name);
            records.retain(|record| {
                let current = reverse_labels(&record.key.name);
                current > start
                    || (current == start
                        && start_type
                            .is_none_or(|record_type| record.key.record_type >= *record_type))
            });
        }
        let next = records.get(max);
        let listed = records
            .iter()
            .take(max)
            .map(|record| record_fields(record))
            .collect::<String>();
        let mut xml = format!(
            "<ResourceRecordSets>{listed}</ResourceRecordSets><IsTruncated>{}</IsTruncated>",
            next.is_some()
        );
        if let Some(next) = next {
            xml.push_str(&format!(
                "<NextRecordName>{}</NextRecordName><NextRecordType>{}</NextRecordType>",
                escape(&next.key.name),
                next.key.record_type
            ));
        }
        xml.push_str(&format!("<MaxItems>{max}</MaxItems>"));
        Ok(Output::new(200, "ListResourceRecordSetsResponse", xml))
    }

    fn get_change(&self, account_id: &str, id: &str) -> Result<Output, Error> {
        let id = id.strip_prefix("/change/").unwrap_or(id);
        let _commit = self.mutation_gate.lock().map_err(|_| Error::internal())?;
        let submitted_at = if let Some(store) = &self.persistence {
            persistence::zone_change(store, account_id, id)?
        } else {
            let accounts = self.accounts.lock().map_err(|_| Error::internal())?;
            accounts
                .get(account_id)
                .and_then(|account| account.changes.get(id))
                .map(|change| change.submitted_at.clone())
        }
        .ok_or_else(Error::no_change)?;
        Ok(Output::new(
            200,
            "GetChangeResponse",
            format!(
                "<ChangeInfo>{}</ChangeInfo>",
                change_fields(id, &submitted_at, ChangeStatus::InSync)
            ),
        ))
    }

    fn persist_zone_change(
        &self,
        account_id: &str,
        zone_sequence: u64,
        change: &Change,
        write: persistence::HostedZoneWrite<'_>,
    ) -> Result<(), Error> {
        if let Some(store) = &self.persistence {
            persistence::commit_hosted_zone(store, account_id, zone_sequence, change, write)?;
        }
        Ok(())
    }

    fn publish_zone_change(&self, account: &mut Account, change: Change) {
        account.next_change = change.sequence;
        if self.persistence.is_none() {
            account.changes.insert(change.id.clone(), change);
        }
    }
}

#[async_trait]
impl NativeHandler for Route53Service {
    async fn has_global_resources(&self, account: &str) -> Result<bool, &'static str> {
        let accounts = self
            .accounts
            .lock()
            .map_err(|_| "Route53 inventory unavailable")?;
        Ok(accounts
            .get(account)
            .is_some_and(|state| !state.zones.is_empty() || !state.health_checks.is_empty()))
    }

    async fn handle(&self, request: ServiceRequest) -> Response {
        let service = self.clone();
        let request_id = request.request_id.clone();
        tokio::task::spawn_blocking(move || match service.dispatch(&request) {
            Ok(output) => output.into_response(&request.request_id),
            Err(error) => error.into_response(&request.request_id),
        })
        .await
        .unwrap_or_else(|_| Error::internal().into_response(&request_id))
    }
}

pub fn register(registry: &Arc<ServiceRegistry>) -> Arc<Route53Service> {
    register_service(registry, Route53Service::new())
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
) -> Result<Arc<Route53Service>, String> {
    let cipher = StateCipher::from_env().map_err(|error| error.to_string())?;
    register_with_cipher(registry, database, cipher)
}

fn register_with_cipher(
    registry: &Arc<ServiceRegistry>,
    database: Arc<StateDb>,
    cipher: StateCipher,
) -> Result<Arc<Route53Service>, String> {
    let store = Arc::new(persistence::Persistence::new(database, cipher));
    let accounts = persistence::restore(&store)?;
    Ok(register_service(
        registry,
        Route53Service {
            accounts: Arc::new(Mutex::new(accounts)),
            persistence: Some(store),
            ..Route53Service::default()
        },
    ))
}

fn register_service(
    registry: &Arc<ServiceRegistry>,
    mut service: Route53Service,
) -> Arc<Route53Service> {
    service.registry = Some(Arc::downgrade(registry));
    let service = Arc::new(service);
    registry.register_native(
        ServiceName::new("route53"),
        ServiceMetadata::new(AwsProtocol::RestXml, None),
        service.clone(),
    );
    service
}

fn find_zone<'a>(
    accounts: &'a BTreeMap<String, Account>,
    account: &str,
    id: &str,
) -> Result<&'a Zone, Error> {
    accounts
        .get(account)
        .and_then(|a| a.zones.get(zone_id(id)))
        .ok_or_else(Error::no_zone)
}

fn zone_id(id: &str) -> &str {
    id.strip_prefix("/hostedzone/").unwrap_or(id)
}

fn new_change(previous: u64) -> Result<Change, Error> {
    let sequence = previous.checked_add(1).ok_or_else(Error::internal)?;
    let id = format!("C{sequence:013X}");
    let submitted_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into());
    Ok(Change {
        sequence,
        id,
        submitted_at,
    })
}

fn default_records(name: &str) -> BTreeMap<RecordKey, Record> {
    let mut records = BTreeMap::new();
    let ns = Record {
        key: RecordKey {
            name: name.to_owned(),
            record_type: "NS".into(),
            identifier: None,
        },
        ttl: 172800,
        failover: None,
        health_check_id: None,
        alias: None,
        values: vec![
            "ns-1.awsdns-local.test.".into(),
            "ns-2.awsdns-local.test.".into(),
            "ns-3.awsdns-local.test.".into(),
            "ns-4.awsdns-local.test.".into(),
        ],
    };
    let soa = Record {
        key: RecordKey {
            name: name.to_owned(),
            record_type: "SOA".into(),
            identifier: None,
        },
        ttl: 900,
        failover: None,
        health_check_id: None,
        alias: None,
        values: vec![
            "ns-1.awsdns-local.test. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400".into(),
        ],
    };
    records.insert(ns.key.clone(), ns);
    records.insert(soa.key.clone(), soa);
    records
}

fn canonical_name(raw: &str) -> Result<String, Error> {
    let lower = raw.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 253
        || lower.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    {
        return Err(Error::new("InvalidDomainName", 400, "Invalid DNS name"));
    }
    Ok(format!("{lower}."))
}

fn parse_record(node: &Node, zone: &str) -> Result<Record, Error> {
    node.only(&[
        "Name",
        "Type",
        "TTL",
        "ResourceRecords",
        "AliasTarget",
        "SetIdentifier",
        "Weight",
        "Region",
        "GeoLocation",
        "Failover",
        "MultiValueAnswer",
        "HealthCheckId",
        "CidrRoutingConfig",
    ])?;
    if node.children.iter().any(|child| {
        ![
            "Name",
            "Type",
            "TTL",
            "ResourceRecords",
            "SetIdentifier",
            "Failover",
            "HealthCheckId",
            "AliasTarget",
        ]
        .contains(&child.name.as_str())
    }) {
        return Err(Error::change("Unsupported routing policy"));
    }
    let name = canonical_name(node.required_value("Name")?)?;
    if name != zone && !name.ends_with(&format!(".{zone}")) {
        return Err(Error::change("Record name is outside hosted zone"));
    }
    let record_type = node.required_value("Type")?;
    if !["A", "AAAA", "CNAME", "TXT"].contains(&record_type) {
        return Err(Error::change("Unsupported record type"));
    }
    if record_type == "CNAME" && name == zone {
        return Err(Error::change("CNAME is not allowed at zone apex"));
    }
    let identifier = node.value("SetIdentifier")?.map(str::to_owned);
    let failover = node.value("Failover")?.map(str::to_owned);
    let health_check_id = node.value("HealthCheckId")?.map(str::to_owned);
    if let Some(ref failover) = failover {
        if !matches!(failover.as_str(), "PRIMARY" | "SECONDARY")
            || identifier
                .as_ref()
                .is_none_or(|id| id.is_empty() || id.len() > 128)
        {
            return Err(Error::change("Invalid failover record identity"));
        }
    } else if identifier.is_some() || health_check_id.is_some() {
        return Err(Error::change(
            "SetIdentifier and HealthCheckId require Failover",
        ));
    }
    if health_check_id.as_ref().is_some_and(|id| id.is_empty()) {
        return Err(Error::change("Invalid HealthCheckId"));
    }
    if let Some(alias) = node
        .children
        .iter()
        .find(|child| child.name == "AliasTarget")
    {
        alias.only(&["DNSName", "HostedZoneId", "EvaluateTargetHealth"])?;
        if !matches!(record_type, "A" | "AAAA")
            || node
                .children
                .iter()
                .any(|child| matches!(child.name.as_str(), "TTL" | "ResourceRecords"))
        {
            return Err(Error::change(
                "AliasTarget requires A/AAAA and excludes TTL/ResourceRecords",
            ));
        }
        let target = AliasTarget {
            dns_name: canonical_name(alias.required_value("DNSName")?)?,
            hosted_zone_id: alias
                .required_value("HostedZoneId")?
                .trim_start_matches("/hostedzone/")
                .to_owned(),
            evaluate_target_health: match alias.required_value("EvaluateTargetHealth")? {
                "true" => true,
                "false" => false,
                _ => return Err(Error::change("Invalid EvaluateTargetHealth")),
            },
        };
        if target.hosted_zone_id.is_empty() {
            return Err(Error::change("Alias HostedZoneId is required"));
        }
        return Ok(Record {
            key: RecordKey {
                name,
                record_type: record_type.to_owned(),
                identifier,
            },
            ttl: 60,
            values: Vec::new(),
            failover,
            health_check_id,
            alias: Some(target),
        });
    }
    let ttl = node
        .required_value("TTL")?
        .parse::<u32>()
        .map_err(|_| Error::change("Invalid TTL"))?;
    let values_node = node.required("ResourceRecords")?;
    if values_node.children.is_empty() || values_node.children.len() > 1000 {
        return Err(Error::change("Invalid number of record values"));
    }
    let mut values = Vec::new();
    for value in &values_node.children {
        if value.name != "ResourceRecord" {
            return Err(Error::change("Invalid ResourceRecord"));
        }
        value.only(&["Value"])?;
        let text = value.required_value("Value")?;
        match record_type {
            "A" => {
                Ipv4Addr::from_str(text).map_err(|_| Error::change("Invalid IPv4 address"))?;
            }
            "AAAA" => {
                Ipv6Addr::from_str(text).map_err(|_| Error::change("Invalid IPv6 address"))?;
            }
            "CNAME" => {
                canonical_name(text)?;
            }
            "TXT" => {
                if text.len() < 2
                    || !text.starts_with('"')
                    || !text.ends_with('"')
                    || text.len() > 257
                {
                    return Err(Error::change(
                        "TXT value must be a quoted string of at most 255 bytes",
                    ));
                }
            }
            _ => unreachable!(),
        }
        values.push(text.to_owned());
    }
    Ok(Record {
        key: RecordKey {
            name,
            record_type: record_type.to_owned(),
            identifier,
        },
        ttl,
        values,
        failover,
        health_check_id,
        alias: None,
    })
}

fn validate_failover(
    records: &BTreeMap<RecordKey, Record>,
    checks: &BTreeMap<String, HealthCheck>,
) -> Result<(), Error> {
    let mut groups: BTreeMap<(&str, &str), Vec<&Record>> = BTreeMap::new();
    for record in records.values() {
        if record
            .health_check_id
            .as_ref()
            .is_some_and(|id| !checks.contains_key(id))
        {
            return Err(Error::change("Health check does not exist"));
        }
        groups
            .entry((&record.key.name, &record.key.record_type))
            .or_default()
            .push(record);
    }
    for group in groups.values() {
        if group.iter().any(|r| r.failover.is_some())
            && (group.len() > 2
                || group.iter().any(|r| r.failover.is_none())
                || group
                    .iter()
                    .filter(|r| r.failover.as_deref() == Some("PRIMARY"))
                    .count()
                    > 1
                || group
                    .iter()
                    .filter(|r| r.failover.as_deref() == Some("SECONDARY"))
                    .count()
                    > 1)
        {
            return Err(Error::change(
                "Failover allows one PRIMARY and one SECONDARY",
            ));
        }
    }
    Ok(())
}

fn validate_cname_conflicts(
    records: &BTreeMap<RecordKey, Record>,
    apex: &str,
) -> Result<(), Error> {
    let mut names: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for key in records.keys() {
        names.entry(&key.name).or_default().insert(&key.record_type);
    }
    for (name, types) in names {
        if types.contains("CNAME") && (types.len() > 1 || name == apex) {
            return Err(Error::change("CNAME conflicts with another record"));
        }
    }
    Ok(())
}

fn reverse_labels(name: &str) -> String {
    name.trim_end_matches('.')
        .split('.')
        .rev()
        .collect::<Vec<_>>()
        .join(".")
        + "."
}

fn query_params(raw: Option<&str>) -> Result<BTreeMap<String, String>, Error> {
    let mut params = BTreeMap::new();
    if let Some(raw) = raw {
        for pair in raw.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            if params
                .insert(key.to_owned(), percent_decode(value)?)
                .is_some()
            {
                return Err(Error::invalid("Duplicate query parameter"));
            }
        }
    }
    Ok(params)
}

fn percent_decode(raw: &str) -> Result<String, Error> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut chars = raw.bytes();
    while let Some(byte) = chars.next() {
        if byte == b'%' {
            let a = chars
                .next()
                .ok_or_else(|| Error::invalid("Invalid URL encoding"))?;
            let b = chars
                .next()
                .ok_or_else(|| Error::invalid("Invalid URL encoding"))?;
            let hex = [a, b];
            let value = u8::from_str_radix(
                std::str::from_utf8(&hex).map_err(|_| Error::invalid("Invalid URL encoding"))?,
                16,
            )
            .map_err(|_| Error::invalid("Invalid URL encoding"))?;
            bytes.push(value);
        } else if byte == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(byte);
        }
    }
    String::from_utf8(bytes).map_err(|_| Error::invalid("Invalid URL encoding"))
}

fn parse_max(value: Option<&String>, default: usize) -> Result<usize, Error> {
    match value {
        None => Ok(default),
        Some(value) => {
            let max = value
                .parse::<usize>()
                .map_err(|_| Error::invalid("Invalid MaxItems"))?;
            if !(1..=default).contains(&max) {
                return Err(Error::invalid("Invalid MaxItems"));
            }
            Ok(max)
        }
    }
}

fn health_check_fields(check: &HealthCheck) -> String {
    format!("<Id>{}</Id><CallerReference>{}</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>{}</RoutingControlArn></HealthCheckConfig>",
        escape(&check.id), escape(&check.caller_reference), escape(&check.routing_control_arn))
}

fn zone_fields(zone: &Zone) -> String {
    format!("<Id>/hostedzone/{}</Id><Name>{}</Name><CallerReference>{}</CallerReference><Config><Comment>{}</Comment><PrivateZone>false</PrivateZone></Config><ResourceRecordSetCount>{}</ResourceRecordSetCount>",
        zone.id, escape(&zone.name), escape(&zone.caller_reference), escape(&zone.comment), zone.records.len())
}

fn delegation_set(_zone: &Zone) -> String {
    "<DelegationSet><NameServers><NameServer>ns-1.awsdns-local.test.</NameServer><NameServer>ns-2.awsdns-local.test.</NameServer><NameServer>ns-3.awsdns-local.test.</NameServer><NameServer>ns-4.awsdns-local.test.</NameServer></NameServers></DelegationSet>".into()
}

fn record_fields(record: &Record) -> String {
    let values = record
        .values
        .iter()
        .map(|value| {
            format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                escape(value)
            )
        })
        .collect::<String>();
    let identifier = record
        .key
        .identifier
        .as_ref()
        .map(|id| format!("<SetIdentifier>{}</SetIdentifier>", escape(id)))
        .unwrap_or_default();
    let failover = record
        .failover
        .as_ref()
        .map(|f| format!("<Failover>{f}</Failover>"))
        .unwrap_or_default();
    let health = record
        .health_check_id
        .as_ref()
        .map(|id| format!("<HealthCheckId>{}</HealthCheckId>", escape(id)))
        .unwrap_or_default();
    if let Some(alias) = &record.alias {
        return format!("<ResourceRecordSet><Name>{}</Name><Type>{}</Type>{identifier}{failover}<AliasTarget><HostedZoneId>{}</HostedZoneId><DNSName>{}</DNSName><EvaluateTargetHealth>{}</EvaluateTargetHealth></AliasTarget>{health}</ResourceRecordSet>",
            escape(&record.key.name), record.key.record_type, escape(&alias.hosted_zone_id), escape(&alias.dns_name), alias.evaluate_target_health);
    }
    format!("<ResourceRecordSet><Name>{}</Name><Type>{}</Type>{identifier}{failover}<TTL>{}</TTL><ResourceRecords>{values}</ResourceRecords>{health}</ResourceRecordSet>",
        escape(&record.key.name), record.key.record_type, record.ttl)
}

fn change_fields(id: &str, submitted_at: &str, status: ChangeStatus) -> String {
    let status = match status {
        ChangeStatus::Pending => "PENDING",
        ChangeStatus::InSync => "INSYNC",
    };
    format!(
        "<Id>/change/{}</Id><Status>{}</Status><SubmittedAt>{}</SubmittedAt>",
        escape(id),
        status,
        escape(submitted_at)
    )
}

fn escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

struct Output {
    status: u16,
    root: &'static str,
    body: String,
    headers: Vec<(&'static str, String)>,
}

impl Output {
    fn new(status: u16, root: &'static str, body: String) -> Self {
        Self {
            status,
            root,
            body,
            headers: Vec::new(),
        }
    }

    fn header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }

    fn into_response(self, request_id: &str) -> Response {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><{} xmlns=\"{}\">{}</{}>",
            self.root, XMLNS, self.body, self.root
        );
        let mut builder = Response::builder()
            .status(self.status)
            .header(http::header::CONTENT_TYPE, "text/xml")
            .header("x-amzn-RequestId", request_id);
        for (name, value) in self.headers {
            builder = builder.header(name, value);
        }
        builder
            .body(Body::from(body))
            .expect("valid Route 53 XML response")
    }
}

#[derive(Debug)]
struct Error {
    code: &'static str,
    status: u16,
    message: &'static str,
}

impl Error {
    fn new(code: &'static str, status: u16, message: &'static str) -> Self {
        Self {
            code,
            status,
            message,
        }
    }
    fn invalid(message: &'static str) -> Self {
        Self::new("InvalidInput", 400, message)
    }
    fn change(message: &'static str) -> Self {
        Self::new("InvalidChangeBatch", 400, message)
    }
    fn no_zone() -> Self {
        Self::new("NoSuchHostedZone", 404, "Hosted zone does not exist")
    }
    fn no_health_check() -> Self {
        Self::new("NoSuchHealthCheck", 404, "Health check does not exist")
    }
    fn no_change() -> Self {
        Self::new("NoSuchChange", 404, "Change does not exist")
    }
    fn internal() -> Self {
        Self::new("InternalError", 500, "Route 53 store unavailable")
    }

    fn into_response(self, request_id: &str) -> Response {
        let body = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><ErrorResponse xmlns=\"{}\"><Error><Type>Sender</Type><Code>{}</Code><Message>{}</Message></Error><RequestId>{}</RequestId></ErrorResponse>",
            XMLNS, self.code, self.message, escape(request_id));
        Response::builder()
            .status(self.status)
            .header(http::header::CONTENT_TYPE, "text/xml")
            .header("x-amzn-RequestId", request_id)
            .body(Body::from(body))
            .expect("valid Route 53 XML error")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Method, StatusCode, Uri};

    fn request(
        method: Method,
        path: &str,
        account: &str,
        region: &str,
        body: &str,
    ) -> ServiceRequest {
        ServiceRequest {
            method,
            uri: path.parse::<Uri>().unwrap(),
            headers: HeaderMap::new(),
            body: body.to_owned().into(),
            region: region.into(),
            account_id: account.into(),
            request_id: "route53-test".into(),
        }
    }

    async fn call(service: &Route53Service, request: ServiceRequest) -> (StatusCode, String) {
        let response = service.handle(request).await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    fn create_xml() -> String {
        format!("<CreateHostedZoneRequest xmlns=\"{XMLNS}\"><Name>example.test</Name><CallerReference>ref-one</CallerReference></CreateHostedZoneRequest>")
    }

    fn register_test_state(
        registry: &Arc<ServiceRegistry>,
        database: Arc<StateDb>,
    ) -> Arc<Route53Service> {
        register_with_cipher(registry, database, StateCipher::with_key(&[5; 32])).unwrap()
    }

    // https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    #[tokio::test]
    async fn hosted_zones_reopen_with_records_tags_and_change_ids() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/state.sqlite3");
        let open = || {
            let database = Arc::new(locallycloud_state::StateDb::open(path.clone()).unwrap());
            let registry = Arc::new(ServiceRegistry::new());
            let service = register_test_state(&registry, database.clone());
            (database, registry, service)
        };
        let (database, registry, service) = open();
        let zone = "/2013-04-01/hostedzone/Z0000000000001";
        let collection = "/2013-04-01/hostedzone";
        let records = format!("{zone}/rrset/");
        let tags = "/2013-04-01/tags/hostedzone/Z0000000000001";
        let change = "/2013-04-01/change/C0000000000002";
        let record_name = "www.example.test.";
        let record_value = "192.0.2.20";
        let wire = |method, path: &str, body: &str| {
            request(method, path, "123456789012", "eu-west-1", body)
        };
        let (status, created) = call(&service, wire(Method::POST, collection, &create_xml())).await;
        assert_eq!(status, StatusCode::CREATED, "{created}");
        assert!(created.contains("/hostedzone/Z0000000000001"));
        let add_record = change_xml(&item("CREATE", record_name, "A", record_value));
        let (status, changed) = call(&service, wire(Method::POST, &records, &add_record)).await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert!(changed.contains("/change/C0000000000002"));
        let tag = format!("<ChangeTagsForResourceRequest xmlns=\"{XMLNS}\"><AddTags><Tag><Key>test</Key><Value>preserved</Value></Tag></AddTags></ChangeTagsForResourceRequest>");
        assert_eq!(
            call(&service, wire(Method::POST, tags, &tag)).await.0,
            StatusCode::OK
        );
        let connection = database.connection().unwrap();
        let zone_payload: Vec<u8> = connection
            .query_row(
                "SELECT payload FROM route53_hosted_zones WHERE id = 'Z0000000000001'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!zone_payload
            .windows(b"ref-one".len())
            .any(|bytes| bytes == b"ref-one"));
        let cipher = StateCipher::with_key(&[5; 32]);
        assert!(cipher
            .open(
                &["route53", "123456789012", "zone", "Z0000000000002"],
                &zone_payload
            )
            .is_err());
        assert!(register_with_cipher(
            &Arc::new(ServiceRegistry::new()),
            database.clone(),
            StateCipher::with_key(&[6; 32])
        )
        .is_err());
        drop(connection);

        database.connection().unwrap().execute_batch(
            "CREATE TRIGGER reject_zone_change BEFORE INSERT ON route53_zone_changes BEGIN SELECT RAISE(ABORT,'injected'); END",
        ).unwrap();
        let rejected = change_xml(&item("UPSERT", record_name, "A", "192.0.2.99"));
        assert_eq!(
            call(&service, wire(Method::POST, &records, &rejected))
                .await
                .0,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            service.resolve_records("123456789012", record_name, "A"),
            [record_value]
        );
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_zone_change")
            .unwrap();
        drop(service);
        drop(registry);
        drop(database);

        let (database, registry, restored) = open();
        let (status, listed) = call(&restored, wire(Method::GET, collection, "")).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        assert!(listed.contains("<CallerReference>ref-one</CallerReference>"));
        let (status, listed) = call(&restored, wire(Method::GET, &records, "")).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        for value in [record_value, "<Type>NS</Type>", "<Type>SOA</Type>"] {
            assert!(listed.contains(value), "{listed}");
        }
        assert_eq!(
            restored.resolve_records("123456789012", record_name, "A"),
            [record_value]
        );
        let (status, tagged) = call(&restored, wire(Method::GET, tags, "")).await;
        assert_eq!(status, StatusCode::OK, "{tagged}");
        assert!(tagged.contains("<Value>preserved</Value>"));
        let (status, changed) = call(&restored, wire(Method::GET, change, "")).await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert!(changed.contains("<Status>INSYNC</Status>"));
        for path in [zone, change] {
            let foreign = request(Method::GET, path, "222222222222", "eu-west-1", "");
            assert_eq!(call(&restored, foreign).await.0, StatusCode::NOT_FOUND);
        }
        assert_eq!(
            call(&restored, wire(Method::POST, collection, &create_xml()))
                .await
                .0,
            StatusCode::CONFLICT
        );

        let remove_record = change_xml(&item("DELETE", record_name, "A", record_value));
        let (status, changed) = call(&restored, wire(Method::POST, &records, &remove_record)).await;
        assert_eq!(status, StatusCode::OK, "{changed}");
        assert!(changed.contains("/change/C0000000000003"));
        assert_eq!(
            call(&restored, wire(Method::DELETE, zone, "")).await.0,
            StatusCode::OK
        );
        drop(restored);
        drop(registry);
        drop(database);

        let (_database, _registry, reopened) = open();
        assert_eq!(
            call(&reopened, wire(Method::GET, zone, "")).await.0,
            StatusCode::NOT_FOUND
        );
        let (status, recreated) =
            call(&reopened, wire(Method::POST, collection, &create_xml())).await;
        assert_eq!(status, StatusCode::CREATED, "{recreated}");
        assert!(recreated.contains("/hostedzone/Z0000000000002"));
        assert!(recreated.contains("/change/C0000000000005"));
    }

    #[tokio::test]
    async fn hosted_zone_resource_tags_are_scoped_and_support_updates() {
        let service = Route53Service::new();
        let account = "123456789012";
        let region = "us-east-1";
        let (_, created) = call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                account,
                region,
                &create_xml(),
            ),
        )
        .await;
        assert!(created.contains("/hostedzone/Z0000000000001"));

        let path = "/2013-04-01/tags/hostedzone/Z0000000000001";
        let add = format!("<ChangeTagsForResourceRequest xmlns=\"{XMLNS}\"><AddTags><Tag><Key>project</Key><Value>a&amp;b</Value></Tag></AddTags></ChangeTagsForResourceRequest>");
        assert_eq!(
            call(&service, request(Method::POST, path, account, region, &add))
                .await
                .0,
            StatusCode::OK
        );
        let (status, result) =
            call(&service, request(Method::GET, path, account, region, "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(result.contains("<Key>project</Key><Value>a&amp;b</Value>"));
        let (status, result) = call(
            &service,
            request(Method::GET, path, "222222222222", region, ""),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(result.contains("<Code>NoSuchHostedZone</Code>"));

        let remove = format!("<ChangeTagsForResourceRequest xmlns=\"{XMLNS}\"><RemoveTagKeys><Key>project</Key></RemoveTagKeys></ChangeTagsForResourceRequest>");
        assert_eq!(
            call(
                &service,
                request(Method::POST, path, account, region, &remove)
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, result) = call(&service, request(Method::GET, path, account, region, "")).await;
        assert!(result.contains("<Tags></Tags>"));
    }

    #[tokio::test]
    async fn strict_route53_tag_mutation_requires_action_and_resource() {
        use locallycloud_core::integration::authorization::{
            AuthorizationError, AuthorizationEvaluator, AuthorizationRequest,
        };

        #[derive(Default)]
        struct ReadOnlyIam(Mutex<Vec<AuthorizationRequest>>);

        impl AuthorizationEvaluator for ReadOnlyIam {
            fn strict_sigv4_required(&self) -> bool {
                true
            }
            fn authorize(&self, request: AuthorizationRequest) -> Result<(), AuthorizationError> {
                let allowed = request.action == "route53:ListTagsForResource"
                    && request.resource == "arn:aws:route53:::hostedzone/Z0000000000001";
                self.0.lock().unwrap().push(request);
                if allowed {
                    Ok(())
                } else {
                    Err(AuthorizationError::Denied)
                }
            }
        }

        #[async_trait]
        impl NativeHandler for ReadOnlyIam {
            async fn handle(&self, _: ServiceRequest) -> Response {
                Response::new(Body::empty())
            }
        }

        let registry = Arc::new(ServiceRegistry::new());
        let iam = Arc::new(ReadOnlyIam::default());
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            iam.clone(),
            iam.clone(),
        );
        let service = register(&registry);
        let account = "123456789012";
        let region = "us-east-1";
        assert_eq!(
            call(
                &service,
                request(
                    Method::POST,
                    "/2013-04-01/hostedzone",
                    account,
                    region,
                    &create_xml()
                )
            )
            .await
            .0,
            StatusCode::CREATED
        );
        let path = "/2013-04-01/tags/hostedzone/Z0000000000001";
        let body = format!("<ChangeTagsForResourceRequest xmlns=\"{XMLNS}\"><AddTags><Tag><Key>owner</Key><Value>ops</Value></Tag></AddTags></ChangeTagsForResourceRequest>");
        let (status, denial) = call(
            &service,
            request(Method::POST, path, account, region, &body),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(denial.contains("<Code>AccessDenied</Code>"));
        let (status, response) =
            call(&service, request(Method::GET, path, account, region, "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(response.contains("<Tags></Tags>"));
        let observed = iam.0.lock().unwrap();
        assert_eq!(observed[0].context["aws:requesttag/owner"], ["ops"]);
        assert_eq!(
            observed[0].resource,
            "arn:aws:route53:::hostedzone/Z0000000000001"
        );
    }

    fn change_xml(items: &str) -> String {
        format!("<ChangeResourceRecordSetsRequest xmlns=\"{XMLNS}\"><ChangeBatch><Changes>{items}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>")
    }

    fn item(action: &str, name: &str, kind: &str, value: &str) -> String {
        format!("<Change><Action>{action}</Action><ResourceRecordSet><Name>{name}</Name><Type>{kind}</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>{value}</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>")
    }

    #[tokio::test]
    async fn health_check_page_marker_includes_the_first_unreturned_check() {
        // https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHealthChecks.html
        let service = Route53Service::new();
        service.set_routing_control_resolver(Arc::new(|_| Some(true)));
        let account = "123456789012";
        for caller in ["first", "second"] {
            let body = format!("<CreateHealthCheckRequest xmlns=\"{XMLNS}\"><CallerReference>{caller}</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>arn:aws:route53-recovery-control::{account}:controlpanel/p/routingcontrol/c</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>");
            let create = request(
                Method::POST,
                "/2013-04-01/healthcheck",
                account,
                "us-east-1",
                &body,
            );
            assert_eq!(call(&service, create).await.0, StatusCode::CREATED);
        }
        let first = request(
            Method::GET,
            "/2013-04-01/healthcheck?maxitems=1",
            account,
            "us-east-1",
            "",
        );
        let (status, page) = call(&service, first).await;
        assert_eq!(status, StatusCode::OK);
        let xml = parse_xml(page.as_bytes(), "ListHealthChecksResponse").unwrap();
        let marker = xml.required_value("NextMarker").unwrap();
        assert!(page.contains("<CallerReference>first</CallerReference>"));
        assert!(!page.contains("<CallerReference>second</CallerReference>"));
        assert!(page.contains("<IsTruncated>true</IsTruncated>"));
        let next = format!("/2013-04-01/healthcheck?maxitems=1&marker={marker}");
        let (status, page) = call(
            &service,
            request(Method::GET, &next, account, "us-east-1", ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(!page.contains("<CallerReference>first</CallerReference>"));
        assert!(page.contains("<CallerReference>second</CallerReference>"));
        assert!(page.contains("<IsTruncated>false</IsTruncated>"));
        assert!(!page.contains("<NextMarker>"));
    }

    #[test]
    fn health_metadata_restores_counters_and_never_publishes_failed_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state/state.sqlite3");
        let database = Arc::new(locallycloud_state::StateDb::open(path).unwrap());
        let registry = Arc::new(ServiceRegistry::new());
        let service = register_test_state(&registry, database.clone());
        service.set_routing_control_resolver(Arc::new(|_| Some(true)));
        let body = |caller: &str| {
            format!("<CreateHealthCheckRequest xmlns=\"{XMLNS}\"><CallerReference>{caller}</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>arn:aws:route53-recovery-control::123456789012:controlpanel/p/routingcontrol/c</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>")
        };
        service
            .create_health_check("123456789012", body("first").as_bytes())
            .unwrap();
        let first = service.accounts.lock().unwrap()["123456789012"]
            .health_checks
            .keys()
            .next()
            .unwrap()
            .clone();
        database.connection().unwrap().execute_batch("CREATE TRIGGER reject_counter BEFORE UPDATE ON route53_health_counters BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
        assert!(service
            .create_health_check("123456789012", body("failed").as_bytes())
            .is_err());
        assert_eq!(
            service.accounts.lock().unwrap()["123456789012"]
                .health_checks
                .len(),
            1
        );
        assert_eq!(
            service.accounts.lock().unwrap()["123456789012"].next_health_check,
            1
        );
        database.connection().unwrap().execute_batch("DROP TRIGGER reject_counter; CREATE TRIGGER reject_health_delete BEFORE DELETE ON route53_health_checks BEGIN SELECT RAISE(ABORT,'injected'); END").unwrap();
        assert!(service.delete_health_check("123456789012", &first).is_err());
        assert!(service.get_health_check("123456789012", &first).is_ok());
        let restored = register_test_state(&Arc::new(ServiceRegistry::new()), database.clone());
        assert!(restored.get_health_check("123456789012", &first).is_ok());
        assert!(restored.get_health_check("000000000000", &first).is_err());
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_health_delete")
            .unwrap();
        restored
            .delete_health_check("123456789012", &first)
            .unwrap();
        let again = register_test_state(&Arc::new(ServiceRegistry::new()), database.clone());
        again.set_routing_control_resolver(Arc::new(|_| Some(true)));
        assert!(again.get_health_check("123456789012", &first).is_err());
        again
            .create_health_check("123456789012", body("second").as_bytes())
            .unwrap();
        let last = again.accounts.lock().unwrap()["123456789012"]
            .health_checks
            .keys()
            .next()
            .unwrap()
            .clone();
        assert_ne!(
            first, last,
            "deleting all health checks must not reset the durable ID counter"
        );
    }

    #[tokio::test]
    async fn recovery_controls_switch_failover_records_without_crossing_accounts() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let service = Route53Service::new();
        let active = Arc::new(AtomicBool::new(true));
        let state = active.clone();
        service.set_routing_control_resolver(Arc::new(move |arn| {
            if arn.ends_with("primary") {
                Some(state.load(Ordering::SeqCst))
            } else if arn.ends_with("secondary") {
                Some(true)
            } else {
                None
            }
        }));
        call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                "123456789012",
                "us-east-1",
                &create_xml(),
            ),
        )
        .await;
        for (caller, arn) in [
            (
                "primary",
                "arn:aws:route53-recovery-control::123456789012:controlpanel/panel/routingcontrol/primary",
            ),
            (
                "secondary",
                "arn:aws:route53-recovery-control::123456789012:controlpanel/panel/routingcontrol/secondary",
            ),
        ] {
            let body = format!("<CreateHealthCheckRequest xmlns=\"{XMLNS}\"><CallerReference>{caller}</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>{arn}</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>");
            let (status, _) = call(
                &service,
                request(
                    Method::POST,
                    "/2013-04-01/healthcheck",
                    "123456789012",
                    "us-east-1",
                    &body,
                ),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED);
        }
        let cross_account = format!("<CreateHealthCheckRequest xmlns=\"{XMLNS}\"><CallerReference>cross</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>arn:aws:route53-recovery-control::123456789012:controlpanel/panel/routingcontrol/primary</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>");
        let (status, _) = call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/healthcheck",
                "other-account",
                "us-east-1",
                &cross_account,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let unknown = format!("<CreateHealthCheckRequest xmlns=\"{XMLNS}\"><CallerReference>unknown</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>arn:aws:route53-recovery-control::123456789012:controlpanel/panel/routingcontrol/missing</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>");
        let (status, body) = call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/healthcheck",
                "123456789012",
                "us-east-1",
                &unknown,
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("<Code>InvalidInput</Code>"));
        let zone = "/2013-04-01/hostedzone/Z0000000000001/rrset";
        for (role, id, check, value) in [
            (
                "PRIMARY",
                "east",
                "00000001-0000-4000-8000-000000000001",
                "192.0.2.1",
            ),
            (
                "SECONDARY",
                "west",
                "00000002-0000-4000-8000-000000000002",
                "192.0.2.2",
            ),
        ] {
            let item = format!("<Change><Action>CREATE</Action><ResourceRecordSet><Name>app.example.test.</Name><Type>A</Type><SetIdentifier>{id}</SetIdentifier><Failover>{role}</Failover><TTL>0</TTL><ResourceRecords><ResourceRecord><Value>{value}</Value></ResourceRecord></ResourceRecords><HealthCheckId>{check}</HealthCheckId></ResourceRecordSet></Change>");
            let (status, _) = call(
                &service,
                request(
                    Method::POST,
                    zone,
                    "123456789012",
                    "us-east-1",
                    &change_xml(&item),
                ),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
        }
        assert_eq!(
            service.resolve_records("123456789012", "app.example.test", "A"),
            vec!["192.0.2.1"]
        );
        assert_eq!(
            service.resolve_records("123456789012", "app.example.test", "A"),
            vec!["192.0.2.1"]
        );
        active.store(false, Ordering::SeqCst);
        assert_eq!(
            service.resolve_records("123456789012", "app.example.test", "A"),
            vec!["192.0.2.2"]
        );
        assert!(service
            .resolve_records("b", "app.example.test", "A")
            .is_empty());
        let (status, _) = call(
            &service,
            request(
                Method::DELETE,
                "/2013-04-01/healthcheck/00000001-0000-4000-8000-000000000001",
                "123456789012",
                "us-east-1",
                "",
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn whole_batch_failure_preserves_records_and_change_count() {
        let service = Route53Service::new();
        let (status, _) = call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                "a",
                "us-east-1",
                &create_xml(),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let zone = "/2013-04-01/hostedzone/Z0000000000001/rrset/";
        let good = item("CREATE", "one.example.test.", "A", "192.0.2.5");
        let bad = item("CREATE", "two.example.test.", "A", "not-an-ip");
        let (status, body) = call(
            &service,
            request(
                Method::POST,
                zone,
                "a",
                "us-east-1",
                &change_xml(&(good + &bad)),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("<Code>InvalidChangeBatch</Code>"));
        let (_, body) = call(&service, request(Method::GET, zone, "a", "us-west-2", "")).await;
        assert!(!body.contains("one.example.test."));
        assert!(!body.contains("two.example.test."));
        assert_eq!(
            service.resolve_records("a", "one.example.test", "A"),
            Vec::<String>::new()
        );
    }

    #[tokio::test]
    async fn acm_dns_evidence_reads_only_committed_txt_in_account() {
        let service = Route53Service::new();
        call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                "a",
                "us-east-1",
                &create_xml(),
            ),
        )
        .await;
        let path = "/2013-04-01/hostedzone/Z0000000000001/rrset/";
        let txt = item(
            "CREATE",
            "_acme-challenge.example.test.",
            "TXT",
            "\"proof\"",
        );
        let (status, _) = call(
            &service,
            request(Method::POST, path, "a", "us-east-1", &change_xml(&txt)),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            service.resolve_records("a", "_acme-challenge.example.test.", "TXT"),
            vec!["\"proof\""]
        );
        assert!(service
            .resolve_records("b", "_acme-challenge.example.test.", "TXT")
            .is_empty());
    }

    #[tokio::test]
    async fn regional_alias_requires_registered_target_and_preserves_delete_after_unbind() {
        let service = Route53Service::new();
        service.set_alias_target_resolver(Arc::new(|account, name, zone| {
            (account == "a"
                && name == "d-id.execute-api.us-east-1.amazonaws.com."
                && zone == "Z1UJRXOUMOOFQ8")
                .then(|| vec!["127.0.0.1".parse().unwrap()])
        }));
        call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                "a",
                "us-east-1",
                &create_xml(),
            ),
        )
        .await;
        let path = "/2013-04-01/hostedzone/Z0000000000001/rrset";
        let record="<ResourceRecordSet><Name>example.test</Name><Type>A</Type><AliasTarget><DNSName>d-id.execute-api.us-east-1.amazonaws.com</DNSName><HostedZoneId>Z1UJRXOUMOOFQ8</HostedZoneId><EvaluateTargetHealth>true</EvaluateTargetHealth></AliasTarget></ResourceRecordSet>";
        let change = |action: &str, record: &str| {
            change_xml(&format!(
                "<Change><Action>{action}</Action>{record}</Change>"
            ))
        };
        let (status, body) = call(
            &service,
            request(
                Method::POST,
                path,
                "a",
                "us-east-1",
                &change("CREATE", &record.replace("Z1UJRXOUMOOFQ8", "ZWRONG")),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("InvalidChangeBatch"));
        assert_eq!(
            call(
                &service,
                request(
                    Method::POST,
                    path,
                    "a",
                    "us-east-1",
                    &change("CREATE", record)
                )
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            service.resolve_records("a", "example.test", "A"),
            vec!["127.0.0.1"]
        );
        assert!(service.resolve_records("b", "example.test", "A").is_empty());
        assert_eq!(
            service.origin_ipv4("a", "example.test"),
            Some(std::net::Ipv4Addr::LOCALHOST)
        );
        assert_eq!(service.origin_ipv4("b", "example.test"), None);
        let (_, body) = call(&service, request(Method::GET, path, "a", "us-east-1", "")).await;
        assert!(body.contains("<AliasTarget>"));
        assert!(body.contains("<EvaluateTargetHealth>true</EvaluateTargetHealth>"));
        service.set_alias_target_resolver(Arc::new(|_, _, _| None));
        assert!(service.resolve_records("a", "example.test", "A").is_empty());
        assert_eq!(
            call(
                &service,
                request(
                    Method::POST,
                    path,
                    "a",
                    "us-east-1",
                    &change("DELETE", record)
                )
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &service,
                request(
                    Method::DELETE,
                    "/2013-04-01/hostedzone/Z0000000000001",
                    "a",
                    "us-east-1",
                    ""
                )
            )
            .await
            .0,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn account_global_scope_and_exact_delete() {
        let service = Route53Service::new();
        call(
            &service,
            request(
                Method::POST,
                "/2013-04-01/hostedzone",
                "a",
                "us-east-1",
                &create_xml(),
            ),
        )
        .await;
        let zone = "/2013-04-01/hostedzone/Z0000000000001";
        let (_, body) = call(&service, request(Method::GET, zone, "a", "eu-west-1", "")).await;
        assert!(body.contains("<Name>example.test.</Name>"));
        let (status, _) = call(&service, request(Method::GET, zone, "b", "us-east-1", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let change_path = format!("{zone}/rrset/");
        let record = item("CREATE", "www.example.test.", "AAAA", "2001:db8::1");
        let (status, _) = call(
            &service,
            request(
                Method::POST,
                &change_path,
                "a",
                "us-west-2",
                &change_xml(&record),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            service.resolve_records("a", "www.example.test", "AAAA"),
            vec!["2001:db8::1"]
        );
        assert!(service
            .resolve_records("b", "www.example.test", "AAAA")
            .is_empty());
        let (status, body) = call(
            &service,
            request(Method::DELETE, zone, "a", "us-east-1", ""),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("<Code>HostedZoneNotEmpty</Code>"));
        let delete = item("DELETE", "www.example.test.", "AAAA", "2001:db8::1");
        let (status, _) = call(
            &service,
            request(
                Method::POST,
                &change_path,
                "a",
                "us-east-1",
                &change_xml(&delete),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = call(
            &service,
            request(Method::DELETE, zone, "a", "us-east-1", ""),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }
}
