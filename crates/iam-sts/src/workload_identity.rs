//! Account-scoped workload identity management. Issuance requires native platform attestation.
use crate::error::IamStsError;
use crate::iam::OpResult;
use crate::model::{now_iso8601, tags_xml, IamRole};
use crate::query::{text_el, QueryRequest};
use crate::store::{Created, IamStore};
use crate::transaction::ResourceScope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const ATHENA_SERVICE: &str = "ops.athena.amazonaws.com";
pub(crate) const ATHENA_ROLE: &str = "AWSServiceRoleForAmazonAthena";
const PROVIDER_LIMIT: usize = 50;
const NAME_LIMIT: usize = 128;
const TAG_KEY_LIMIT: usize = 128;
const TAG_VALUE_LIMIT: usize = 256;
const PROVIDER_DESCRIPTION_LIMIT: usize = 255;
const TEMPLATE_DESCRIPTION_LIMIT: usize = 1000;
const ROLE_DESCRIPTION_LIMIT: usize = 1000;
const MARKER_LIMIT: usize = 2048;
const SERVICE_LINKED_ROLE_SESSION_SECONDS: u32 = 3600;
const POLICY_LIMIT: usize = 131_072;
const PATTERN_LIMIT: usize = 16_384;
const PREFIX_LIMIT: usize = 64;
pub(crate) const TAG_LIMIT: usize = 50;
const PAGE_LIMIT: usize = 1000;
const DEFAULT_PAGE: usize = 100;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Provider {
    pub arn: String,
    name: String,
    id: String,
    created: String,
    description: Option<String>,
    pub tags: BTreeMap<String, String>,
    templates: usize,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Template {
    pub arn: String,
    name: String,
    id: String,
    created: String,
    pub provider: String,
    description: Option<String>,
    pub prefix: Option<String>,
    pattern: String,
    policy: Option<String>,
    pub tags: BTreeMap<String, String>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Deletion {
    task_id: String,
}

pub(crate) fn is_operation(operation: &str) -> bool {
    matches!(
        operation,
        "CreateWorkloadIdentityProvider"
            | "GetWorkloadIdentityProvider"
            | "ListWorkloadIdentityProviders"
            | "DeleteWorkloadIdentityProvider"
            | "GetWorkloadIdentityProviderDeletionStatus"
            | "CreateWorkloadIdentityTemplate"
            | "GetWorkloadIdentityTemplate"
            | "ListWorkloadIdentityTemplates"
            | "DeleteWorkloadIdentityTemplate"
            | "PutWorkloadIdentityTemplateAttestationPolicy"
            | "GetWorkloadIdentityTemplateAttestationPolicy"
            | "DeleteWorkloadIdentityTemplateAttestationPolicy"
    )
}

fn invalid(field: &str) -> IamStsError {
    IamStsError::InvalidInput(format!("Invalid {field}"))
}
fn absent() -> IamStsError {
    IamStsError::NoSuchEntity("Workload identity resource does not exist".into())
}
pub(crate) fn unsupported(feature: &str) -> IamStsError {
    IamStsError::UnsupportedOperation(format!(
        "{feature} is not supported by native workload identity management"
    ))
}
fn key(account: &str, arn: &str) -> (String, String) {
    (account.into(), arn.into())
}
fn arn(account: &str, kind: &str, name: &str) -> String {
    format!("arn:aws:iam::{account}:workload-identity-{kind}/{name}")
}
fn required<'a>(q: &'a QueryRequest, name: &str) -> Result<&'a str, IamStsError> {
    q.get(name).ok_or_else(|| invalid(name))
}
fn name(value: &str, periods: bool) -> Result<(), IamStsError> {
    if value.is_empty()
        || value.len() > NAME_LIMIT
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || (periods && b == b'.'))
    {
        return Err(invalid("resource name"));
    }
    Ok(())
}
fn scope(q: &QueryRequest) -> Result<(), IamStsError> {
    match q.get_raw("ResourceScope") {
        None | Some("ACCOUNT") => Ok(()),
        Some("ORGANIZATION") => Err(unsupported("ResourceScope=ORGANIZATION")),
        Some(_) => Err(invalid("ResourceScope")),
    }
}
fn description(q: &QueryRequest, max: usize) -> Result<Option<String>, IamStsError> {
    q.get_raw("Description")
        .map(|v| {
            if v.chars().count() > max
                || !v
                    .chars()
                    .all(|c| matches!(c, '\t'|'\r'|'\n'|' '..='~'|'\u{a1}'..='\u{ff}'))
            {
                return Err(invalid("Description"));
            }
            Ok(v.to_owned())
        })
        .transpose()
}
pub(crate) fn tags(q: &QueryRequest) -> Result<BTreeMap<String, String>, IamStsError> {
    let pairs = q.tags("Tags.member");
    for field in q.parameter_names().filter(|f| f.starts_with("Tags.")) {
        let (index, kind) = field
            .strip_prefix("Tags.member.")
            .and_then(|v| v.split_once('.'))
            .ok_or_else(|| invalid("Tags"))?;
        let index = index
            .parse::<usize>()
            .ok()
            .filter(|i| (1..=TAG_LIMIT).contains(i))
            .ok_or_else(|| invalid("Tags"))?;
        if !matches!(kind, "Key" | "Value")
            || index > pairs.len()
            || q.get_raw(&format!("Tags.member.{index}.Key")).is_none()
            || q.get_raw(&format!("Tags.member.{index}.Value")).is_none()
        {
            return Err(invalid("Tags"));
        }
    }

    if pairs.len() > TAG_LIMIT {
        return Err(invalid("Tags"));
    }
    let mut folded = std::collections::BTreeSet::new();
    for (k, v) in &pairs {
        if k.is_empty()
            || k.chars().count() > TAG_KEY_LIMIT
            || v.chars().count() > TAG_VALUE_LIMIT
            || !folded.insert(k.to_lowercase())
        {
            return Err(invalid("Tags"));
        }
    }
    Ok(pairs.into_iter().collect())
}
fn prefix(q: &QueryRequest) -> Result<Option<String>, IamStsError> {
    q.get_raw("PathPrefix")
        .map(|p| {
            if p.is_empty() || p.len() > PREFIX_LIMIT || !p.split('/').all(segment) {
                return Err(invalid("PathPrefix"));
            }
            Ok(p.to_owned())
        })
        .transpose()
}
fn segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}
fn variables(pattern: &str) -> Result<Vec<&str>, IamStsError> {
    if !(3..=PATTERN_LIMIT).contains(&pattern.len()) {
        return Err(invalid("PathPattern"));
    }
    let mut variables = Vec::new();
    // Placeholders contain slashes; split only outside braces.
    let mut start = 0;
    let mut inside = false;
    for (i, b) in pattern.bytes().enumerate() {
        match b {
            b'{' if !inside && i == start => inside = true,
            b'}' if inside => inside = false,
            b'/' if !inside => {
                pattern_segment(&pattern[start..i], &mut variables)?;
                start = i + 1;
            }
            b'{' | b'}' => return Err(invalid("PathPattern")),
            _ => {}
        }
    }
    if inside {
        return Err(invalid("PathPattern"));
    }
    pattern_segment(&pattern[start..], &mut variables)?;
    if variables.is_empty() {
        return Err(invalid("PathPattern"));
    }
    Ok(variables)
}
fn pattern_segment<'a>(s: &'a str, variables: &mut Vec<&'a str>) -> Result<(), IamStsError> {
    if let Some(v) = s.strip_prefix('{').and_then(|v| v.strip_suffix('}')) {
        if v.is_empty()
            || !v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'/' | b'.' | b'_' | b'-'))
        {
            return Err(invalid("PathPattern"));
        }
        variables.push(v);
    } else if !segment(s) {
        return Err(invalid("PathPattern"));
    }
    Ok(())
}
fn policy(q: &QueryRequest, pattern: &str) -> Result<Option<String>, IamStsError> {
    let Some(raw) = q.get_raw("AttestationPolicy") else {
        return Ok(None);
    };
    if raw.is_empty() || raw.len() > POLICY_LIMIT {
        return Err(invalid("AttestationPolicy"));
    }
    crate::policy::PolicyDocument::parse_trust(raw)?;
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| invalid("AttestationPolicy"))?;
    let statements = value
        .get("Statement")
        .ok_or_else(|| invalid("AttestationPolicy"))?;
    let list: Vec<_> = match statements {
        serde_json::Value::Array(a) => a.iter().collect(),
        _ => vec![statements],
    };
    let mut principal = None;
    for statement in list {
        let object = statement
            .as_object()
            .ok_or_else(|| invalid("AttestationPolicy"))?;
        if object.contains_key("Resource")
            || object.contains_key("NotResource")
            || object.contains_key("NotPrincipal")
            || object.contains_key("NotAction")
        {
            return Err(invalid("AttestationPolicy"));
        }
        let services = statement
            .pointer("/Principal/Service")
            .ok_or_else(|| invalid("AttestationPolicy"))?;
        if statement
            .get("Principal")
            .and_then(|v| v.as_object())
            .is_none_or(|p| p.len() != 1)
        {
            return Err(invalid("AttestationPolicy Principal"));
        }
        let service = single(services).ok_or_else(|| invalid("AttestationPolicy Principal"))?;
        if !matches!(
            service,
            "pods.eks.amazonaws.com" | "bedrock-agentcore.amazonaws.com"
        ) || principal.is_some_and(|p| p != service)
        {
            return Err(invalid("AttestationPolicy Principal"));
        }
        principal = Some(service);
        if statement.get("Action").and_then(single) != Some("sts:IssueWorkloadIdentityContext") {
            return Err(invalid("AttestationPolicy Action"));
        }
        for variable in variables(pattern)? {
            let lower = variable.to_ascii_lowercase();
            let supported = matches!(
                lower.as_str(),
                "aws:sourceaccount" | "aws:sourceorgid" | "aws:requestedregion"
            ) || attested_fact(&lower, service);
            if !supported {
                return Err(invalid("AttestationPolicy PathPattern"));
            }
        }
        if let Some(conditions) = statement.get("Condition").and_then(|v| v.as_object()) {
            for fields in conditions.values() {
                for field in fields
                    .as_object()
                    .ok_or_else(|| invalid("AttestationPolicy Condition"))?
                    .keys()
                {
                    let lower = field.to_ascii_lowercase();
                    if !matches!(
                        lower.as_str(),
                        "aws:sourceaccount"
                            | "aws:sourceorgid"
                            | "aws:sourceorgpaths"
                            | "aws:sourcearn"
                            | "aws:resourceaccount"
                    ) && !lower.starts_with("aws:resourcetag/")
                        && !attested_fact(&lower, service)
                    {
                        return Err(invalid("AttestationPolicy Condition"));
                    }
                }
            }
        }
    }
    Ok(Some(raw.into()))
}
fn attested_fact(key: &str, service: &str) -> bool {
    let Some(fact) = key.strip_prefix("aws:workloadattestation/aws/") else {
        return false;
    };
    match service {
        "pods.eks.amazonaws.com" => matches!(
            fact,
            "eks/clustername"
                | "eks/namespace"
                | "eks/serviceaccount"
                | "eks/clusterarn"
                | "eks/podname"
                | "eks/poduid"
                | "eks/nodename"
        ),
        "bedrock-agentcore.amazonaws.com" => matches!(
            fact,
            "bedrock-agentcore/runtimeid"
                | "bedrock-agentcore/runtimename"
                | "bedrock-agentcore/runtimeversion"
                | "bedrock-agentcore/runtimesessionid"
                | "bedrock-agentcore/gatewayid"
                | "bedrock-agentcore/gatewayname"
        ),
        _ => false,
    }
}
fn single(v: &serde_json::Value) -> Option<&str> {
    match v {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Array(a) if a.len() == 1 => a.first()?.as_str(),
        _ => None,
    }
}
impl Provider {
    fn xml(&self, summary: bool) -> String {
        let mut out = text_el("Arn", &self.arn)
            + &text_el("ProviderId", &self.id)
            + &text_el("ProviderName", &self.name)
            + &text_el("ResourceScope", "ACCOUNT")
            + &text_el("Scheme", "NONE")
            + &text_el("CreateDate", &self.created);
        if let Some(v) = &self.description {
            out += &text_el("Description", v);
        }
        if !summary && !self.tags.is_empty() {
            out += &tags_xml(&self.tags);
        }
        out
    }
}
impl Template {
    fn xml(&self, summary: bool) -> String {
        let mut out = text_el("Arn", &self.arn)
            + &text_el("TemplateId", &self.id)
            + &text_el("Name", &self.name)
            + &text_el("WorkloadIdentityProviderArn", &self.provider)
            + &text_el("ResourceScope", "ACCOUNT")
            + &text_el("PathPattern", &self.pattern)
            + &text_el("CreateDate", &self.created);
        if let Some(v) = &self.prefix {
            out += &text_el("PathPrefix", v);
        }
        if let Some(v) = &self.description {
            out += &text_el("Description", v);
        }
        if !summary && !self.tags.is_empty() {
            out += &tags_xml(&self.tags);
        }
        out
    }
}

pub(crate) fn resources(
    store: &IamStore,
    account: &str,
    operation: &str,
    q: &QueryRequest,
) -> ResourceScope {
    let mut scope = ResourceScope::for_operation(account, operation, q);
    let records = store.records.read().unwrap();
    match operation {
        "CreateWorkloadIdentityProvider" => {
            // Count/uniqueness validation reads the bounded account provider collection.
            scope.workload_providers.extend(
                records
                    .workload_providers
                    .keys()
                    .filter(|(a, _)| a == account)
                    .cloned(),
            );
            if let Some(n) = q.get("ProviderName") {
                scope
                    .workload_providers
                    .insert(key(account, &arn(account, "provider", n)));
            }
        }
        "DeleteWorkloadIdentityProvider" => {
            if let Some(a) = q.get("WorkloadIdentityProviderArn") {
                scope.workload_providers.insert(key(account, a));
                scope.workload_deletions.insert(key(account, a));
            }
        }
        "CreateWorkloadIdentityTemplate" => {
            if let Some(n) = q.get("Name") {
                scope
                    .workload_templates
                    .insert(key(account, &arn(account, "template", n)));
            }
            if let Some(a) = q.get("WorkloadIdentityProviderArn") {
                scope.workload_providers.insert(key(account, a));
            }
        }
        "DeleteWorkloadIdentityTemplate" => {
            if let Some(a) = q.get("WorkloadIdentityTemplateArn") {
                scope.workload_templates.insert(key(account, a));
                if let Some(t) = records.workload_templates.get(&key(account, a)) {
                    scope.workload_providers.insert(key(account, &t.provider));
                }
            }
        }
        "PutWorkloadIdentityTemplateAttestationPolicy"
        | "DeleteWorkloadIdentityTemplateAttestationPolicy" => {
            if let Some(a) = q.get("WorkloadIdentityTemplateArn") {
                scope.workload_templates.insert(key(account, a));
            }
        }
        _ => {}
    }
    scope
}

pub(crate) fn dispatch(
    store: &IamStore,
    account: &str,
    operation: &str,
    q: &QueryRequest,
) -> OpResult {
    match operation {
        "CreateWorkloadIdentityProvider" => create_provider(store, account, q),
        "GetWorkloadIdentityProvider" => {
            let a = required(q, "WorkloadIdentityProviderArn")?;
            let r = store.records.read().unwrap();
            Ok(r.workload_providers
                .get(&key(account, a))
                .ok_or_else(absent)?
                .xml(false))
        }
        "ListWorkloadIdentityProviders" => {
            scope(q)?;
            let r = store.records.read().unwrap();
            page(
                q,
                "WorkloadIdentityProviders",
                r.workload_providers
                    .iter()
                    .filter(|((a, _), _)| a == account)
                    .map(|((_, a), p)| (a, p.xml(true))),
            )
        }
        "DeleteWorkloadIdentityProvider" => {
            let a = required(q, "WorkloadIdentityProviderArn")?;
            let mut r = store.records.write().unwrap();
            let p = r
                .workload_providers
                .get(&key(account, a))
                .ok_or_else(absent)?;
            if p.templates != 0 {
                return Err(IamStsError::DeleteConflict(
                    "Workload identity provider still has templates".into(),
                ));
            }
            let task = crate::ids::unique_id("AWPD");
            r.workload_providers.remove(&key(account, a));
            // One retained completion per provider ARN avoids accumulating deletion history.
            r.workload_deletions.insert(
                key(account, a),
                Deletion {
                    task_id: task.clone(),
                },
            );
            Ok(text_el("DeletionTaskId", &task))
        }
        "GetWorkloadIdentityProviderDeletionStatus" => {
            let task = required(q, "DeletionTaskId")?;
            let r = store.records.read().unwrap();
            let ((_, a), _) = r
                .workload_deletions
                .iter()
                .find(|((owner, _), d)| owner == account && d.task_id == task)
                .ok_or_else(absent)?;
            Ok(text_el("WorkloadIdentityProviderArn", a) + &text_el("Status", "SUCCEEDED"))
        }
        "CreateWorkloadIdentityTemplate" => create_template(store, account, q),
        "GetWorkloadIdentityTemplate" => {
            let a = required(q, "WorkloadIdentityTemplateArn")?;
            let r = store.records.read().unwrap();
            Ok(r.workload_templates
                .get(&key(account, a))
                .ok_or_else(absent)?
                .xml(false))
        }
        "ListWorkloadIdentityTemplates" => {
            scope(q)?;
            if q.get_raw("Filter").is_some() {
                return Err(unsupported("ListWorkloadIdentityTemplates.Filter"));
            }
            let a = required(q, "WorkloadIdentityProviderArn")?;
            let r = store.records.read().unwrap();
            if !r.workload_providers.contains_key(&key(account, a)) {
                return Err(absent());
            }
            page(
                q,
                "WorkloadIdentityTemplates",
                r.workload_templates
                    .iter()
                    .filter(|((owner, _), t)| owner == account && t.provider == a)
                    .map(|((_, a), t)| (a, t.xml(true))),
            )
        }
        "DeleteWorkloadIdentityTemplate" => {
            let a = required(q, "WorkloadIdentityTemplateArn")?;
            let mut r = store.records.write().unwrap();
            let t = r
                .workload_templates
                .remove(&key(account, a))
                .ok_or_else(absent)?;
            if let Some(p) = r.workload_providers.get_mut(&key(account, &t.provider)) {
                p.templates = p.templates.saturating_sub(1);
            }
            Ok(text_el("WorkloadIdentityTemplateArn", a) + &text_el("Status", "SUCCEEDED"))
        }
        "GetWorkloadIdentityTemplateAttestationPolicy" => {
            let a = required(q, "WorkloadIdentityTemplateArn")?;
            let r = store.records.read().unwrap();
            let t = r
                .workload_templates
                .get(&key(account, a))
                .ok_or_else(absent)?;
            Ok(text_el("WorkloadIdentityTemplateArn", a)
                + &text_el("AttestationPolicy", t.policy.as_deref().ok_or_else(absent)?))
        }
        "PutWorkloadIdentityTemplateAttestationPolicy"
        | "DeleteWorkloadIdentityTemplateAttestationPolicy" => {
            let a = required(q, "WorkloadIdentityTemplateArn")?;
            let mut r = store.records.write().unwrap();
            let t = r
                .workload_templates
                .get_mut(&key(account, a))
                .ok_or_else(absent)?;
            if operation.starts_with("Put") {
                required(q, "AttestationPolicy")?;
                t.policy = policy(q, &t.pattern)?;
            } else {
                t.policy.take().ok_or_else(absent)?;
            }
            Ok(String::new())
        }
        _ => Err(unsupported(operation)),
    }
}
fn create_provider(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    scope(q)?;
    let n = required(q, "ProviderName")?;
    name(n, true)?;
    match required(q, "Scheme")? {
        "NONE" => {}
        "SPIFFE" => return Err(unsupported("Scheme=SPIFFE outbound signers")),
        _ => return Err(invalid("Scheme")),
    }
    if q.get_raw("WorkloadIdentityDomain").is_some() {
        return Err(invalid("WorkloadIdentityDomain"));
    }
    let p = Provider {
        arn: arn(account, "provider", n),
        name: n.into(),
        id: crate::ids::unique_id("AWPA"),
        created: now_iso8601(),
        description: description(q, PROVIDER_DESCRIPTION_LIMIT)?,
        tags: tags(q)?,
        templates: 0,
    };
    let mut r = store.records.write().unwrap();
    if r.workload_providers.contains_key(&key(account, &p.arn)) {
        return Err(IamStsError::EntityAlreadyExists(
            "Workload identity provider already exists".into(),
        ));
    }
    if r.workload_providers
        .keys()
        .filter(|(a, _)| a == account)
        .count()
        >= PROVIDER_LIMIT
    {
        return Err(IamStsError::LimitExceeded(format!(
            "Account supports at most {PROVIDER_LIMIT} workload identity providers"
        )));
    }
    let xml = p.xml(false);
    r.workload_providers.insert(key(account, &p.arn), p);
    Ok(xml)
}
fn create_template(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    scope(q)?;
    if q.has_parameter_prefix("TemplateDefinition") {
        return Err(unsupported("TemplateDefinition"));
    }
    let n = required(q, "Name")?;
    name(n, false)?;
    let pattern = required(q, "PathPattern")?;
    variables(pattern)?;
    let t = Template {
        arn: arn(account, "template", n),
        name: n.into(),
        id: crate::ids::unique_id("AWTA"),
        created: now_iso8601(),
        provider: required(q, "WorkloadIdentityProviderArn")?.into(),
        description: description(q, TEMPLATE_DESCRIPTION_LIMIT)?,
        prefix: prefix(q)?,
        pattern: pattern.into(),
        policy: policy(q, pattern)?,
        tags: tags(q)?,
    };
    let mut r = store.records.write().unwrap();
    if r.workload_templates.contains_key(&key(account, &t.arn)) {
        return Err(IamStsError::EntityAlreadyExists(
            "Workload identity template already exists".into(),
        ));
    }
    let p = r
        .workload_providers
        .get_mut(&key(account, &t.provider))
        .ok_or_else(absent)?;
    p.templates += 1;
    let mut xml = t.xml(false);
    if let Some(policy) = &t.policy {
        xml += &text_el("AttestationPolicy", policy);
    }
    r.workload_templates.insert(key(account, &t.arn), t);
    Ok(xml)
}
fn page<'a>(
    q: &QueryRequest,
    name: &str,
    entries: impl Iterator<Item = (&'a String, String)>,
) -> OpResult {
    let max = match q.get_raw("MaxItems") {
        None => DEFAULT_PAGE,
        Some(v) => v
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=PAGE_LIMIT).contains(v))
            .ok_or_else(|| invalid("MaxItems"))?,
    };
    let marker = q.get_raw("Marker");
    if marker.is_some_and(|v| v.is_empty() || v.len() > MARKER_LIMIT) {
        return Err(invalid("Marker"));
    }
    let mut iter = entries.filter(|(a, _)| marker.is_none_or(|m| a.as_str() > m));
    let mut body = String::new();
    let mut last = None;
    for _ in 0..max {
        let Some((a, xml)) = iter.next() else {
            break;
        };
        body += &format!("<member>{xml}</member>");
        last = Some(a);
    }
    let more = iter.next().is_some();
    let mut out = format!("<{name}>{body}</{name}><IsTruncated>{more}</IsTruncated>");
    if more {
        if let Some(last) = last {
            out += &text_el("Marker", last);
        }
    }
    Ok(out)
}

pub(crate) fn slr_arn(account: &str) -> String {
    format!("arn:aws:iam::{account}:role/aws-service-role/{ATHENA_SERVICE}/{ATHENA_ROLE}")
}
pub(crate) fn create_service_linked_role(
    store: &IamStore,
    account: &str,
    q: &QueryRequest,
) -> OpResult {
    let service = required(q, "AWSServiceName")?;
    if service != ATHENA_SERVICE {
        return Err(unsupported("CreateServiceLinkedRole.AWSServiceName"));
    }
    if q.get_raw("CustomSuffix").is_some() {
        return Err(unsupported("CreateServiceLinkedRole.CustomSuffix"));
    }
    let role=IamRole{role_name:ATHENA_ROLE.into(),role_id:crate::ids::unique_id(crate::ids::ROLE),arn:slr_arn(account),path:format!("/aws-service-role/{ATHENA_SERVICE}/"),create_date:now_iso8601(),assume_role_policy_document:serde_json::json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":ATHENA_SERVICE},"Action":"sts:AssumeRole"}]}).to_string(),description:description(q,ROLE_DESCRIPTION_LIMIT)?,max_session_duration:SERVICE_LINKED_ROLE_SESSION_SECONDS,tags:BTreeMap::new(),attached_policies:vec![],inline_policies:BTreeMap::new(),permission_boundary:None};
    match store.create_role(account, role) {
        Created::Inserted(r) => Ok(r.xml()),
        Created::AlreadyExists => Err(invalid("service-linked role already exists")),
    }
}

pub(crate) fn authorization_target(
    store: &IamStore,
    account: &str,
    operation: &str,
    q: &QueryRequest,
) -> Result<(String, BTreeMap<String, String>), IamStsError> {
    let r = store.records.read().unwrap();
    match operation {
        "CreateWorkloadIdentityProvider" => Ok((
            arn(account, "provider", required(q, "ProviderName")?),
            BTreeMap::new(),
        )),
        "CreateWorkloadIdentityTemplate" => Ok((
            arn(account, "template", q.get("Name").unwrap_or("*")),
            BTreeMap::new(),
        )),
        "ListWorkloadIdentityProviders" | "GetWorkloadIdentityProviderDeletionStatus" => {
            Ok(("*".into(), BTreeMap::new()))
        }
        "GetWorkloadIdentityProvider"
        | "DeleteWorkloadIdentityProvider"
        | "ListWorkloadIdentityTemplates" => {
            let a = required(q, "WorkloadIdentityProviderArn")?;
            Ok((
                a.into(),
                r.workload_providers
                    .get(&key(account, a))
                    .map(|p| p.tags.clone())
                    .unwrap_or_default(),
            ))
        }
        "GetWorkloadIdentityTemplate"
        | "DeleteWorkloadIdentityTemplate"
        | "PutWorkloadIdentityTemplateAttestationPolicy"
        | "GetWorkloadIdentityTemplateAttestationPolicy"
        | "DeleteWorkloadIdentityTemplateAttestationPolicy" => {
            let a = required(q, "WorkloadIdentityTemplateArn")?;
            Ok((
                a.into(),
                r.workload_templates
                    .get(&key(account, a))
                    .map(|t| t.tags.clone())
                    .unwrap_or_default(),
            ))
        }
        _ => Err(unsupported(operation)),
    }
}
pub(crate) fn authorization_context(
    store: &IamStore,
    account: &str,
    operation: &str,
    q: &QueryRequest,
    context: &mut BTreeMap<String, Vec<String>>,
) {
    if operation.starts_with("Create") {
        let pairs = q.tags("Tags.member");
        for (k, v) in &pairs {
            context.insert(
                format!("aws:requesttag/{}", k.to_lowercase()),
                vec![v.clone()],
            );
        }
        if !pairs.is_empty() {
            context.insert(
                "aws:tagkeys".into(),
                pairs.into_iter().map(|(k, _)| k).collect(),
            );
        }
    }
    let prefix = if operation == "CreateWorkloadIdentityTemplate" {
        q.get("PathPrefix").map(str::to_owned)
    } else {
        q.get("WorkloadIdentityTemplateArn").and_then(|a| {
            store
                .records
                .read()
                .unwrap()
                .workload_templates
                .get(&key(account, a))
                .and_then(|t| t.prefix.clone())
        })
    };
    if let Some(prefix) = prefix {
        context.insert("iam:workloadidentitypathprefix".into(), vec![prefix]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    const ACCOUNT: &str = "111122223333";
    fn call(store: &IamStore, operation: &str, query: &str) -> OpResult {
        let q = QueryRequest::parse(query.as_bytes());
        if operation.starts_with("Get") || operation.starts_with("List") {
            return dispatch(store, ACCOUNT, operation, &q);
        }
        store.transact_resources_with_scope(
            |store| resources(store, ACCOUNT, operation, &q),
            |staged| dispatch(staged, ACCOUNT, operation, &q),
        )
    }
    #[test]
    fn providers_templates_and_delete_conflicts_survive_restart() {
        // AWS IAM API CreateWorkloadIdentityProvider/CreateWorkloadIdentityTemplate and DeleteWorkloadIdentityProvider.
        let root = std::env::temp_dir().join(format!("iam-workload-{}", uuid::Uuid::new_v4()));
        let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            crate::persistence::IamPersistence::with_cipher(
                db.clone(),
                locallycloud_state::StateCipher::with_key(&[27; 32]),
            )
            .unwrap(),
        );
        let store = IamStore::durable(persistence.clone()).unwrap();
        let p = arn(ACCOUNT, "provider", "payments");
        let t = arn(ACCOUNT, "template", "checkout");
        call(
            &store,
            "CreateWorkloadIdentityProvider",
            "ProviderName=payments&Scheme=NONE",
        )
        .unwrap();
        let policy=serde_json::json!({"Statement":{"Effect":"Allow","Principal":{"Service":"pods.eks.amazonaws.com"},"Action":"sts:IssueWorkloadIdentityContext"}}).to_string();
        call(&store,"CreateWorkloadIdentityTemplate",&format!("Name=checkout&WorkloadIdentityProviderArn={p}&PathPrefix=team&PathPattern=eks/{{aws:WorkloadAttestation/aws/eks/Namespace}}&AttestationPolicy={policy}")).unwrap();
        assert!(matches!(
            call(
                &store,
                "DeleteWorkloadIdentityProvider",
                &format!("WorkloadIdentityProviderArn={p}")
            ),
            Err(IamStsError::DeleteConflict(_))
        ));
        drop(store);
        let restored = IamStore::durable(persistence).unwrap();
        let xml = call(
            &restored,
            "GetWorkloadIdentityTemplate",
            &format!("WorkloadIdentityTemplateArn={t}"),
        )
        .unwrap();
        assert!(xml.contains("<PathPrefix>team</PathPrefix>"));
        assert!(!xml.contains("<AttestationPolicy>"));
        assert!(call(
            &restored,
            "GetWorkloadIdentityTemplateAttestationPolicy",
            &format!("WorkloadIdentityTemplateArn={t}")
        )
        .unwrap()
        .contains("<AttestationPolicy>"));
        call(
            &restored,
            "DeleteWorkloadIdentityTemplateAttestationPolicy",
            &format!("WorkloadIdentityTemplateArn={t}"),
        )
        .unwrap();
        assert!(matches!(
            call(
                &restored,
                "GetWorkloadIdentityTemplateAttestationPolicy",
                &format!("WorkloadIdentityTemplateArn={t}")
            ),
            Err(IamStsError::NoSuchEntity(_))
        ));
        call(
            &restored,
            "DeleteWorkloadIdentityTemplate",
            &format!("WorkloadIdentityTemplateArn={t}"),
        )
        .unwrap();
        let task = call(
            &restored,
            "DeleteWorkloadIdentityProvider",
            &format!("WorkloadIdentityProviderArn={p}"),
        )
        .unwrap();
        let task = task
            .strip_prefix("<DeletionTaskId>")
            .unwrap()
            .strip_suffix("</DeletionTaskId>")
            .unwrap();
        assert!(call(
            &restored,
            "GetWorkloadIdentityProviderDeletionStatus",
            &format!("DeletionTaskId={task}")
        )
        .unwrap()
        .contains("<Status>SUCCEEDED</Status>"));
        drop(restored);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn invalid_inputs_and_unsupported_issuance_material_leave_no_resources() {
        let store = IamStore::new();
        for q in ["ProviderName=bad/name&Scheme=NONE","ProviderName=bad&Scheme=NONE&WorkloadIdentityDomain=domain","ProviderName=bad&Scheme=NONE&Tags.member.1.Key=team","ProviderName=bad&Scheme=NONE&Tags.member.1.Key=team&Tags.member.1.Value=a&Tags.member.2.Key=Team&Tags.member.2.Value=b","ProviderName=bad&Scheme=SPIFFE&WorkloadIdentityDomain=example.com","ProviderName=bad&Scheme=NONE&ResourceScope=ORGANIZATION"] {
            assert!(call(&store,"CreateWorkloadIdentityProvider",q).is_err(),"{q}");
        }
        assert!(!store.has_resources(ACCOUNT));
        assert!(!call(&store, "ListWorkloadIdentityProviders", "")
            .unwrap()
            .contains("<member>"));
    }
    #[test]
    fn account_isolation_pagination_and_recreated_ids() {
        let store = IamStore::new();
        for n in ["a", "b", "c"] {
            call(
                &store,
                "CreateWorkloadIdentityProvider",
                &format!("ProviderName={n}&Scheme=NONE"),
            )
            .unwrap();
        }
        let one = call(&store, "ListWorkloadIdentityProviders", "MaxItems=1").unwrap();
        assert_eq!(one.matches("<member>").count(), 1);
        assert!(one.contains("<IsTruncated>true</IsTruncated>"));
        let next = call(
            &store,
            "ListWorkloadIdentityProviders",
            &format!("MaxItems=1&Marker={}", arn(ACCOUNT, "provider", "a")),
        )
        .unwrap();
        assert!(next.contains("<ProviderName>b</ProviderName>"));
        let q = QueryRequest::parse(
            format!(
                "WorkloadIdentityProviderArn={}",
                arn(ACCOUNT, "provider", "a")
            )
            .as_bytes(),
        );
        assert!(matches!(
            dispatch(&store, "444455556666", "GetWorkloadIdentityProvider", &q),
            Err(IamStsError::NoSuchEntity(_))
        ));
        assert!(!dispatch(
            &store,
            "444455556666",
            "ListWorkloadIdentityProviders",
            &QueryRequest::parse(b"")
        )
        .unwrap()
        .contains("<member>"));
        let before = call(
            &store,
            "GetWorkloadIdentityProvider",
            &format!(
                "WorkloadIdentityProviderArn={}",
                arn(ACCOUNT, "provider", "a")
            ),
        )
        .unwrap();
        call(
            &store,
            "DeleteWorkloadIdentityProvider",
            &format!(
                "WorkloadIdentityProviderArn={}",
                arn(ACCOUNT, "provider", "a")
            ),
        )
        .unwrap();
        let after = call(
            &store,
            "CreateWorkloadIdentityProvider",
            "ProviderName=a&Scheme=NONE",
        )
        .unwrap();
        assert_ne!(before, after);
    }
    #[test]
    fn path_pattern_cannot_embed_segments_or_traverse() {
        for bad in [
            "plain",
            "{x}/..",
            "prefix/{x}suffix",
            "{x",
            "{x}//name",
            "{x}/../foo",
            "{{x}}",
        ] {
            assert!(variables(bad).is_err(), "{bad}");
        }
        assert_eq!(
            variables("eks/{aws:WorkloadAttestation/aws/eks/ClusterName}").unwrap(),
            vec!["aws:WorkloadAttestation/aws/eks/ClusterName"]
        );
    }
}
