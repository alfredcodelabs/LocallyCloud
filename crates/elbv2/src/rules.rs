//! HTTP listener rules and their durable target group associations.
use super::*;

const MAX_RULES_PER_ALB: usize = 100;
const MAX_PRIORITY: u16 = 50_000;
const MAX_VALUES_PER_CONDITION: usize = 3;
const MAX_VALUES_PER_RULE: usize = 5;
const MAX_WILDCARDS_PER_RULE: usize = 5;
const MAX_PATTERN_BYTES: usize = 128;

pub(super) type Rules = BTreeMap<u16, ListenerRule>;

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ListenerRule {
    arn: String,
    pub(super) target_group_arn: String,
    conditions: Vec<Condition>,
    #[serde(default)]
    forward_config: bool,
    #[serde(default)]
    weight: Option<u16>,
}

#[derive(Clone, Serialize, Deserialize)]
enum Condition {
    HostHeader(Vec<String>),
    PathPattern(Vec<String>),
}

impl Condition {
    fn parts(&self) -> (&'static str, &'static str, &[String]) {
        match self {
            Self::HostHeader(values) => ("host-header", "HostHeaderConfig", values),
            Self::PathPattern(values) => ("path-pattern", "PathPatternConfig", values),
        }
    }

    fn matches(&self, host: &str, path: &str) -> bool {
        let (candidate, case_sensitive) = match self {
            Self::HostHeader(_) if host.is_empty() => return false,
            Self::HostHeader(_) => (host, false),
            Self::PathPattern(_) => (path, true),
        };
        self.parts().2.iter().any(|pattern| {
            wildcard_matches(pattern.as_bytes(), candidate.as_bytes(), case_sensitive)
        })
    }

    fn xml(&self) -> String {
        let (name, config, values) = self.parts();
        let values = values
            .iter()
            .map(|value| format!("<member>{}</member>", xml(value)))
            .collect::<String>();
        format!("<member><Field>{name}</Field><Values>{values}</Values><{config}><Values>{values}</Values></{config}></member>")
    }
}

impl ListenerRule {
    pub(super) fn matches(&self, host: &str, path: &str) -> bool {
        self.conditions
            .iter()
            .all(|condition| condition.matches(host, path))
    }

    fn xml(&self, priority: Option<u16>) -> String {
        let is_default = priority.is_none();
        let priority = priority.map_or_else(|| "default".into(), |p| p.to_string());
        let conditions = self
            .conditions
            .iter()
            .map(Condition::xml)
            .collect::<String>();
        let target = xml(&self.target_group_arn);
        let forward = if self.forward_config {
            let weight = self
                .weight
                .map_or_else(String::new, |value| format!("<Weight>{value}</Weight>"));
            format!("<ForwardConfig><TargetGroups><member><TargetGroupArn>{target}</TargetGroupArn>{weight}</member></TargetGroups></ForwardConfig>")
        } else {
            String::new()
        };
        format!("<member><RuleArn>{}</RuleArn><Priority>{priority}</Priority><Conditions>{conditions}</Conditions><Actions><member><Type>forward</Type><TargetGroupArn>{target}</TargetGroupArn><Order>1</Order>{forward}</member></Actions><IsDefault>{is_default}</IsDefault></member>", xml(&self.arn))
    }
}

fn wildcard_matches(mut pattern: &[u8], mut value: &[u8], case_sensitive: bool) -> bool {
    let mut retry = None;
    while let Some((&candidate, rest)) = value.split_first() {
        match pattern.split_first() {
            Some((&b'*', remaining)) => {
                retry = Some((remaining, value));
                pattern = remaining;
            }
            Some((&expected, remaining))
                if expected == b'?'
                    || if case_sensitive {
                        expected == candidate
                    } else {
                        expected.eq_ignore_ascii_case(&candidate)
                    } =>
            {
                pattern = remaining;
                value = rest;
            }
            _ => match retry {
                Some((remaining, [_, suffix @ ..])) => {
                    pattern = remaining;
                    value = suffix;
                    retry = Some((remaining, suffix));
                }
                _ => return false,
            },
        }
    }
    pattern.iter().all(|byte| *byte == b'*')
}

fn listener_not_found() -> Error {
    Error::new("ListenerNotFound", "Listener not found")
}

fn rule_not_found() -> Error {
    Error::new("RuleNotFound", "Rule not found")
}

fn duplicate_priority() -> Error {
    Error::new("PriorityInUse", "Rule priority is already in use")
}

fn priority(raw: &str) -> Result<u16, Error> {
    raw.parse::<u16>()
        .ok()
        .filter(|n| (1..=MAX_PRIORITY).contains(n))
        .ok_or_else(|| Error::invalid("Invalid rule priority"))
}

fn listener_rule_arn(listener: &str, suffix: &str) -> Result<String, Error> {
    let (prefix, resource) = listener
        .split_once(":listener/app/")
        .ok_or_else(listener_not_found)?;
    Ok(format!("{prefix}:listener-rule/app/{resource}/{suffix}"))
}

fn default_rule(listener: &Listener) -> Result<ListenerRule, Error> {
    let suffix = listener
        .arn
        .rsplit('/')
        .next()
        .ok_or_else(listener_not_found)?;
    Ok(ListenerRule {
        arn: listener_rule_arn(&listener.arn, suffix)?,
        target_group_arn: listener.target_group_arn.clone(),
        conditions: Vec::new(),
        forward_config: false,
        weight: None,
    })
}

fn validate_conditions(conditions: &[Condition]) -> Result<(), Error> {
    let mut fields = BTreeSet::new();
    let mut values_count = 0;
    let mut wildcards = 0;
    if conditions.is_empty() {
        return Err(Error::invalid("At least one rule condition is required"));
    }
    for condition in conditions {
        let (field, _, values) = condition.parts();
        if !fields.insert(field) || !(1..=MAX_VALUES_PER_CONDITION).contains(&values.len()) {
            return Err(Error::invalid("Invalid rule condition count"));
        }
        values_count += values.len();
        for value in values {
            let valid = match condition {
                Condition::HostHeader(_) => {
                    value.rsplit_once('.').is_some_and(|(prefix, suffix)| {
                        !prefix.is_empty()
                            && !suffix.is_empty()
                            && suffix.bytes().all(|byte| byte.is_ascii_alphabetic())
                            && prefix
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"-.*?".contains(&byte))
                    })
                }
                Condition::PathPattern(_) => {
                    value.starts_with('/')
                        && value.bytes().all(|byte| {
                            byte.is_ascii_alphanumeric() || b"_-$./~\"'&@:+*?".contains(&byte)
                        })
                }
            };
            if value.len() > MAX_PATTERN_BYTES || !valid {
                return Err(Error::invalid("Invalid rule condition pattern"));
            }
            wildcards += value.bytes().filter(|byte| b"*?".contains(byte)).count();
        }
    }
    if values_count > MAX_VALUES_PER_RULE || wildcards > MAX_WILDCARDS_PER_RULE {
        return Err(Error::invalid(
            "Too many rule condition values or wildcards",
        ));
    }
    Ok(())
}

struct RuleChanges {
    conditions: Option<Vec<Condition>>,
    forward: Option<(String, bool, Option<u16>)>,
}

impl RuleChanges {
    fn parse(q: &Query, selector: &[&str]) -> Result<Self, Error> {
        const TYPE: &str = "Actions.member.1.Type";
        const ORDER: &str = "Actions.member.1.Order";
        const DIRECT: &str = "Actions.member.1.TargetGroupArn";
        const TARGET: &str = "Actions.member.1.ForwardConfig.TargetGroups.member.1.TargetGroupArn";
        const WEIGHT: &str = "Actions.member.1.ForwardConfig.TargetGroups.member.1.Weight";
        const STICKINESS: &str =
            "Actions.member.1.ForwardConfig.TargetGroupStickinessConfig.Enabled";
        let mut allowed = vec![
            "Action", "Version", TYPE, ORDER, DIRECT, TARGET, WEIGHT, STICKINESS,
        ];
        allowed.extend_from_slice(selector);
        let mut prefixes = Vec::new();
        for index in 1..=2 {
            let prefix = format!("Conditions.member.{index}");
            prefixes.push((
                format!("{prefix}.Field"),
                format!("{prefix}.Values.member"),
                format!("{prefix}.HostHeaderConfig.Values.member"),
                format!("{prefix}.PathPatternConfig.Values.member"),
            ));
        }
        let mut lists = Vec::new();
        for (field, generic, host, path) in &prefixes {
            allowed.push(field.as_str());
            lists.extend([generic.as_str(), host.as_str(), path.as_str()]);
        }
        q.only_list(&allowed, &lists)?;
        let mut conditions = Vec::new();
        for (field, generic, host, path) in prefixes {
            let legacy = q.list(&generic)?;
            let hosts = q.list(&host)?;
            let paths = q.list(&path)?;
            let condition = match q.get(&field) {
                Some("host-header")
                    if paths.is_empty() && (hosts.is_empty() || legacy.is_empty()) =>
                {
                    Condition::HostHeader(if hosts.is_empty() { legacy } else { hosts })
                }
                Some("path-pattern")
                    if hosts.is_empty() && (paths.is_empty() || legacy.is_empty()) =>
                {
                    Condition::PathPattern(if paths.is_empty() { legacy } else { paths })
                }
                None if legacy.is_empty() && hosts.is_empty() && paths.is_empty() => continue,
                _ => return Err(Error::invalid("Unsupported or conflicting rule condition")),
            };
            if conditions.is_empty() && field.starts_with("Conditions.member.2.") {
                return Err(Error::invalid("Noncontiguous conditions"));
            }
            conditions.push(condition);
        }
        let conditions = if conditions.is_empty() {
            None
        } else {
            validate_conditions(&conditions)?;
            Some(conditions)
        };
        let forward = if [TYPE, ORDER, DIRECT, TARGET, WEIGHT, STICKINESS]
            .into_iter()
            .any(|key| q.get(key).is_some())
        {
            let direct = q.get(DIRECT);
            let nested = q.get(TARGET);
            let weight = q
                .get(WEIGHT)
                .map(|raw| {
                    raw.parse::<u16>()
                        .ok()
                        .filter(|n| (1..=999).contains(n))
                        .ok_or_else(|| Error::invalid("Invalid target group weight"))
                })
                .transpose()?;
            if q.get(TYPE) != Some("forward")
                || !matches!(q.get(ORDER), None | Some("1"))
                || !matches!(q.get(STICKINESS), None | Some("false"))
                || direct.zip(nested).is_some_and(|(a, b)| a != b)
                || (nested.is_none() && (weight.is_some() || q.get(STICKINESS).is_some()))
            {
                return Err(Error::new(
                    "InvalidLoadBalancerAction",
                    "A single forward target group is supported",
                ));
            }
            let target = direct
                .or(nested)
                .filter(|arn| !arn.is_empty())
                .ok_or_else(|| Error::invalid("Forward target group is required"))?;
            Some((target.into(), nested.is_some(), weight))
        } else {
            None
        };
        Ok(Self {
            conditions,
            forward,
        })
    }
}

fn validate_target(groups: Option<&Groups>, lb: &LoadBalancer, arn: &str) -> Result<(), Error> {
    let group = groups
        .and_then(|items| items.values().find(|group| group.arn == arn))
        .ok_or_else(Error::not_found)?;
    if group.vpc_id != lb.network.vpc_id || group.target_type != "ip" {
        return Err(Error::invalid(
            "Rule requires an IP target group in the load balancer VPC",
        ));
    }
    if group
        .associated_lb
        .as_deref()
        .is_some_and(|owner| owner != lb.arn)
    {
        return Err(Error::new(
            "TargetGroupAssociationLimit",
            "Target group is associated with another load balancer",
        ));
    }
    Ok(())
}

impl LoadBalancer {
    pub(super) fn refresh_rule_groups(&self, groups: Option<&mut Groups>) {
        let Some(groups) = groups else { return };
        let mut targets = BTreeSet::new();
        for listener in self.listeners.values() {
            targets.insert(listener.target_group_arn.clone());
            let rules = listener
                .rules
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            targets.extend(rules.values().map(|rule| rule.target_group_arn.clone()));
        }
        for group in groups.values_mut() {
            if targets.contains(&group.arn) {
                group.associated_lb = Some(self.arn.clone());
            } else if group.associated_lb.as_deref() == Some(&self.arn) {
                group.associated_lb = None;
            }
        }
    }
}

fn rule_location(
    albs: &BTreeMap<String, LoadBalancer>,
    arn: &str,
) -> Result<(String, u16, Option<u16>), Error> {
    for (name, lb) in albs {
        for (&port, listener) in &lb.listeners {
            if default_rule(listener)?.arn == arn {
                return Ok((name.clone(), port, None));
            }
            let rules = listener.rules.lock().map_err(|_| Error::internal())?;
            if let Some((&priority, _)) = rules.iter().find(|(_, rule)| rule.arn == arn) {
                return Ok((name.clone(), port, Some(priority)));
            }
        }
    }
    Err(rule_not_found())
}

pub(super) fn priority_updates(q: &Query) -> Result<Vec<(String, u16)>, Error> {
    let mut fields = BTreeMap::new();
    for key in q.params.keys() {
        if ["Version", "Action"].contains(&key.as_str()) {
            continue;
        }
        let (index, field) = key
            .strip_prefix("RulePriorities.member.")
            .and_then(|value| value.split_once('.'))
            .ok_or_else(|| Error::invalid("Unsupported Query parameter"))?;
        let number = index
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=MAX_RULES_PER_ALB).contains(n) && index == n.to_string())
            .ok_or_else(|| Error::invalid("Invalid rule priority index"))?;
        if !matches!(field, "RuleArn" | "Priority") {
            return Err(Error::invalid("Unsupported rule priority parameter"));
        }
        fields
            .entry(number)
            .or_insert_with(BTreeSet::new)
            .insert(field);
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for (expected, (index, members)) in (1..).zip(fields) {
        if expected != index || members.len() != 2 {
            return Err(Error::invalid("Missing rule priority entry"));
        }
        let prefix = format!("RulePriorities.member.{index}");
        let arn = q.required(&format!("{prefix}.RuleArn"))?;
        if !seen.insert(arn) {
            return Err(Error::invalid("Duplicate rule ARN"));
        }
        result.push((
            arn.to_owned(),
            priority(q.required(&format!("{prefix}.Priority"))?)?,
        ));
    }
    if result.is_empty() {
        return Err(Error::invalid("Rule priorities are required"));
    }
    Ok(result)
}

fn rules_xml(action: &str, body: &str, req: &ServiceRequest) -> String {
    envelope(action, &format!("<Rules>{body}</Rules>"), &req.request_id)
}

impl Elbv2Handler {
    fn replace_listener_rules(
        &self,
        scope: &Scope,
        lb: &LoadBalancer,
        listener: &Listener,
        groups: Option<&mut Groups>,
        next: Rules,
    ) -> Result<(), Error> {
        for rule in next.values() {
            validate_target(groups.as_deref(), lb, &rule.target_group_arn)?;
        }
        if let Some(persistence) = &self.persistence {
            let mut saved = SavedAlb::from_alb(lb);
            let saved_listener = saved
                .listeners
                .iter_mut()
                .find(|entry| entry.port == listener.port)
                .ok_or_else(Error::internal)?;
            saved_listener.rules = next.clone();
            persistence.save(scope, "alb", &lb.name, &saved)?;
        }
        *listener.rules.lock().map_err(|_| Error::internal())? = next;
        lb.refresh_rule_groups(groups);
        Ok(())
    }

    pub(super) fn restore_listener_rules(
        &self,
        scope: &Scope,
        name: &str,
        port: u16,
        next: Rules,
    ) -> Result<(), Error> {
        let mut group_state = self.groups.lock().map_err(|_| Error::internal())?;
        let albs = self.albs.lock().map_err(|_| Error::internal())?;
        let lb = albs
            .load_balancers
            .get(scope)
            .and_then(|items| items.get(name))
            .ok_or_else(listener_not_found)?;
        let listener = lb.listeners.get(&port).ok_or_else(listener_not_found)?;
        let prefix = listener_rule_arn(&listener.arn, "")?;
        let default = default_rule(listener)?;
        let mut ids = BTreeSet::new();
        if next.len() > MAX_RULES_PER_ALB {
            return Err(Error::invalid("Too many restored listener rules"));
        }
        for (&priority, rule) in &next {
            if !(1..=MAX_PRIORITY).contains(&priority)
                || !ids.insert(&rule.arn)
                || rule.arn == default.arn
                || !rule.arn.strip_prefix(&prefix).is_some_and(|suffix| {
                    suffix.len() == 16 && suffix.bytes().all(|b| b.is_ascii_hexdigit())
                })
            {
                return Err(Error::invalid("Invalid restored listener rule"));
            }
            validate_conditions(&rule.conditions)?;
        }
        self.replace_listener_rules(scope, lb, listener, group_state.get_mut(scope), next)
    }

    pub(super) fn create_rule(&self, req: &ServiceRequest, q: &Query) -> Result<String, Error> {
        let changes = RuleChanges::parse(q, &["ListenerArn", "Priority"])?;
        let listener_arn = q.required("ListenerArn")?;
        let priority = priority(q.required("Priority")?)?;
        let conditions = changes
            .conditions
            .ok_or_else(|| Error::invalid("Rule conditions are required"))?;
        let (target_group_arn, forward_config, weight) = changes
            .forward
            .ok_or_else(|| Error::invalid("Rule action is required"))?;
        let scope = (req.account_id.clone(), req.region.clone());
        let mut groups = self.groups.lock().map_err(|_| Error::internal())?;
        let state = self.albs.lock().map_err(|_| Error::internal())?;
        let (lb, listener) = state
            .load_balancers
            .get(&scope)
            .into_iter()
            .flat_map(|items| items.values())
            .find_map(|lb| {
                lb.listeners
                    .values()
                    .find(|listener| listener.arn == listener_arn)
                    .map(|listener| (lb, listener))
            })
            .ok_or_else(listener_not_found)?;
        let mut count = 0;
        for other in lb.listeners.values() {
            count += other.rules.lock().map_err(|_| Error::internal())?.len();
        }
        if count >= MAX_RULES_PER_ALB {
            return Err(Error::new(
                "TooManyRules",
                "Load balancer rule limit exceeded",
            ));
        }
        let mut next = listener
            .rules
            .lock()
            .map_err(|_| Error::internal())?
            .clone();
        if next.contains_key(&priority) {
            return Err(duplicate_priority());
        }
        let suffix = Uuid::new_v4().simple().to_string();
        let rule = ListenerRule {
            arn: listener_rule_arn(listener_arn, &suffix[..16])?,
            target_group_arn,
            conditions,
            forward_config,
            weight,
        };
        let body = rule.xml(Some(priority));
        next.insert(priority, rule);
        self.replace_listener_rules(&scope, lb, listener, groups.get_mut(&scope), next)?;
        Ok(rules_xml("CreateRule", &body, req))
    }

    pub(super) fn describe_rules(&self, req: &ServiceRequest, q: &Query) -> Result<String, Error> {
        q.only_list(
            &["Action", "Version", "ListenerArn", "Marker", "PageSize"],
            &["RuleArns.member"],
        )?;
        let arn = q.get("ListenerArn");
        let ids = q.list("RuleArns.member")?;
        if arn.is_some() != ids.is_empty() {
            return Err(Error::invalid("Specify listener ARN or rule ARNs"));
        }
        let scope = (req.account_id.clone(), req.region.clone());
        let state = self.albs.lock().map_err(|_| Error::internal())?;
        let albs = state.load_balancers.get(&scope);
        let mut selected = Vec::new();
        if let Some(arn) = arn {
            let listener = albs
                .into_iter()
                .flat_map(|items| items.values())
                .flat_map(|lb| lb.listeners.values())
                .find(|listener| listener.arn == arn)
                .ok_or_else(listener_not_found)?;
            let rules = listener.rules.lock().map_err(|_| Error::internal())?;
            selected.extend(
                rules
                    .iter()
                    .map(|(&priority, rule)| rule.xml(Some(priority))),
            );
            selected.push(default_rule(listener)?.xml(None));
        } else {
            let albs = albs.ok_or_else(rule_not_found)?;
            for id in ids {
                let (name, port, priority) = rule_location(albs, &id)?;
                let listener = albs
                    .get(&name)
                    .and_then(|lb| lb.listeners.get(&port))
                    .ok_or_else(rule_not_found)?;
                let item = match priority {
                    Some(priority) => listener
                        .rules
                        .lock()
                        .map_err(|_| Error::internal())?
                        .get(&priority)
                        .ok_or_else(rule_not_found)?
                        .xml(Some(priority)),
                    None => default_rule(listener)?.xml(None),
                };
                selected.push(item);
            }
        }
        let start = page_marker(q, "rule:")?;
        if start > selected.len() {
            return Err(Error::invalid("Invalid marker"));
        }
        let end = start.saturating_add(page_size(q)?).min(selected.len());
        let next = if end < selected.len() {
            format!("<NextMarker>rule:{end}</NextMarker>")
        } else {
            String::new()
        };
        Ok(envelope(
            "DescribeRules",
            &format!("<Rules>{}</Rules>{next}", selected[start..end].concat()),
            &req.request_id,
        ))
    }

    pub(super) fn modify_rule(&self, req: &ServiceRequest, q: &Query) -> Result<String, Error> {
        let changes = RuleChanges::parse(q, &["RuleArn"])?;
        let arn = q.required("RuleArn")?;
        self.change_rules(req, arn, |next, priority| {
            let priority = priority.ok_or_else(|| {
                Error::new(
                    "OperationNotPermitted",
                    "ModifyListener is required to change the default rule",
                )
            })?;
            let rule = next.get_mut(&priority).ok_or_else(rule_not_found)?;
            if let Some(conditions) = changes.conditions {
                rule.conditions = conditions;
            }
            if let Some((target, config, weight)) = changes.forward {
                rule.target_group_arn = target;
                rule.forward_config = config;
                rule.weight = weight;
            }
            Ok(rules_xml("ModifyRule", &rule.xml(Some(priority)), req))
        })
    }

    pub(super) fn delete_rule(&self, req: &ServiceRequest, q: &Query) -> Result<String, Error> {
        q.only(&["Version", "Action", "RuleArn"])?;
        let arn = q.required("RuleArn")?;
        self.change_rules(req, arn, |next, priority| {
            let priority = priority.ok_or_else(|| {
                Error::new("OperationNotPermitted", "Cannot delete the default rule")
            })?;
            next.remove(&priority);
            Ok(envelope("DeleteRule", "", &req.request_id))
        })
    }

    pub(super) fn set_rule_priorities(
        &self,
        req: &ServiceRequest,
        updates: &[(String, u16)],
    ) -> Result<String, Error> {
        let (arn, _) = updates.first().ok_or_else(rule_not_found)?;
        self.change_rules(req, arn, |next, _| {
            let mut reordered = Vec::new();
            for (arn, new_priority) in updates {
                let old = next
                    .iter()
                    .find_map(|(&priority, rule)| (rule.arn == *arn).then_some(priority))
                    .ok_or_else(rule_not_found)?;
                let rule = next.remove(&old).ok_or_else(rule_not_found)?;
                reordered.push((*new_priority, rule));
            }
            let mut body = String::new();
            for (priority, rule) in reordered {
                body.push_str(&rule.xml(Some(priority)));
                if next.insert(priority, rule).is_some() {
                    return Err(duplicate_priority());
                }
            }
            Ok(rules_xml("SetRulePriorities", &body, req))
        })
    }

    fn change_rules(
        &self,
        req: &ServiceRequest,
        arn: &str,
        change: impl FnOnce(&mut Rules, Option<u16>) -> Result<String, Error>,
    ) -> Result<String, Error> {
        let scope = (req.account_id.clone(), req.region.clone());
        let mut groups = self.groups.lock().map_err(|_| Error::internal())?;
        let state = self.albs.lock().map_err(|_| Error::internal())?;
        let albs = state
            .load_balancers
            .get(&scope)
            .ok_or_else(rule_not_found)?;
        let (name, port, priority) = rule_location(albs, arn)?;
        let lb = albs.get(&name).ok_or_else(rule_not_found)?;
        let listener = lb.listeners.get(&port).ok_or_else(rule_not_found)?;
        let mut next = listener
            .rules
            .lock()
            .map_err(|_| Error::internal())?
            .clone();
        let result = change(&mut next, priority)?;
        self.replace_listener_rules(&scope, lb, listener, groups.get_mut(&scope), next)?;
        Ok(result)
    }
}
