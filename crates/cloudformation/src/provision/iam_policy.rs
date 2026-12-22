//! Standalone inline IAM policies provisioned through the native IAM Query API.
use super::*;
use std::collections::BTreeSet;

pub(crate) const RESOURCE_TYPE: &str = "AWS::IAM::Policy";
pub(crate) const PROPERTIES: &[&str] =
    &["PolicyName", "PolicyDocument", "Groups", "Roles", "Users"];
pub(super) const MAX_POLICY_NAME_BYTES: usize = 128;
const MAX_POLICY_DOCUMENT_BYTES: usize = 131_072;
const MAX_POLICY_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Entity {
    Role,
    Group,
    User,
}

impl Entity {
    pub(super) fn names(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Role => ("Roles", "RoleName", "Role"),
            Self::Group => ("Groups", "GroupName", "Group"),
            Self::User => ("Users", "UserName", "User"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Attachment<'a> {
    entity: Entity,
    name: &'a str,
    policy: &'a str,
}

struct Policy<'a> {
    name: &'a str,
    document: String,
    attachments: BTreeSet<Attachment<'a>>,
}

pub(super) fn valid_iam_name(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-".contains(&byte))
}

pub(super) fn parsed_policy_document(props: &Value) -> Option<String> {
    let document = props.get("PolicyDocument")?.as_object()?;
    let serialized = serde_json::to_string(document).ok()?;
    (serialized.len() <= MAX_POLICY_DOCUMENT_BYTES).then_some(serialized)
}

impl<'a> Policy<'a> {
    fn parse(logical: &str, props: &'a Value) -> Result<Self, CfnError> {
        ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)?;
        let invalid = |property| {
            CfnError::Validation(format!("{RESOURCE_TYPE} {logical} has invalid {property}"))
        };
        let name = props
            .get("PolicyName")
            .and_then(Value::as_str)
            .filter(|name| valid_iam_name(name, MAX_POLICY_NAME_BYTES))
            .ok_or_else(|| invalid("PolicyName"))?;
        let document = parsed_policy_document(props).ok_or_else(|| invalid("PolicyDocument"))?;
        let mut attachments = BTreeSet::new();
        for entity in [Entity::Role, Entity::Group, Entity::User] {
            let (property, _, _) = entity.names();
            if let Some(values) = props.get(property) {
                for value in values.as_array().ok_or_else(|| invalid(property))? {
                    let target = value
                        .as_str()
                        .filter(|target| valid_iam_name(target, MAX_POLICY_NAME_BYTES))
                        .ok_or_else(|| invalid(property))?;
                    attachments.insert(Attachment {
                        entity,
                        name: target,
                        policy: name,
                    });
                }
            }
        }
        if attachments.is_empty() {
            return Err(invalid("Groups, Roles, or Users"));
        }
        Ok(Self {
            name,
            document,
            attachments,
        })
    }
}

#[derive(Clone, Copy)]
enum Operation<'a> {
    Read,
    Put(&'a str),
    Delete,
}

impl Operation<'_> {
    fn verb(self) -> &'static str {
        match self {
            Self::Read => "Get",
            Self::Put(_) => "Put",
            Self::Delete => "Delete",
        }
    }
}

impl Provisioner {
    pub(super) async fn iam_policy(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let policy = Policy::parse(logical, props)?;
        self.reconcile_inline_policy(logical, None, Some(&policy))
            .await?;
        Ok(ResolvedResource {
            ref_value: policy.name.to_owned(),
            attributes: BTreeMap::from([("Id".into(), uuid::Uuid::new_v4().to_string())]),
        })
    }

    pub(super) async fn update_iam_policy(
        &self,
        logical: &str,
        old: &Value,
        new: &Value,
        current: &ResolvedResource,
    ) -> Result<ResolvedResource, CfnError> {
        let old = Policy::parse(logical, old)?;
        let new = Policy::parse(logical, new)?;
        self.reconcile_inline_policy(logical, Some(&old), Some(&new))
            .await?;
        Ok(ResolvedResource {
            ref_value: new.name.to_owned(),
            attributes: current.attributes.clone(),
        })
    }

    pub(super) async fn delete_iam_policy(
        &self,
        physical: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let policy = Policy::parse(physical, props)?;
        self.reconcile_inline_policy(physical, Some(&policy), None)
            .await
    }

    async fn reconcile_inline_policy(
        &self,
        logical: &str,
        old: Option<&Policy<'_>>,
        new: Option<&Policy<'_>>,
    ) -> Result<(), CfnError> {
        let empty = BTreeSet::new();
        let prior = old.map_or(&empty, |policy| &policy.attachments);
        let next = new.map_or(&empty, |policy| &policy.attachments);
        let changed = old.map(|policy| &policy.document) != new.map(|policy| &policy.document);
        let writes = new
            .into_iter()
            .flat_map(|policy| {
                next.iter()
                    .filter(|target| changed || !prior.contains(target))
                    .map(move |target| (*target, Operation::Put(&policy.document)))
            })
            .chain(
                prior
                    .difference(next)
                    .map(|target| (*target, Operation::Delete)),
            )
            .collect::<Vec<_>>();

        if let [(target, operation)] = writes.as_slice() {
            return self
                .inline_policy_call(logical, *target, *operation)
                .await
                .map(|_| ());
        }

        let mut snapshots = Vec::with_capacity(writes.len());
        let mut snapshot_bytes: usize = 0;
        for (target, _) in &writes {
            let document = self
                .inline_policy_call(logical, *target, Operation::Read)
                .await?;
            snapshot_bytes =
                snapshot_bytes.saturating_add(document.as_ref().map_or(0, String::len));
            if snapshot_bytes > MAX_POLICY_SNAPSHOT_BYTES {
                return Err(CfnError::Unsupported(format!(
                    "{RESOURCE_TYPE} {logical} exceeds the local inline policy snapshot budget"
                )));
            }
            snapshots.push(document);
        }
        for (index, (target, operation)) in writes.iter().enumerate() {
            if let Err(primary) = self.inline_policy_call(logical, *target, *operation).await {
                let mut failures = Vec::new();
                for ((target, _), prior) in writes.iter().zip(&snapshots).take(index).rev() {
                    let revert = prior.as_deref().map_or(Operation::Delete, Operation::Put);
                    if let Err(error) = self.inline_policy_call(logical, *target, revert).await {
                        failures.push(error.to_string());
                    }
                }
                return Err(if failures.is_empty() {
                    primary
                } else {
                    with_cleanup_failure(primary, CfnError::ResourceFailed(failures.join("; ")))
                });
            }
        }
        Ok(())
    }

    async fn inline_policy_call(
        &self,
        logical: &str,
        target: Attachment<'_>,
        operation: Operation<'_>,
    ) -> Result<Option<String>, CfnError> {
        let (_, field, entity) = target.entity.names();
        let action = format!("{}{entity}Policy", operation.verb());
        let mut form = format!(
            "Action={action}&Version=2010-05-08&{field}={}&PolicyName={}",
            enc(target.name),
            enc(target.policy)
        );
        if let Operation::Put(document) = operation {
            form.push_str("&PolicyDocument=");
            form.push_str(&enc(document));
        }
        let (status, body) = self
            .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
            .await?;
        if !(200..300).contains(&status) {
            let code = query_field(&body, "Code");
            let code = code.as_deref().unwrap_or("UnknownError");
            if status == 404 && code == "NoSuchEntity" && !matches!(operation, Operation::Put(_)) {
                return Ok(None);
            }
            return Err(CfnError::ResourceFailed(format!(
                "IAM {action} for {logical} failed ({status}): {code}"
            )));
        }
        if matches!(operation, Operation::Read) {
            let document = query_field(&body, "PolicyDocument").ok_or(CfnError::Internal)?;
            let decoded = percent_encoding::percent_decode_str(&document)
                .decode_utf8()
                .map_err(|_| CfnError::Internal)?;
            return Ok(Some(decoded.into_owned()));
        }
        Ok(None)
    }
}

pub(super) fn query_field<'a>(body: &'a [u8], name: &str) -> Option<std::borrow::Cow<'a, str>> {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(std::str::from_utf8(body).ok()?);
    while let Ok(event) = reader.read_event() {
        match event {
            Event::Start(tag) if tag.local_name().as_ref() == name => {
                return reader
                    .read_text(tag.name())
                    .ok()
                    .map(|text| text.into_inner());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn policy(action: &str) -> Value {
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":"*"}]})
    }

    async fn read(
        provisioner: &Provisioner,
        entity: Entity,
        name: &str,
        policy: &str,
    ) -> Option<Value> {
        provisioner
            .inline_policy_call(
                "Policy",
                Attachment {
                    entity,
                    name,
                    policy,
                },
                Operation::Read,
            )
            .await
            .unwrap()
            .map(|value| serde_json::from_str(&value).unwrap())
    }

    #[tokio::test]
    async fn standalone_policy_has_native_effects_and_restores_prior_attachments_on_failure() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let trust = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow",
            "Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]});
        p.iam_role(
            "Role",
            "stack",
            &json!({"RoleName":"worker","AssumeRolePolicyDocument":trust}),
        )
        .await
        .unwrap();
        for form in [
            "Action=CreateGroup&Version=2010-05-08&GroupName=operators",
            "Action=CreateUser&Version=2010-05-08&UserName=operator",
        ] {
            let (status, _) = p
                .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
                .await
                .unwrap();
            assert_eq!(status, 200);
        }
        let first = policy("sqs:GetQueueUrl");
        let second = policy("sqs:GetQueueAttributes");
        let original = json!({"PolicyName":"access","PolicyDocument":first,
            "Roles":["worker"],"Groups":["operators"],"Users":["operator"]});
        let resource = p.iam_policy("Policy", &original).await.unwrap();
        assert_eq!(resource.ref_value, "access");
        for (entity, name) in [
            (Entity::Role, "worker"),
            (Entity::Group, "operators"),
            (Entity::User, "operator"),
        ] {
            assert_eq!(read(&p, entity, name, "access").await, Some(first.clone()));
        }
        let fail = json!({"PolicyName":"access","PolicyDocument":second,
            "Roles":["worker"],"Groups":["missing-group"],"Users":["operator"]});
        assert!(p
            .update_iam_policy("Policy", &original, &fail, &resource)
            .await
            .is_err());
        assert_eq!(
            read(&p, Entity::Role, "worker", "access").await,
            Some(first.clone())
        );
        assert_eq!(
            read(&p, Entity::Group, "operators", "access").await,
            Some(first)
        );
        let next = json!({"PolicyName":"read-queue","PolicyDocument":second,"Users":["operator"]});
        let updated = p
            .update_iam_policy("Policy", &original, &next, &resource)
            .await
            .unwrap();
        assert_eq!(updated.ref_value, "read-queue");
        assert_eq!(updated.attributes, resource.attributes);
        assert_eq!(
            read(&p, Entity::User, "operator", "read-queue").await,
            Some(second)
        );
        assert_eq!(read(&p, Entity::User, "operator", "access").await, None);
        assert_eq!(read(&p, Entity::Role, "worker", "access").await, None);
        assert_eq!(read(&p, Entity::Group, "operators", "access").await, None);
        for _ in 0..2 {
            p.delete_iam_policy(&updated.ref_value, &next)
                .await
                .unwrap();
        }
        assert_eq!(read(&p, Entity::User, "operator", "read-queue").await, None);
    }
}
