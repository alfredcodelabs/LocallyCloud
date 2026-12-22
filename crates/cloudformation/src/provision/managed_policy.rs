//! CloudFormation attachment and version lifecycle over the native IAM Query API.
use super::iam_policy::{
    parsed_policy_document, query_field, valid_iam_name, Entity, MAX_POLICY_NAME_BYTES,
};
use super::*;
use std::collections::BTreeSet;

pub(crate) const RESOURCE_TYPE: &str = "AWS::IAM::ManagedPolicy";
pub(crate) const PROPERTIES: &[&str] = &[
    "Description",
    "Groups",
    "ManagedPolicyName",
    "Path",
    "PolicyDocument",
    "Roles",
    "Users",
];
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_PATH_BYTES: usize = 512;
const MAX_PRINCIPAL_NAME_BYTES: usize = 64;
const IAM_QUERY_VERSION: &str = "2010-05-08";

type Target<'a> = (Entity, &'a str);

struct Policy<'a> {
    name: Option<&'a str>,
    path: &'a str,
    description: Option<&'a str>,
    document: String,
    targets: BTreeSet<Target<'a>>,
}

impl<'a> Policy<'a> {
    fn parse(logical: &str, props: &'a Value) -> Result<Self, CfnError> {
        ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)?;
        let invalid = |field: &str| {
            CfnError::Validation(format!("{RESOURCE_TYPE} {logical} has invalid {field}"))
        };
        let optional = |field: &str| {
            props
                .get(field)
                .map(|value| value.as_str().ok_or_else(|| invalid(field)))
                .transpose()
        };
        let name = optional("ManagedPolicyName")?;
        if name.is_some_and(|name| !valid_iam_name(name, MAX_POLICY_NAME_BYTES)) {
            return Err(invalid("ManagedPolicyName"));
        }
        let path = optional("Path")?.unwrap_or("/");
        if path.len() > MAX_PATH_BYTES
            || !path.starts_with('/')
            || !path.ends_with('/')
            || !path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/.,+@=_-".contains(&b))
        {
            return Err(invalid("Path"));
        }
        let description = optional("Description")?;
        if description.is_some_and(|value| value.len() > MAX_DESCRIPTION_BYTES) {
            return Err(invalid("Description"));
        }
        let document = parsed_policy_document(props).ok_or_else(|| invalid("PolicyDocument"))?;
        let mut targets = BTreeSet::new();
        for entity in [Entity::Group, Entity::Role, Entity::User] {
            let (property, _, _) = entity.names();
            let limit = match entity {
                Entity::Group => MAX_POLICY_NAME_BYTES,
                Entity::Role | Entity::User => MAX_PRINCIPAL_NAME_BYTES,
            };
            if let Some(values) = props.get(property) {
                for value in values.as_array().ok_or_else(|| invalid(property))? {
                    let name = value
                        .as_str()
                        .filter(|name| valid_iam_name(name, limit))
                        .ok_or_else(|| invalid(property))?;
                    targets.insert((entity, name));
                }
            }
        }
        Ok(Self {
            name,
            path,
            description,
            document,
            targets,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttachmentAction {
    Attach,
    Detach,
}

impl AttachmentAction {
    fn inverse(self) -> Self {
        match self {
            Self::Attach => Self::Detach,
            Self::Detach => Self::Attach,
        }
    }
}

#[derive(Clone, Copy)]
struct AttachmentChange<'a> {
    target: Target<'a>,
    action: AttachmentAction,
}

struct Query<'a> {
    provisioner: &'a Provisioner,
    logical: &'a str,
}

impl Query<'_> {
    async fn send(
        &self,
        action: &str,
        parameters: &[(&str, &str)],
        missing_is_ok: bool,
    ) -> Result<Option<Bytes>, CfnError> {
        let mut form = format!("Action={action}&Version={IAM_QUERY_VERSION}");
        for (key, value) in parameters {
            form.push_str(&format!("&{key}={}", enc(value)));
        }
        let (status, body) = self
            .provisioner
            .call("iam", Method::POST, "/", form_host(), Bytes::from(form))
            .await?;
        let code = query_field(&body, "Code");
        if (200..300).contains(&status) {
            return Ok(Some(body));
        }
        if missing_is_ok && status == 404 && code.as_deref() == Some("NoSuchEntity") {
            return Ok(None);
        }
        Err(CfnError::ResourceFailed(format!(
            "IAM {action} for {} failed ({status}): {}",
            self.logical,
            code.as_deref().unwrap_or("UnknownError")
        )))
    }

    async fn require(&self, action: &str, params: &[(&str, &str)]) -> Result<Bytes, CfnError> {
        self.send(action, params, false)
            .await?
            .ok_or(CfnError::Internal)
    }

    async fn attached(&self, arn: &str, (entity, name): Target<'_>) -> Result<bool, CfnError> {
        let (_, name_field, kind) = entity.names();
        let Some(body) = self
            .send(
                &format!("ListAttached{kind}Policies"),
                &[(name_field, name)],
                true,
            )
            .await?
        else {
            return Ok(false);
        };
        let mut reader = quick_xml::Reader::from_reader(body.as_ref());
        loop {
            use quick_xml::events::Event;
            match reader.read_event().map_err(|_| CfnError::Internal)? {
                Event::Start(tag) if tag.local_name().as_ref() == "PolicyArn" => {
                    let text = reader
                        .read_text(tag.name())
                        .map_err(|_| CfnError::Internal)?;
                    if quick_xml::escape::unescape(&text).map_err(|_| CfnError::Internal)? == arn {
                        return Ok(true);
                    }
                }
                Event::Eof => return Ok(false),
                _ => {}
            }
        }
    }

    async fn change(&self, arn: &str, change: AttachmentChange<'_>) -> Result<(), CfnError> {
        let (entity, name) = change.target;
        let (_, name_field, kind) = entity.names();
        let verb = match change.action {
            AttachmentAction::Attach => "Attach",
            AttachmentAction::Detach => "Detach",
        };
        self.send(
            &format!("{verb}{kind}Policy"),
            &[(name_field, name), ("PolicyArn", arn)],
            change.action == AttachmentAction::Detach,
        )
        .await?;
        Ok(())
    }

    async fn undo(
        &self,
        arn: &str,
        done: &[AttachmentChange<'_>],
        mut primary: CfnError,
    ) -> CfnError {
        for change in done.iter().rev() {
            if let Err(error) = self
                .change(
                    arn,
                    AttachmentChange {
                        action: change.action.inverse(),
                        ..*change
                    },
                )
                .await
            {
                primary = with_cleanup_failure(primary, error);
            }
        }
        primary
    }
}

fn field(body: &[u8], name: &str) -> Result<String, CfnError> {
    query_field(body, name)
        .map(|value| value.into_owned())
        .ok_or(CfnError::Internal)
}

fn resolve(body: &[u8]) -> Result<ResolvedResource, CfnError> {
    let arn = field(body, "Arn")?;
    let created = field(body, "CreateDate")?;
    let attributes = BTreeMap::from([
        ("PolicyArn".into(), arn.clone()),
        ("PolicyId".into(), field(body, "PolicyId")?),
        ("DefaultVersionId".into(), field(body, "DefaultVersionId")?),
        ("AttachmentCount".into(), field(body, "AttachmentCount")?),
        ("CreateDate".into(), created.clone()),
        (
            "UpdateDate".into(),
            query_field(body, "UpdateDate").map_or(created, |value| value.into_owned()),
        ),
        (
            "IsAttachable".into(),
            query_field(body, "IsAttachable")
                .map_or_else(|| "true".into(), |value| value.into_owned()),
        ),
        (
            "PermissionsBoundaryUsageCount".into(),
            field(body, "PermissionsBoundaryUsageCount")?,
        ),
    ]);
    Ok(ResolvedResource {
        ref_value: arn,
        attributes,
    })
}

impl Provisioner {
    pub(super) async fn managed_policy(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let policy = Policy::parse(logical, props)?;
        let name = policy.name.map_or_else(
            || generate_name(stack, logical, MAX_POLICY_NAME_BYTES),
            str::to_owned,
        );
        let mut params = vec![
            ("PolicyName", name.as_str()),
            ("Path", policy.path),
            ("PolicyDocument", policy.document.as_str()),
        ];
        if let Some(description) = policy.description {
            params.push(("Description", description));
        }
        let query = Query {
            provisioner: self,
            logical,
        };
        let created = query.require("CreatePolicy", &params).await?;
        let arn = field(&created, "Arn")?;
        let mut done = Vec::new();
        let result = async {
            for target in policy.targets {
                let change = AttachmentChange {
                    target,
                    action: AttachmentAction::Attach,
                };
                query.change(&arn, change).await?;
                done.push(change);
            }
            let mut resolved = resolve(&created)?;
            resolved
                .attributes
                .insert("AttachmentCount".into(), done.len().to_string());
            Ok(resolved)
        }
        .await;
        match result {
            Ok(resource) => Ok(resource),
            Err(error) => {
                let primary = query.undo(&arn, &done, error).await;
                match query
                    .send("DeletePolicy", &[("PolicyArn", &arn)], true)
                    .await
                {
                    Ok(_) => Err(primary),
                    Err(error) => Err(with_cleanup_failure(primary, error)),
                }
            }
        }
    }

    pub(super) async fn update_managed_policy(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let (old, next) = (
            Policy::parse(logical, previous)?,
            Policy::parse(logical, props)?,
        );
        if (old.name, old.path, old.description) != (next.name, next.path, next.description) {
            return Err(CfnError::Validation(format!(
                "{RESOURCE_TYPE} {logical} requires replacement"
            )));
        }
        let query = Query {
            provisioner: self,
            logical,
        };
        let arn = &current.ref_value;
        let mut changes = Vec::new();
        let candidates = old
            .targets
            .difference(&next.targets)
            .map(|&target| AttachmentChange {
                target,
                action: AttachmentAction::Detach,
            })
            .chain(
                next.targets
                    .difference(&old.targets)
                    .map(|&target| AttachmentChange {
                        target,
                        action: AttachmentAction::Attach,
                    }),
            );
        for change in candidates {
            if query.attached(arn, change.target).await?
                == (change.action == AttachmentAction::Detach)
            {
                changes.push(change);
            }
        }
        let mut version = None;
        let mut done = Vec::new();
        let result = async {
            for &change in changes
                .iter()
                .filter(|change| change.action == AttachmentAction::Detach)
            {
                query.change(arn, change).await?;
                done.push(change);
            }
            if old.document != next.document {
                let metadata = query.require("GetPolicy", &[("PolicyArn", arn)]).await?;
                let prior = field(&metadata, "DefaultVersionId")?;
                let created = query
                    .require(
                        "CreatePolicyVersion",
                        &[
                            ("PolicyArn", arn),
                            ("PolicyDocument", &next.document),
                            ("SetAsDefault", "true"),
                        ],
                    )
                    .await?;
                version = Some((prior, field(&created, "VersionId")?));
            }
            for &change in changes
                .iter()
                .filter(|change| change.action == AttachmentAction::Attach)
            {
                query.change(arn, change).await?;
                done.push(change);
            }
            let metadata = query.require("GetPolicy", &[("PolicyArn", arn)]).await?;
            let resolved = resolve(&metadata)?;
            if let Some((prior, _)) = &version {
                if current.attributes.get("DefaultVersionId") == Some(prior) {
                    query
                        .send(
                            "DeletePolicyVersion",
                            &[("PolicyArn", arn), ("VersionId", prior)],
                            true,
                        )
                        .await?;
                }
            }
            Ok(resolved)
        }
        .await;
        match result {
            Ok(resource) => Ok(resource),
            Err(mut error) => {
                let detached = done
                    .iter()
                    .take_while(|change| change.action == AttachmentAction::Detach)
                    .count();
                error = query.undo(arn, &done[detached..], error).await;
                if let Some((prior, new)) = version {
                    let restored = query
                        .require(
                            "SetDefaultPolicyVersion",
                            &[("PolicyArn", arn), ("VersionId", &prior)],
                        )
                        .await;
                    match restored {
                        Ok(_) => {
                            if let Err(cleanup) = query
                                .send(
                                    "DeletePolicyVersion",
                                    &[("PolicyArn", arn), ("VersionId", &new)],
                                    true,
                                )
                                .await
                            {
                                error = with_cleanup_failure(error, cleanup);
                            }
                        }
                        Err(cleanup) => error = with_cleanup_failure(error, cleanup),
                    }
                }
                Err(query.undo(arn, &done[..detached], error).await)
            }
        }
    }

    pub(super) async fn delete_managed_policy(
        &self,
        arn: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        let policy = Policy::parse(RESOURCE_TYPE, props)?;
        let query = Query {
            provisioner: self,
            logical: RESOURCE_TYPE,
        };
        if query
            .send("GetPolicy", &[("PolicyArn", arn)], true)
            .await?
            .is_none()
        {
            return Ok(());
        }
        let mut changes = Vec::new();
        for target in policy.targets {
            if query.attached(arn, target).await? {
                changes.push(AttachmentChange {
                    target,
                    action: AttachmentAction::Detach,
                });
            }
        }
        let mut done = Vec::new();
        let result = async {
            for change in changes {
                query.change(arn, change).await?;
                done.push(change);
            }
            query
                .send("DeletePolicy", &[("PolicyArn", arn)], true)
                .await?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(error) => Err(query.undo(arn, &done, error).await),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn props(action: &str, role: &str) -> Value {
        json!({
            "ManagedPolicyName":"application-policy", "Path":"/team/",
            "PolicyDocument":{"Statement":{"Effect":"Allow","Action":action,"Resource":"*"}},
            "Roles":[role]
        })
    }

    #[tokio::test]
    async fn managed_policy_repeated_update_and_failed_attachment_reconcile_native_state() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_iam_sts::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let query = Query {
            provisioner: &provisioner,
            logical: "Policy",
        };
        let trust = r#"{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}}"#;
        query
            .require(
                "CreateRole",
                &[("RoleName", "role"), ("AssumeRolePolicyDocument", trust)],
            )
            .await
            .unwrap();
        let mut earlier = props("sqs:ListQueues", "role");
        let mut current = provisioner
            .managed_policy("Policy", "stack", &earlier)
            .await
            .unwrap();
        let arn = current.ref_value.clone();
        assert!(arn.ends_with(":policy/team/application-policy"));
        assert_eq!(current.attributes["DefaultVersionId"], "v1");
        assert_eq!(current.attributes["AttachmentCount"], "1");
        for i in 0..6 {
            let action = if i % 2 == 0 {
                "sqs:GetQueueAttributes"
            } else {
                "sqs:ListQueues"
            };
            let next = props(action, "role");
            current = provisioner
                .update_managed_policy("Policy", &current, &earlier, &next)
                .await
                .unwrap();
            earlier = next;
        }
        assert_eq!(current.attributes["DefaultVersionId"], "v7");
        let bad = props("sqs:GetQueueUrl", "missing");
        assert!(provisioner
            .update_managed_policy("Policy", &current, &earlier, &bad)
            .await
            .is_err());
        let persisted = resolve(
            &query
                .require("GetPolicy", &[("PolicyArn", &arn)])
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(persisted.attributes["DefaultVersionId"], "v7");
        assert!(query.attached(&arn, (Entity::Role, "role")).await.unwrap());
        assert_eq!(
            persisted.attributes["PolicyId"],
            current.attributes["PolicyId"]
        );

        query
            .require(
                "PutRolePermissionsBoundary",
                &[("RoleName", "role"), ("PermissionsBoundary", &arn)],
            )
            .await
            .unwrap();
        assert!(provisioner
            .delete_managed_policy(&arn, &earlier)
            .await
            .is_err());
        assert!(query.attached(&arn, (Entity::Role, "role")).await.unwrap());
        query
            .require("DeleteRolePermissionsBoundary", &[("RoleName", "role")])
            .await
            .unwrap();
        for _ in 0..2 {
            provisioner
                .delete_managed_policy(&arn, &earlier)
                .await
                .unwrap();
        }
    }
}
