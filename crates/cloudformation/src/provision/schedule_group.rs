//! CloudFormation ownership of native EventBridge Scheduler groups.
use super::*;

pub(crate) const RESOURCE_TYPE: &str = "AWS::Scheduler::ScheduleGroup";
const PROPERTIES: &[&str] = &["Name", "Tags"];
const NAME_LIMIT: usize = 64;
const TAG_LIMIT: usize = 200;

pub(crate) fn validate_property_names(logical: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)
}

fn tags(logical: &str, props: &Value) -> Result<BTreeMap<String, String>, CfnError> {
    validate_property_names(logical, props)?;
    let tags = parse_cfn_tags(logical, RESOURCE_TYPE, props)?;
    if tags.len() > TAG_LIMIT {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} resource {logical} permits up to {TAG_LIMIT} tags"
        )));
    }
    Ok(tags)
}

fn tag_entries<'a>(entries: impl Iterator<Item = (&'a String, &'a String)>) -> Vec<Value> {
    entries
        .map(|(key, value)| json!({"Key": key, "Value": value}))
        .collect()
}

impl Provisioner {
    pub(super) async fn scheduler_schedule_group(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let tags = tags(logical, props)?;
        let name = if props.get("Name").is_some() {
            required_property(props, "Name", logical)?
        } else {
            generate_name(stack, logical, NAME_LIMIT)
        };
        let path = format!("/schedule-groups/{}", enc(&name));
        self.call_json(
            "scheduler",
            Method::POST,
            &path,
            json!({"Tags": tag_entries(tags.iter())}),
            logical,
        )
        .await?;
        match self.describe_scheduler_group(logical, &path, &name).await {
            Ok(resource) => Ok(resource),
            Err(error) => match self.delete_scheduler_schedule_group(&name).await {
                Ok(()) => Err(error),
                Err(cleanup) => Err(with_cleanup_failure(error, cleanup)),
            },
        }
    }

    async fn describe_scheduler_group(
        &self,
        logical: &str,
        path: &str,
        name: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let details = self
            .call_json("scheduler", Method::GET, path, json!({}), logical)
            .await?;
        let mut attributes = BTreeMap::from([
            (
                "Arn".into(),
                required_response_string(&details, "Arn", logical)?,
            ),
            (
                "State".into(),
                required_response_string(&details, "State", logical)?,
            ),
        ]);
        for field in ["CreationDate", "LastModificationDate"] {
            let value = details
                .get(field)
                .and_then(Value::as_number)
                .ok_or(CfnError::Internal)?;
            attributes.insert(field.into(), value.to_string());
        }
        Ok(ResolvedResource {
            ref_value: name.into(),
            attributes,
        })
    }

    pub(super) async fn update_scheduler_schedule_group(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let (old, next) = (tags(logical, previous)?, tags(logical, props)?);
        let removed: Vec<_> = old.keys().filter(|key| !next.contains_key(*key)).collect();
        let written = tag_entries(
            next.iter()
                .filter(|(key, value)| old.get(*key) != Some(*value)),
        );
        let arn = current.attributes.get("Arn").ok_or(CfnError::Internal)?;
        let path = format!("/tags/{}", enc(arn));
        if !removed.is_empty() {
            let query = removed
                .iter()
                .map(|key| format!("tagKeys={}", enc(key)))
                .collect::<Vec<_>>()
                .join("&");
            self.call_json(
                "scheduler",
                Method::DELETE,
                &format!("{path}?{query}"),
                json!({}),
                logical,
            )
            .await?;
        }
        if !written.is_empty() {
            if let Err(error) = self
                .write_scheduler_group_tags(logical, &path, written)
                .await
            {
                let restore = tag_entries(old.iter().filter(|(key, _)| !next.contains_key(*key)));
                if !restore.is_empty() {
                    if let Err(cleanup) = self
                        .write_scheduler_group_tags(logical, &path, restore)
                        .await
                    {
                        return Err(with_cleanup_failure(error, cleanup));
                    }
                }
                return Err(error);
            }
        }
        Ok(current.clone())
    }

    async fn write_scheduler_group_tags(
        &self,
        logical: &str,
        path: &str,
        tags: Vec<Value>,
    ) -> Result<(), CfnError> {
        self.call_json(
            "scheduler",
            Method::POST,
            path,
            json!({"Tags": tags}),
            logical,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn delete_scheduler_schedule_group(&self, name: &str) -> Result<(), CfnError> {
        let (status, response) = self
            .call(
                "scheduler",
                Method::DELETE,
                &format!("/schedule-groups/{}", enc(name)),
                json_host(),
                Bytes::new(),
            )
            .await?;
        if status == 404 {
            return Ok(());
        }
        provisioning_json_response("scheduler", name, status, &response)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn schedule_group_uses_native_identity_and_reconciles_tags() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_eventbridge::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "123456789012".into(),
        );
        let before = json!({"Name":"scheduled-jobs","Tags":[{"Key":"original","Value":"first"}]});
        let after = json!({"Name":"scheduled-jobs","Tags":[{"Key":"updated","Value":"second"}]});
        let group = provisioner
            .provision("Group", "stack", RESOURCE_TYPE, &before)
            .await
            .unwrap();
        assert_eq!(group.ref_value, "scheduled-jobs");
        assert_eq!(group.attributes["State"], "ACTIVE");
        assert!(group.attributes.contains_key("CreationDate"));

        let current = provisioner
            .update(
                "Group",
                RESOURCE_TYPE,
                &group,
                &before,
                &after,
                Replacement::Update(ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(current.attributes["Arn"], group.attributes["Arn"]);
        let tags = provisioner
            .call_json(
                "scheduler",
                Method::GET,
                &format!("/tags/{}", enc(&group.attributes["Arn"])),
                json!({}),
                "Group",
            )
            .await
            .unwrap();
        assert_eq!(tags["Tags"], after["Tags"]);
        for _ in 0..2 {
            provisioner
                .deprovision(RESOURCE_TYPE, &group.ref_value, &after)
                .await
                .unwrap();
        }
    }
}
