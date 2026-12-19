//! CloudFormation workgroups use the same native Athena contracts as SDK clients.
use super::*;

const MAX_WORKGROUP_NAME_LENGTH: usize = 128;
const MAX_WORKGROUP_DESCRIPTION_LENGTH: usize = 1024;

fn validate(logical: &str, props: &Value) -> Result<(), CfnError> {
    ensure_known_properties(
        logical,
        "AWS::Athena::WorkGroup",
        props,
        &[
            "Name",
            "Description",
            "State",
            "RecursiveDeleteOption",
            "WorkGroupConfiguration",
        ],
    )?;
    let valid_name = props
        .get("Name")
        .and_then(Value::as_str)
        .is_some_and(|name| {
            !name.is_empty()
                && name.len() <= MAX_WORKGROUP_NAME_LENGTH
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        });
    if !valid_name {
        return Err(CfnError::Validation(format!(
            "AWS::Athena::WorkGroup {logical} requires a valid Name"
        )));
    }
    if let Some(description) = props.get("Description") {
        if description.as_str().is_none_or(|description| {
            description.chars().count() > MAX_WORKGROUP_DESCRIPTION_LENGTH
        }) {
            return Err(CfnError::Validation(format!(
                "AWS::Athena::WorkGroup {logical} Description must be a string up to {MAX_WORKGROUP_DESCRIPTION_LENGTH} characters"
            )));
        }
    }
    if let Some(state) = props.get("State") {
        if !matches!(state.as_str(), Some("ENABLED" | "DISABLED")) {
            return Err(CfnError::Validation(format!(
                "AWS::Athena::WorkGroup {logical} State must be ENABLED or DISABLED"
            )));
        }
    }
    if props
        .get("RecursiveDeleteOption")
        .is_some_and(|value| !value.is_boolean())
    {
        return Err(CfnError::Validation(format!(
            "AWS::Athena::WorkGroup {logical} RecursiveDeleteOption must be a boolean"
        )));
    }
    if let Some(configuration) = props.get("WorkGroupConfiguration") {
        if !configuration.is_object() {
            return Err(CfnError::Validation(format!(
                "AWS::Athena::WorkGroup {logical} WorkGroupConfiguration must be an object"
            )));
        }
        ensure_known_properties(
            logical,
            "AWS::Athena::WorkGroup.WorkGroupConfiguration",
            configuration,
            &[
                "EngineVersion",
                "ResultConfiguration",
                "EnforceWorkGroupConfiguration",
                "ManagedQueryResultsConfiguration",
            ],
        )?;
        for (field, members) in [
            (
                "EngineVersion",
                &["SelectedEngineVersion", "EffectiveEngineVersion"][..],
            ),
            ("ResultConfiguration", &["OutputLocation"][..]),
            ("ManagedQueryResultsConfiguration", &["Enabled"][..]),
        ] {
            if let Some(value) = configuration.get(field) {
                if !value.is_object() {
                    return Err(CfnError::Validation(format!(
                        "AWS::Athena::WorkGroup {logical} {field} must be an object"
                    )));
                }
                ensure_known_properties(logical, field, value, members)?;
            }
        }
        for value in [
            configuration.get("EnforceWorkGroupConfiguration"),
            configuration.pointer("/ManagedQueryResultsConfiguration/Enabled"),
        ]
        .into_iter()
        .flatten()
        {
            if !value.is_boolean() {
                return Err(CfnError::Validation(format!(
                    "AWS::Athena::WorkGroup {logical} configuration requires boolean flags"
                )));
            }
        }
        for value in [
            configuration.pointer("/EngineVersion/SelectedEngineVersion"),
            configuration.pointer("/EngineVersion/EffectiveEngineVersion"),
            configuration.pointer("/ResultConfiguration/OutputLocation"),
        ]
        .into_iter()
        .flatten()
        {
            if !value.is_string() {
                return Err(CfnError::Validation(format!(
                    "AWS::Athena::WorkGroup {logical} configuration requires string values"
                )));
            }
        }
    }
    Ok(())
}

// CloudFormation makes Enabled optional; the native API requires it when this object is present.
fn configuration(props: &Value) -> Option<Value> {
    let mut configuration = props.get("WorkGroupConfiguration")?.clone();
    if let Some(managed) = configuration
        .get_mut("ManagedQueryResultsConfiguration")
        .and_then(Value::as_object_mut)
    {
        managed.entry("Enabled").or_insert(json!(false));
    }
    Some(configuration)
}

impl Provisioner {
    async fn athena_workgroup_resolution(
        &self,
        logical: &str,
        name: &str,
    ) -> Result<ResolvedResource, CfnError> {
        let response = self
            .call_aws_json_11(
                "athena",
                "AmazonAthena.GetWorkGroup",
                json!({"WorkGroup":name}),
                logical,
            )
            .await?;
        let group = response.get("WorkGroup").ok_or_else(|| {
            CfnError::ResourceFailed(format!("Athena returned no workgroup for {logical}"))
        })?;
        let mut attributes = std::collections::BTreeMap::new();
        if let Some(time) = group.get("CreationTime").and_then(Value::as_f64) {
            attributes.insert("CreationTime".into(), time.to_string());
        }
        if let Some(engine) = group
            .pointer("/Configuration/EngineVersion/EffectiveEngineVersion")
            .and_then(Value::as_str)
        {
            for path in [
                "WorkGroupConfiguration.EngineVersion.EffectiveEngineVersion",
                "WorkGroupConfigurationUpdates.EngineVersion.EffectiveEngineVersion",
            ] {
                attributes.insert(path.into(), engine.into());
            }
        }
        Ok(ResolvedResource {
            ref_value: name.into(),
            attributes,
        })
    }

    pub(super) async fn athena_workgroup(
        &self,
        logical: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate(logical, props)?;
        let name = props
            .get("Name")
            .and_then(Value::as_str)
            .ok_or_else(|| CfnError::Validation("Athena workgroup Name is required".into()))?;
        let mut body = json!({"Name":name});
        for (property, field) in [
            ("Description", "Description"),
            ("WorkGroupConfiguration", "Configuration"),
        ] {
            if let Some(value) = props.get(property) {
                body[field] = if property == "WorkGroupConfiguration" {
                    configuration(props).ok_or_else(|| {
                        CfnError::Validation("Athena workgroup configuration is required".into())
                    })?
                } else {
                    value.clone()
                };
            }
        }
        self.call_aws_json_11("athena", "AmazonAthena.CreateWorkGroup", body, logical)
            .await?;
        let finish = async {
            if props.get("State").and_then(Value::as_str) == Some("DISABLED") {
                self.call_aws_json_11(
                    "athena",
                    "AmazonAthena.UpdateWorkGroup",
                    json!({"WorkGroup":name,"State":"DISABLED"}),
                    logical,
                )
                .await?;
            }
            self.athena_workgroup_resolution(logical, name).await
        }
        .await;
        match finish {
            Ok(resource) => Ok(resource),
            Err(primary) => match self
                .delete_athena_workgroup(name, &json!({"RecursiveDeleteOption":true}))
                .await
            {
                Ok(()) => Err(primary),
                Err(cleanup) => Err(with_cleanup_failure(primary, cleanup)),
            },
        }
    }

    pub(super) async fn update_athena_workgroup(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        validate(logical, props)?;
        let mut body = json!({"WorkGroup":current.ref_value});
        for (field, default) in [("Description", json!("")), ("State", json!("ENABLED"))] {
            if previous.get(field) != props.get(field) {
                body[field] = props.get(field).cloned().unwrap_or(default);
            }
        }
        if previous.get("WorkGroupConfiguration") != props.get("WorkGroupConfiguration") {
            let old = previous.get("WorkGroupConfiguration");
            let next_configuration = configuration(props);
            let next = next_configuration.as_ref();
            let mut updates = serde_json::Map::new();
            for (field, default) in [
                ("EngineVersion", json!({"SelectedEngineVersion":"AUTO"})),
                ("EnforceWorkGroupConfiguration", json!(false)),
                ("ManagedQueryResultsConfiguration", json!({"Enabled":false})),
            ] {
                if old.and_then(|old| old.get(field)) != next.and_then(|next| next.get(field)) {
                    let target = match field {
                        "ManagedQueryResultsConfiguration" => {
                            "ManagedQueryResultsConfigurationUpdates"
                        }
                        _ => field,
                    };
                    updates.insert(
                        target.into(),
                        next.and_then(|next| next.get(field))
                            .cloned()
                            .unwrap_or(default),
                    );
                }
            }
            if old.and_then(|old| old.get("ResultConfiguration"))
                != next.and_then(|next| next.get("ResultConfiguration"))
            {
                let mut result = next
                    .and_then(|next| next.get("ResultConfiguration"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if old
                    .and_then(|old| old.pointer("/ResultConfiguration/OutputLocation"))
                    .is_some()
                    && next
                        .and_then(|next| next.pointer("/ResultConfiguration/OutputLocation"))
                        .is_none()
                {
                    result["RemoveOutputLocation"] = json!(true);
                }
                updates.insert("ResultConfigurationUpdates".into(), result);
            }
            body["ConfigurationUpdates"] = Value::Object(updates);
        }
        // A change to the deletion policy alone does not mutate the native workgroup.
        if body.as_object().is_some_and(|body| body.len() > 1) {
            self.call_aws_json_11("athena", "AmazonAthena.UpdateWorkGroup", body, logical)
                .await?;
        }
        self.athena_workgroup_resolution(logical, &current.ref_value)
            .await
    }

    pub(super) async fn delete_athena_workgroup(
        &self,
        name: &str,
        props: &Value,
    ) -> Result<(), CfnError> {
        self.call_aws_json_11("athena", "AmazonAthena.DeleteWorkGroup", json!({
            "WorkGroup":name,
            "RecursiveDeleteOption":props.get("RecursiveDeleteOption").and_then(Value::as_bool).unwrap_or(false),
        }), name).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn workgroup_create_update_remove_configuration_and_delete_reach_native_athena() {
        let registry = Arc::new(ServiceRegistry::new());
        locallycloud_analytics::register(&registry);
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let initial = json!({"Name":"native-cfn-query", "Description":"initial", "WorkGroupConfiguration":{"EngineVersion":{"SelectedEngineVersion":"Athena engine version 3"}, "ResultConfiguration":{"OutputLocation":"s3://results/initial/"}, "EnforceWorkGroupConfiguration":true}});
        let resource = provisioner
            .athena_workgroup("Queries", &initial)
            .await
            .unwrap();
        assert_eq!(resource.ref_value, "native-cfn-query");
        assert_eq!(
            resource
                .attributes
                .get("WorkGroupConfiguration.EngineVersion.EffectiveEngineVersion")
                .map(String::as_str),
            Some("Athena engine version 3")
        );
        let disabled = json!({"Name":"native-cfn-query", "State":"DISABLED"});
        provisioner
            .update_athena_workgroup("Queries", &resource, &initial, &disabled)
            .await
            .unwrap();
        let actual = provisioner
            .call_aws_json_11(
                "athena",
                "AmazonAthena.GetWorkGroup",
                json!({"WorkGroup":resource.ref_value}),
                "Queries",
            )
            .await
            .unwrap();
        assert_eq!(actual["WorkGroup"]["State"], "DISABLED");
        assert_eq!(actual["WorkGroup"]["Description"], "");
        assert!(actual
            .pointer("/WorkGroup/Configuration/ResultConfiguration/OutputLocation")
            .is_none());
        assert_eq!(
            actual["WorkGroup"]["Configuration"]["EnforceWorkGroupConfiguration"],
            false
        );
        provisioner
            .delete_athena_workgroup(&resource.ref_value, &disabled)
            .await
            .unwrap();
        assert!(provisioner
            .call_aws_json_11(
                "athena",
                "AmazonAthena.GetWorkGroup",
                json!({"WorkGroup":resource.ref_value}),
                "Queries"
            )
            .await
            .is_err());
    }
    #[test]
    fn unsupported_properties_and_invalid_metadata_fail_preflight() {
        for props in [
            json!({}),
            json!({"Name":"bad/name"}),
            json!({"Name":"query", "State":"PAUSED"}),
            json!({"Name":"query", "RecursiveDeleteOption":"true"}),
            json!({"Name":"query", "WorkGroupConfiguration":{"Unknown":true}}),
            json!({"Name":"query", "Tags":[{"Key":"x","Value":"y"}]}),
        ] {
            assert!(validate("Queries", &props).is_err(), "{props}");
        }
        assert!(validate("Queries", &json!({"Name":"query", "WorkGroupConfiguration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}})).is_ok());
    }
}
