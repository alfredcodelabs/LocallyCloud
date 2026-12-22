//! https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-secretsmanager-secret.html
use super::*;
use serde::{Deserialize, Serialize};

pub(crate) const RESOURCE_TYPE: &str = "AWS::SecretsManager::Secret";
const SERVICE: &str = "secretsmanager";
const GENERATED_NAME_LIMIT: usize = 512;
const PROPERTIES: &[&str] = &[
    "Description",
    "GenerateSecretString",
    "KmsKeyId",
    "Name",
    "ReplicaRegions",
    "SecretString",
    "Tags",
    "Type",
];
const UNSUPPORTED_PROPERTIES: &[&str] = &["GenerateSecretString", "ReplicaRegions", "Type"];

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Tag {
    key: String,
    value: String,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Properties {
    name: Option<String>,
    description: Option<String>,
    kms_key_id: Option<String>,
    secret_string: Option<String>,
    #[serde(default)]
    tags: Vec<Tag>,
}

pub(crate) fn validate_secret_properties(
    logical: &str,
    resource_type: &str,
    props: &Value,
) -> Result<(), CfnError> {
    if resource_type != RESOURCE_TYPE {
        return Ok(());
    }
    ensure_known_properties(logical, RESOURCE_TYPE, props, PROPERTIES)?;
    for &key in UNSUPPORTED_PROPERTIES {
        if props.get(key).is_some_and(|value| {
            !(value.is_null()
                || (key == "ReplicaRegions" && value.as_array().is_some_and(Vec::is_empty)))
        }) {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} {logical} property {key}"
            )));
        }
    }
    Ok(())
}

fn properties(logical: &str, props: &Value) -> Result<Properties, CfnError> {
    validate_secret_properties(logical, RESOURCE_TYPE, props)?;
    if props.is_null() {
        return Ok(Properties::default());
    }
    let mut supported = props.clone();
    if let Some(fields) = supported.as_object_mut() {
        for &key in UNSUPPORTED_PROPERTIES {
            fields.remove(key);
        }
    }
    let parsed: Properties = serde_json::from_value(supported).map_err(|_| {
        CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} has invalid property types"
        ))
    })?;
    let keys = parsed
        .tags
        .iter()
        .map(|tag| &tag.key)
        .collect::<std::collections::BTreeSet<_>>();
    if keys.len() != parsed.tags.len() {
        return Err(CfnError::Validation(format!(
            "{RESOURCE_TYPE} {logical} has duplicate tag keys"
        )));
    }
    Ok(parsed)
}

#[derive(Clone, Copy)]
enum Operation {
    Create,
    Update,
    Delete,
    Tag,
    Untag,
}

impl Operation {
    fn name(self) -> &'static str {
        match self {
            Self::Create => "CreateSecret",
            Self::Update => "UpdateSecret",
            Self::Delete => "DeleteSecret",
            Self::Tag => "TagResource",
            Self::Untag => "UntagResource",
        }
    }
}

impl Provisioner {
    pub(super) async fn secret(
        &self,
        logical: &str,
        stack: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let props = properties(logical, props)?;
        let name = props
            .name
            .unwrap_or_else(|| generate_name(stack, logical, GENERATED_NAME_LIMIT));
        let mut body = json!({"Name": name, "Tags": props.tags});
        for (key, value) in [
            ("Description", props.description),
            ("KmsKeyId", props.kms_key_id),
            ("SecretString", props.secret_string),
        ] {
            if let Some(value) = value {
                body[key] = value.into();
            }
        }
        let result = self.call_secret(Operation::Create, logical, body).await?;
        let arn = result
            .get("ARN")
            .and_then(Value::as_str)
            .ok_or(CfnError::Internal)?;
        Ok(ResolvedResource {
            ref_value: arn.to_owned(),
            attributes: BTreeMap::from([("Id".into(), arn.to_owned())]),
        })
    }

    pub(super) async fn update_secret(
        &self,
        logical: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        let before = properties(logical, previous)?;
        let after = properties(logical, props)?;
        if before.name != after.name {
            return Err(CfnError::Validation(format!(
                "{RESOURCE_TYPE} {logical} Name requires replacement"
            )));
        }
        if before.secret_string.is_some() != after.secret_string.is_some() {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} {logical} adding or removing SecretString in place"
            )));
        }
        if before.kms_key_id != after.kms_key_id {
            return Err(CfnError::Unsupported(format!(
                "{RESOURCE_TYPE} {logical} changing KmsKeyId in place"
            )));
        }
        let arn = &current.ref_value;
        let mut body = serde_json::Map::new();
        if before.description != after.description {
            body.insert(
                "Description".into(),
                after.description.unwrap_or_default().into(),
            );
        }
        if let Some(value) = after
            .secret_string
            .filter(|value| before.secret_string.as_ref() != Some(value))
        {
            body.insert("SecretString".into(), value.into());
        }
        self.sync_secret_tags(logical, arn, &before.tags, &after.tags)
            .await?;
        if !body.is_empty() {
            body.insert("SecretId".into(), arn.clone().into());
            if let Err(primary) = self
                .call_secret(Operation::Update, logical, body.into())
                .await
            {
                return Err(
                    match self
                        .sync_secret_tags(logical, arn, &after.tags, &before.tags)
                        .await
                    {
                        Ok(()) => primary,
                        Err(cleanup) => with_cleanup_failure(primary, cleanup),
                    },
                );
            }
        }
        Ok(current.clone())
    }

    async fn sync_secret_tags(
        &self,
        logical: &str,
        arn: &str,
        before: &[Tag],
        after: &[Tag],
    ) -> Result<(), CfnError> {
        let old_keys: BTreeMap<_, _> = before.iter().map(|tag| (&tag.key, &tag.value)).collect();
        let new_keys: std::collections::BTreeSet<_> = after.iter().map(|tag| &tag.key).collect();
        let removed: Vec<_> = before
            .iter()
            .filter(|tag| !new_keys.contains(&tag.key))
            .collect();
        let changed: Vec<_> = after
            .iter()
            .filter(|tag| old_keys.get(&tag.key) != Some(&&tag.value))
            .collect();
        if !removed.is_empty() {
            let keys: Vec<_> = removed.iter().map(|tag| &tag.key).collect();
            self.call_secret(
                Operation::Untag,
                logical,
                json!({"SecretId": arn, "TagKeys": keys}),
            )
            .await?;
        }
        if changed.is_empty() {
            return Ok(());
        }
        match self
            .call_secret(
                Operation::Tag,
                logical,
                json!({"SecretId": arn, "Tags": changed}),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(primary) if removed.is_empty() => Err(primary),
            Err(primary) => Err(
                match self
                    .call_secret(
                        Operation::Tag,
                        logical,
                        json!({"SecretId": arn, "Tags": removed}),
                    )
                    .await
                {
                    Ok(_) => primary,
                    Err(cleanup) => with_cleanup_failure(primary, cleanup),
                },
            ),
        }
    }

    pub(super) async fn delete_secret(&self, physical: &str) -> Result<(), CfnError> {
        self.call_secret(
            Operation::Delete,
            RESOURCE_TYPE,
            json!({"SecretId": physical, "ForceDeleteWithoutRecovery": true}),
        )
        .await
        .map(|_| ())
    }

    async fn call_secret(
        &self,
        operation: Operation,
        logical: &str,
        body: Value,
    ) -> Result<Value, CfnError> {
        let name = operation.name();
        let mut headers = json_11_host();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_str(&format!("{SERVICE}.{name}")).map_err(|_| CfnError::Internal)?,
        );
        let (status, response) = self
            .call(
                SERVICE,
                Method::POST,
                "/",
                headers,
                Bytes::from(body.to_string()),
            )
            .await
            .map_err(|_| CfnError::ResourceFailed(format!("{name} failed for {logical}")))?;
        if matches!(operation, Operation::Delete)
            && aws_json_error_is(status, &response, "ResourceNotFoundException")
        {
            return Ok(Value::Null);
        }
        if !(200..300).contains(&status) {
            // A downstream failure must never disclose any part of the submitted value.
            return Err(CfnError::ResourceFailed(format!(
                "{name} failed for {logical} ({status})"
            )));
        }
        match operation {
            Operation::Create => serde_json::from_slice(&response).map_err(|_| CfnError::Internal),
            Operation::Update | Operation::Delete | Operation::Tag | Operation::Untag => {
                Ok(Value::Null)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use locallycloud_core::{
        handler::NativeHandler,
        registry::{AwsProtocol, ServiceMetadata},
    };
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    struct SecretService(Mutex<Vec<(String, Value)>>);

    #[async_trait::async_trait]
    impl NativeHandler for SecretService {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            let operation = request.headers["x-amz-target"].to_str().unwrap();
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let (status, response) = match operation {
                "secretsmanager.UpdateSecret" => (400, json!({"message": body["SecretString"]})),
                "secretsmanager.TagResource" | "secretsmanager.UntagResource" => (200, json!({})),
                _ => panic!("unexpected Secrets Manager operation"),
            };
            self.0.lock().unwrap().push((operation.to_owned(), body));
            http::Response::builder()
                .status(status)
                .body(axum::body::Body::from(response.to_string()))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn failed_secret_value_update_restores_tags_and_hides_native_error_payload() {
        let registry = Arc::new(ServiceRegistry::new());
        let service = Arc::new(SecretService::default());
        registry.register_native(
            ServiceName::new(SERVICE),
            ServiceMetadata::new(AwsProtocol::Json11, None),
            service.clone(),
        );
        let provisioner = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let arn = "arn:aws:secretsmanager:us-east-1:000000000000:secret:probe-abc123";
        let current = ResolvedResource {
            ref_value: arn.into(),
            attributes: BTreeMap::from([("Id".into(), arn.into())]),
        };
        let before = json!({"SecretString": "before", "Tags": [{"Key":"previous","Value":"one"}]});
        let after = json!({"SecretString": "synthetic-test-canary", "Tags": [{"Key":"next","Value":"two"}]});
        let failure = provisioner
            .update_secret("Probe", &current, &before, &after)
            .await
            .unwrap_err();
        assert!(!failure.to_string().contains("synthetic-test-canary"));
        let calls = service.0.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[0].1["TagKeys"], json!(["previous"]));
        assert_eq!(calls[1].1["Tags"], after["Tags"]);
        assert_eq!(calls[2].1["SecretId"], arn);
        assert_eq!(calls[3].1["TagKeys"], json!(["next"]));
        assert_eq!(calls[4].1["Tags"], before["Tags"]);
    }
}
