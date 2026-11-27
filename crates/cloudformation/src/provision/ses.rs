//! SES resources use the same native dispatcher as external SDK requests.
use super::*;

impl Provisioner {
    pub(super) async fn ses_identity(
        &self,
        logical_id: &str,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::SES::EmailIdentity",
            props,
            &["EmailIdentity", "Tags"],
        )?;
        let name = required_property(props, "EmailIdentity", logical_id)?;
        let mut body = json!({"EmailIdentity": name});
        if let Some(tags) = props.get("Tags") {
            body["Tags"] = tags.clone();
        }
        let response = self
            .call_json(
                "ses",
                Method::POST,
                "/v2/email/identities",
                body,
                logical_id,
            )
            .await?;
        let mut attributes = std::collections::BTreeMap::new();
        if let Some(tokens) = response
            .pointer("/DkimAttributes/Tokens")
            .and_then(Value::as_array)
        {
            for (i, token) in tokens.iter().take(3).enumerate() {
                let token = token.as_str().ok_or(CfnError::Internal)?;
                attributes.insert(
                    format!("DkimDNSTokenName{}", i + 1),
                    format!("{token}._domainkey.{name}"),
                );
                attributes.insert(
                    format!("DkimDNSTokenValue{}", i + 1),
                    format!("{token}.dkim.amazonses.com"),
                );
            }
        }
        Ok(ResolvedResource {
            ref_value: name,
            attributes,
        })
    }
    /// Tags are the only mutable `AWS::SES::EmailIdentity` property; removals are undone
    /// when the following tag write fails.
    pub(super) async fn update_ses_identity_tags(
        &self,
        logical_id: &str,
        current: &ResolvedResource,
        previous: &Value,
        props: &Value,
    ) -> Result<ResolvedResource, CfnError> {
        ensure_known_properties(
            logical_id,
            "AWS::SES::EmailIdentity",
            props,
            &["EmailIdentity", "Tags"],
        )?;
        let invalid = || {
            CfnError::Validation(format!(
                "AWS::SES::EmailIdentity resource {logical_id} requires a list of Tags with string Key and Value"
            ))
        };
        let tags = |props: &Value| -> Result<BTreeMap<String, String>, CfnError> {
            match props.get("Tags") {
                None => Ok(BTreeMap::new()),
                Some(Value::Array(tags)) => tags
                    .iter()
                    .map(|tag| {
                        let field = |name| tag.get(name).and_then(Value::as_str);
                        match (field("Key"), field("Value")) {
                            (Some(key), Some(value)) => Ok((key.to_owned(), value.to_owned())),
                            _ => Err(invalid()),
                        }
                    })
                    .collect(),
                Some(_) => Err(invalid()),
            }
        };
        let (old, new) = (tags(previous)?, tags(props)?);
        let arn = format!(
            "arn:aws:ses:{}:{}:identity/{}",
            self.region, self.account, current.ref_value
        );
        let removed: Vec<&String> = old.keys().filter(|key| !new.contains_key(*key)).collect();
        let written: Vec<Value> = new
            .iter()
            .filter(|(key, value)| old.get(*key) != Some(*value))
            .map(|(key, value)| json!({"Key":key,"Value":value}))
            .collect();
        if !removed.is_empty() {
            self.untag_ses_identity(&arn, &removed, logical_id).await?;
        }
        if !written.is_empty() {
            if let Err(error) = self
                .call_json(
                    "ses",
                    Method::POST,
                    "/v2/email/tags",
                    json!({"ResourceArn":arn,"Tags":written}),
                    logical_id,
                )
                .await
            {
                let restore: Vec<Value> = removed
                    .iter()
                    .map(|key| json!({"Key":key,"Value":old[*key]}))
                    .collect();
                if !restore.is_empty() {
                    if let Err(undo) = self
                        .call_json(
                            "ses",
                            Method::POST,
                            "/v2/email/tags",
                            json!({"ResourceArn":arn,"Tags":restore}),
                            logical_id,
                        )
                        .await
                    {
                        return Err(with_cleanup_failure(error, undo));
                    }
                }
                return Err(error);
            }
        }
        Ok(current.clone())
    }

    async fn untag_ses_identity(
        &self,
        arn: &str,
        keys: &[&String],
        logical_id: &str,
    ) -> Result<(), CfnError> {
        let mut path = format!("/v2/email/tags?ResourceArn={}", enc(arn));
        for key in keys {
            path.push_str(&format!("&TagKeys={}", enc(key)));
        }
        let (status, body) = self
            .call("ses", Method::DELETE, &path, json_host(), Bytes::new())
            .await?;
        if (200..300).contains(&status) {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "SES UntagResource for {logical_id} failed ({status}): {}",
            String::from_utf8_lossy(&body)
        )))
    }

    pub(super) async fn delete_ses_identity(&self, name: &str) -> Result<(), CfnError> {
        let path = format!("/v2/email/identities/{}", enc(name));
        let (status, _) = self
            .call("ses", Method::DELETE, &path, json_host(), Bytes::new())
            .await?;
        if (200..300).contains(&status) || status == 404 {
            return Ok(());
        }
        Err(CfnError::ResourceFailed(format!(
            "SES identity deletion failed ({status})"
        )))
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
    struct Recorder(Mutex<Vec<(Method, String, Value)>>);
    #[async_trait::async_trait]
    impl NativeHandler for Recorder {
        async fn handle(&self, request: ServiceRequest) -> axum::response::Response {
            let body = if request.body.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&request.body).unwrap()
            };
            self.0
                .lock()
                .unwrap()
                .push((request.method, request.uri.to_string(), body));
            axum::response::Response::new(axum::body::Body::from(
                json!({"DkimAttributes":{"Tokens":["one","two","three"]}}).to_string(),
            ))
        }
    }
    #[tokio::test]
    async fn identity_ref_dkim_and_delete_use_native_ses_contract() {
        let registry = ServiceRegistry::with_known_services();
        let recorder = Arc::new(Recorder(Mutex::new(vec![])));
        registry.register_native(
            ServiceName::new("ses"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            recorder.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let r = p
            .ses_identity("Mail", &json!({"EmailIdentity":"example.com"}))
            .await
            .unwrap();
        assert_eq!(r.ref_value, "example.com");
        assert_eq!(
            r.attributes["DkimDNSTokenName1"],
            "one._domainkey.example.com"
        );
        assert_eq!(
            r.attributes["DkimDNSTokenValue3"],
            "three.dkim.amazonses.com"
        );
        p.delete_ses_identity("sender@example.com").await.unwrap();
        let calls = recorder.0.lock().unwrap();
        assert_eq!(calls[0].1, "/v2/email/identities");
        assert_eq!(calls[0].2["EmailIdentity"], "example.com");
        assert_eq!(calls[1].0, Method::DELETE);
        assert_eq!(calls[1].1, "/v2/email/identities/sender%40example.com");
    }

    #[tokio::test]
    async fn tag_updates_untag_removed_keys_and_write_changed_values() {
        let registry = ServiceRegistry::with_known_services();
        let recorder = Arc::new(Recorder(Mutex::new(vec![])));
        registry.register_native(
            ServiceName::new("ses"),
            ServiceMetadata::new(AwsProtocol::RestJson, None),
            recorder.clone(),
        );
        let p = Provisioner::new(
            Arc::downgrade(&registry),
            "us-east-1".into(),
            "000000000000".into(),
        );
        let current = ResolvedResource {
            ref_value: "example.com".into(),
            attributes: Default::default(),
        };
        let previous = json!({"EmailIdentity":"example.com","Tags":[
            {"Key":"kept","Value":"1"},{"Key":"changed","Value":"old"},{"Key":"removed","Value":"x"}]});
        let next = json!({"EmailIdentity":"example.com","Tags":[
            {"Key":"kept","Value":"1"},{"Key":"changed","Value":"new"},{"Key":"added","Value":"y"}]});
        let updated = p
            .update(
                "Mail",
                "AWS::SES::EmailIdentity",
                &current,
                &previous,
                &next,
                Replacement::Update(crate::template::ResourcePolicy::Delete),
            )
            .await
            .unwrap();
        assert_eq!(updated.ref_value, "example.com");
        let calls = recorder.0.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, Method::DELETE);
        assert_eq!(
            calls[0].1,
            "/v2/email/tags?ResourceArn=arn%3Aaws%3Ases%3Aus-east-1%3A000000000000%3Aidentity%2Fexample.com&TagKeys=removed"
        );
        assert_eq!(calls[1].1, "/v2/email/tags");
        assert_eq!(
            calls[1].2["Tags"],
            json!([{"Key":"added","Value":"y"},{"Key":"changed","Value":"new"}])
        );
    }
}
