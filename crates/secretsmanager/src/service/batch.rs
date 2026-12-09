use super::*;

// AWS BatchGetSecretValue request limits, not emulator safeguards.
const MAX_BATCH_SECRETS: usize = 20;
const MAX_SECRET_ID_CHARS: usize = 2048;
const MAX_BATCH_TOKEN_CHARS: usize = 4096;
const MAX_BATCH_FILTERS: usize = 10;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct BatchGetSecretValueOutput {
    secret_values: Vec<GetSecretValueOutput>,
    errors: Vec<BatchSecretError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_token: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct BatchSecretError {
    secret_id: String,
    error_code: String,
    message: String,
}

impl SecretsManagerHandler {
    pub(super) async fn batch_get_secret_value(
        &self,
        input: BatchGetSecretValueRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        // Validate the entire envelope before any item can invoke KMS.
        let ids = match (input.secret_id_list, input.filters) {
            (Some(ids), None) => {
                if ids.is_empty()
                    || ids.len() > MAX_BATCH_SECRETS
                    || ids.iter().any(|id| {
                        let length = id.chars().count();
                        length == 0 || length > MAX_SECRET_ID_CHARS
                    })
                    || input.max_results.is_some()
                    || input.next_token.is_some()
                {
                    return Err(SecretsError::InvalidParameter);
                }
                Some(ids)
            }
            (None, Some(filters)) => {
                if filters.len() > MAX_BATCH_FILTERS {
                    return Err(SecretsError::InvalidParameter);
                }
                if !filters.is_empty() {
                    return Err(SecretsError::UnsupportedField("Filters"));
                }
                None
            }
            (None, None) | (Some(_), Some(_)) => {
                return Err(SecretsError::InvalidParameter);
            }
        };
        let max = input.max_results.unwrap_or(MAX_BATCH_SECRETS as u32) as usize;
        if !(1..=MAX_BATCH_SECRETS).contains(&max)
            || input.next_token.as_ref().is_some_and(|token| {
                let length = token.chars().count();
                length == 0 || length > MAX_BATCH_TOKEN_CHARS
            })
        {
            return Err(SecretsError::InvalidParameter);
        }
        // BatchGetSecretValue has no resource type: a secret policy cannot grant this gate.
        self.authorize(request, "BatchGetSecretValue", "*")?;
        let (ids, next_token) = match ids {
            Some(ids) => (ids, None),
            None => {
                self.authorize(request, "ListSecrets", "*")?;
                let identity = Self::authorization_request(request, "ListSecrets", "*");
                let binding = serialize((
                    identity.request_identity.access_key_id,
                    identity
                        .delegated_identity
                        .map(|identity| identity.principal()),
                ))?;
                let query = String::from_utf8(binding).map_err(|_| SecretsError::Internal)?;
                // Frozen existing pages avoid rescanning the account for each continuation.
                let names = if input.next_token.is_some() {
                    Vec::new()
                } else {
                    self.store.list_names(scope, false)
                };
                let page = self.store.paginate(
                    scope,
                    "BatchGetSecretValue",
                    query,
                    names,
                    max,
                    input.next_token.as_deref(),
                )?;
                (page.ids, page.next_token)
            }
        };
        let mut output = BatchGetSecretValueOutput {
            secret_values: Vec::with_capacity(ids.len()),
            errors: Vec::new(),
            next_token,
        };
        for secret_id in ids {
            let result = match Self::selector_scope(request, &secret_id) {
                Ok(owner) => {
                    self.read_secret_value(
                        GetSecretValueRequest {
                            secret_id: secret_id.clone(),
                            version_id: None,
                            version_stage: None,
                        },
                        &owner,
                        request,
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(value) => output.secret_values.push(value),
                Err(error) => {
                    let error = AwsError::from(error);
                    output.errors.push(BatchSecretError {
                        secret_id,
                        error_code: error.code,
                        message: error.message,
                    });
                }
            }
        }
        serialize(output)
    }
}

#[cfg(test)]
mod tests {
    use super::super::kms_boundary_tests::{request, setup};
    use super::*;
    use locallycloud_core::integration::authorization::{
        AuthorizationError, AuthorizationEvaluator,
    };
    use std::sync::atomic::AtomicBool;

    async fn create(handler: &SecretsManagerHandler, name: &str, account: &str) -> String {
        let mut call = request(
            "CreateSecret",
            json!({"Name":name,"SecretString":format!("value-{account}-{name}")}),
        );
        call.account_id = account.to_owned();
        let output = handler.process(&call).await.unwrap();
        serde_json::from_slice::<Value>(&output).unwrap()["ARN"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn batch(handler: &SecretsManagerHandler, body: Value) -> Value {
        serde_json::from_slice(
            &handler
                .process(&request("BatchGetSecretValue", body))
                .await
                .unwrap(),
        )
        .unwrap()
    }

    struct Gates {
        batch: AtomicBool,
        list: AtomicBool,
        get: AtomicBool,
        policy: AtomicBool,
    }

    impl AuthorizationEvaluator for Gates {
        fn authorize(&self, call: AuthorizationRequest) -> Result<(), AuthorizationError> {
            let allowed = match call.action.as_str() {
                "secretsmanager:BatchGetSecretValue" => {
                    assert_eq!(call.resource, "*");
                    self.batch.load(Ordering::SeqCst)
                }
                "secretsmanager:ListSecrets" => self.list.load(Ordering::SeqCst),
                "secretsmanager:GetSecretValue" => self.get.load(Ordering::SeqCst),
                _ => true,
            };
            if allowed {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        }

        fn authorize_resource_policy(
            &self,
            call: AuthorizationRequest,
            _: Option<&str>,
            _: &str,
        ) -> Result<(), AuthorizationError> {
            assert_eq!(call.action, "secretsmanager:GetSecretValue");
            if self.get.load(Ordering::SeqCst) && self.policy.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(AuthorizationError::Denied)
            }
        }
    }

    fn gates(registry: &Arc<ServiceRegistry>) -> Arc<Gates> {
        let gates = Arc::new(Gates {
            batch: AtomicBool::new(true),
            list: AtomicBool::new(true),
            get: AtomicBool::new(true),
            policy: AtomicBool::new(true),
        });
        registry.register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            locallycloud_core::registry::ServiceMetadata::new(AwsProtocol::Json11, None),
            Arc::new(Noop),
            gates.clone(),
        );
        gates
    }

    struct Noop;
    #[async_trait]
    impl NativeHandler for Noop {
        async fn handle(&self, _: ServiceRequest) -> Response {
            Response::new(Body::empty())
        }
    }

    // API reference: up to 20 selectors, envelope failure precedes any per-secret retrieval.
    #[tokio::test]
    async fn envelope_validation_prevents_all_decryption() {
        let (handler, kms, _registry) = setup();
        create(&handler, "valid", "000000000000").await;
        for body in [
            json!({}),
            json!({"SecretIdList":[]}),
            json!({"SecretIdList":["valid", ""]}),
            json!({"SecretIdList":["valid", "x".repeat(MAX_SECRET_ID_CHARS + 1)]}),
            json!({"SecretIdList":vec!["valid"; MAX_BATCH_SECRETS + 1]}),
            json!({"SecretIdList":["valid"],"MaxResults":1}),
            json!({"SecretIdList":["valid"],"NextToken":"token"}),
            json!({"SecretIdList":["valid"],"Filters":[]}),
            json!({"Filters":[],"MaxResults":0}),
            json!({"Filters":[],"MaxResults":21}),
            json!({"Filters":[],"NextToken":""}),
        ] {
            assert!(matches!(
                handler.process(&request("BatchGetSecretValue", body)).await,
                Err(SecretsError::InvalidParameter)
            ));
        }
        assert!(matches!(
            handler
                .process(&request(
                    "BatchGetSecretValue",
                    json!({"Filters":[{"Key":"name","Values":["valid"]}]})
                ))
                .await,
            Err(SecretsError::UnsupportedField("Filters"))
        ));
        assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 0);
        let ids: Vec<String> = (0..MAX_BATCH_SECRETS)
            .map(|index| format!("missing-{index}"))
            .collect();
        let boundary = batch(&handler, json!({"SecretIdList":ids})).await;
        assert_eq!(
            boundary["Errors"].as_array().unwrap().len(),
            MAX_BATCH_SECRETS
        );
    }

    #[tokio::test]
    async fn mixed_batch_uses_owner_scope_and_preserves_errors_without_values() {
        let (handler, kms, registry) = setup();
        let own = create(&handler, "shared", "000000000000").await;
        let foreign = create(&handler, "shared", "777777777777").await;
        let gates = gates(&registry);
        let result = batch(&handler, json!({"SecretIdList":["shared",foreign,"missing","arn:aws:sns:us-east-1:777777777777:secret:bad"]})).await;
        assert_eq!(result["SecretValues"][0]["ARN"], own);
        assert_eq!(result["SecretValues"][1]["ARN"], foreign);
        assert_ne!(
            result["SecretValues"][0]["SecretString"],
            result["SecretValues"][1]["SecretString"]
        );
        assert_eq!(result["Errors"][0]["SecretId"], "missing");
        assert_eq!(
            result["Errors"][0]["ErrorCode"],
            "ResourceNotFoundException"
        );
        assert_eq!(
            result["Errors"][1]["ErrorCode"],
            "InvalidParameterException"
        );
        gates.policy.store(false, Ordering::SeqCst);
        let before = kms.decrypt_calls.load(Ordering::SeqCst);
        let result = batch(&handler, json!({"SecretIdList":[foreign,"shared"]})).await;
        assert_eq!(result["SecretValues"].as_array().unwrap().len(), 1);
        assert_eq!(result["Errors"][0]["ErrorCode"], "AccessDeniedException");
        assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), before + 1);
        assert!(!result["Errors"].to_string().contains("value-"));
        let created_after_miss = create(&handler, "missing", "000000000000").await;
        let result = batch(&handler, json!({"SecretIdList":["missing"]})).await;
        assert_eq!(result["SecretValues"][0]["ARN"], created_after_miss);
        let before = kms.decrypt_calls.load(Ordering::SeqCst);
        gates.batch.store(false, Ordering::SeqCst);
        assert!(matches!(
            handler
                .process(&request(
                    "BatchGetSecretValue",
                    json!({"SecretIdList":[foreign]})
                ))
                .await,
            Err(SecretsError::AccessDenied)
        ));
        assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), before);
    }

    #[tokio::test]
    async fn identity_and_kms_denials_are_per_item_and_rechecked() {
        let (handler, kms, registry) = setup();
        create(&handler, "secret", "000000000000").await;
        let gates = gates(&registry);
        gates.get.store(false, Ordering::SeqCst);
        let result = batch(&handler, json!({"SecretIdList":["secret"]})).await;
        assert_eq!(result["Errors"][0]["ErrorCode"], "AccessDeniedException");
        assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), 0);
        gates.get.store(true, Ordering::SeqCst);
        kms.decrypt_mode.store(1, Ordering::SeqCst);
        let result = batch(&handler, json!({"SecretIdList":["secret"]})).await;
        assert_eq!(result["SecretValues"], json!([]));
        assert_eq!(result["Errors"][0]["ErrorCode"], "DecryptionFailure");
        assert!(!result.to_string().contains("value-"));
        kms.decrypt_mode.store(0, Ordering::SeqCst);
        let result = batch(&handler, json!({"SecretIdList":["secret"]})).await;
        assert_eq!(result["SecretValues"][0]["Name"], "secret");
    }

    #[tokio::test]
    async fn empty_filters_paginate_only_caller_account_and_check_list_permission() {
        let (handler, _kms, registry) = setup();
        create(&handler, "a", "000000000000").await;
        create(&handler, "b", "000000000000").await;
        create(&handler, "foreign", "777777777777").await;
        let gates = gates(&registry);
        let first = batch(&handler, json!({"Filters":[],"MaxResults":1})).await;
        assert_eq!(first["SecretValues"][0]["Name"], "a");
        let token = first["NextToken"].as_str().unwrap();
        gates.list.store(false, Ordering::SeqCst);
        assert!(matches!(
            handler
                .process(&request(
                    "BatchGetSecretValue",
                    json!({"Filters":[],"MaxResults":1,"NextToken":token})
                ))
                .await,
            Err(SecretsError::AccessDenied)
        ));
        gates.list.store(true, Ordering::SeqCst);
        gates.get.store(false, Ordering::SeqCst);
        let second = batch(
            &handler,
            json!({"Filters":[],"MaxResults":1,"NextToken":token}),
        )
        .await;
        assert_eq!(second["Errors"][0]["SecretId"], "b");
        assert_eq!(second["SecretValues"], json!([]));
        assert!(second.get("NextToken").is_none());
        let mut foreign = request(
            "BatchGetSecretValue",
            json!({"Filters":[],"MaxResults":1,"NextToken":token}),
        );
        foreign.account_id = "777777777777".to_owned();
        assert!(matches!(
            handler.process(&foreign).await,
            Err(SecretsError::InvalidNextToken)
        ));
    }
}
