use super::*;

// AWS BatchGetSecretValue request limits, not emulator safeguards.
const MAX_BATCH_SECRETS: usize = 20;
const MAX_SECRET_ID_CHARS: usize = 2048;
const MAX_BATCH_TOKEN_CHARS: usize = 4096;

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
        let (ids, filters) = match (input.secret_id_list, input.filters) {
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
                (Some(ids), crate::filters::Filters::default())
            }
            (None, Some(filters)) => (None, crate::filters::Filters::compile(filters)?),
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
                    &filters,
                ))?;
                let query = String::from_utf8(binding).map_err(|_| SecretsError::Internal)?;
                // Frozen existing pages avoid rescanning the account for each continuation.
                let names = if input.next_token.is_some() {
                    Vec::new()
                } else {
                    self.store.list_filtered_names(
                        scope,
                        false,
                        protocol::SortBy::Name,
                        protocol::SortOrder::Ascending,
                        |record| filters.matches(record),
                    )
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
            json!({"Filters":[{"Key":"unknown","Values":["valid"]}]}),
            json!({"Filters":[{"Key":"name","Values":[]}]}),
            json!({"Filters":[{"Key":"name","Values":["x".repeat(513)]}]}),
        ] {
            assert!(matches!(
                handler.process(&request("BatchGetSecretValue", body)).await,
                Err(SecretsError::InvalidParameter)
            ));
        }
        for filter in [
            json!({}),
            json!({"Key":"name"}),
            json!({"Values":["valid"]}),
        ] {
            assert!(matches!(
                handler
                    .process(&request("BatchGetSecretValue", json!({"Filters":[filter]})))
                    .await,
                Err(SecretsError::UnsupportedField(_))
            ));
        }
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

    // Filter API is authoritative for prefix/case rules; the UI guide describes
    // additional word-search examples. Metadata selection never reads secret text.
    #[tokio::test]
    async fn filtered_batch_and_list_share_metadata_search_without_decrypting_other_secrets() {
        let (handler, kms, _registry) = setup();
        for (name, description, tags) in [
            (
                "ProdDatabase892",
                "Shared database credentials",
                json!([{"Key":"Service","Value":"ProdStore"},{"Key":"Env","Value":"Production"}]),
            ),
            (
                "ProdCache",
                "shared cache credentials",
                json!([{"Key":"service","Value":"ProdCache"},{"Key":"Env","Value":"Development"}]),
            ),
            (
                "prodDatabase",
                "Local data",
                json!([{"Key":"Env","Value":"production"}]),
            ),
        ] {
            handler
                .process(&request(
                    "CreateSecret",
                    json!({
                        "Name":name,"Description":description,"Tags":tags,
                        "SecretString":"PLAINTEXT_ONLY_NEEDLE"
                    }),
                ))
                .await
                .unwrap();
        }
        create(&handler, "ProdForeign", "777777777777").await;
        let mut regional = request(
            "CreateSecret",
            json!({"Name":"ProdOtherRegion","SecretString":"other-region"}),
        );
        regional.region = "us-west-2".into();
        handler.process(&regional).await.unwrap();
        let cases: Vec<(Value, &[&str])> = vec![
            (
                json!([{"Key":"name","Values":["Prod"]}]),
                &["ProdDatabase892", "ProdCache"],
            ),
            (
                json!([{"Key":"name","Values":["!Prod"]}]),
                &["prodDatabase"],
            ),
            (
                json!([{"Key":"name","Values":["ProdDatabase","prod"]}]),
                &["ProdDatabase892", "prodDatabase"],
            ),
            (
                json!([{"Key":"description","Values":["SHARED DATA"]}]),
                &["ProdDatabase892"],
            ),
            (
                json!([{"Key":"tag-key","Values":["Service"]}]),
                &["ProdDatabase892"],
            ),
            (
                json!([{"Key":"tag-key","Values":["service"]}]),
                &["ProdCache"],
            ),
            (
                json!([{"Key":"tag-value","Values":["Production"]}]),
                &["ProdDatabase892"],
            ),
            (
                json!([{"Key":"tag-value","Values":["production"]}]),
                &["prodDatabase"],
            ),
            (
                json!([{"Key":"name","Values":["Prod"]},{"Key":"tag-key","Values":["Service"]}]),
                &["ProdDatabase892"],
            ),
            (
                json!([{"Key":"all","Values":["DATABASE"]}]),
                &["ProdDatabase892", "prodDatabase"],
            ),
            (
                json!([{"Key":"all","Values":["Cache credentials"]}]),
                &["ProdDatabase892", "ProdCache"],
            ),
            (
                json!([{"Key":"all","Values":["ProdDatabase_892"]}]),
                &["ProdDatabase892", "ProdCache", "prodDatabase"],
            ),
            (
                json!([{"Key":"all","Values":["PLAINTEXT_ONLY_NEEDLE"]}]),
                &[],
            ),
            (
                json!([{"Key":"primary-region","Values":["us-east-1"]}]),
                &[],
            ),
            (
                json!([{"Key":"primary-region","Values":["!us-east-1"]}]),
                &["ProdDatabase892", "ProdCache", "prodDatabase"],
            ),
            (json!([{"Key":"owning-service","Values":["rds"]}]), &[]),
            (
                json!([{"Key":"owning-service","Values":["!rds"]}]),
                &["ProdDatabase892", "ProdCache", "prodDatabase"],
            ),
            (
                json!([{"Key":"name","Values":[""]}]),
                &["ProdDatabase892", "ProdCache", "prodDatabase"],
            ),
            (
                json!(vec![json!({"Key":"name","Values":["Prod"]}); 10]),
                &["ProdDatabase892", "ProdCache"],
            ),
            (
                json!([{"Key":"name","Values":vec!["Prod";10]}]),
                &["ProdDatabase892", "ProdCache"],
            ),
            (json!([{"Key":"name","Values":["a".repeat(512)]}]), &[]),
        ];
        for (filters, expected) in cases {
            let expected = expected
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<BTreeSet<_>>();
            let before = kms.decrypt_calls.load(Ordering::SeqCst);
            let listed: Value = serde_json::from_slice(
                &handler
                    .process(&request("ListSecrets", json!({"Filters":filters})))
                    .await
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), before);
            assert_eq!(
                listed["SecretList"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value["Name"].as_str().unwrap().to_owned())
                    .collect::<BTreeSet<_>>(),
                expected,
                "{filters}"
            );
            assert!(listed["SecretList"]
                .as_array()
                .unwrap()
                .iter()
                .all(|value| value.get("SecretString").is_none()
                    && value.get("SecretBinary").is_none()));
            let result = batch(&handler, json!({"Filters":filters})).await;
            assert_eq!(
                result["SecretValues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|value| value["Name"].as_str().unwrap().to_owned())
                    .collect::<BTreeSet<_>>(),
                expected,
                "{filters}"
            );
            assert_eq!(
                kms.decrypt_calls.load(Ordering::SeqCst),
                before + expected.len()
            );
            assert_eq!(result["Errors"], json!([]));
        }
    }

    #[tokio::test]
    async fn list_secrets_sorts_before_pagination_and_binds_order_to_token() {
        // AWS ListSecrets documents CreatedDate as the default sort attribute.
        let (handler, _kms, _registry) = setup();
        let scope = Scope::new("000000000000", "us-east-1");
        for (name, created, changed, accessed) in [
            ("c", 1.0, 4.0, None),
            ("a", 2.0, 5.0, Some(172_800)),
            ("b", 3.0, 3.0, Some(86_400)),
        ] {
            create(&handler, name, "000000000000").await;
            let slot = handler.store.resolve(&scope, name).unwrap();
            let mut guard = slot.lock().unwrap();
            let secret = guard.as_mut().unwrap();
            secret.created_date = created;
            secret.last_changed_date = changed;
            secret.last_accessed_date = accessed;
        }
        for (body, expected) in [
            (json!({}), ["c", "a", "b"]),
            (json!({"SortOrder":"desc"}), ["b", "a", "c"]),
            (
                json!({"SortBy":"last-changed-date","SortOrder":"asc"}),
                ["b", "c", "a"],
            ),
            (json!({"SortBy":"name","SortOrder":"desc"}), ["c", "b", "a"]),
            (
                json!({"SortBy":"last-accessed-date","SortOrder":"asc"}),
                ["c", "b", "a"],
            ),
            (
                json!({"SortBy":"last-accessed-date","SortOrder":"desc"}),
                ["a", "b", "c"],
            ),
        ] {
            let mut first_request = body.clone();
            first_request["MaxResults"] = json!(2);
            let first = list(&handler, first_request).await;
            let token = first["NextToken"].as_str().unwrap();
            assert_eq!(first["SecretList"][0]["Name"], expected[0]);
            assert_eq!(first["SecretList"][1]["Name"], expected[1]);

            let mut continuation = body;
            continuation["MaxResults"] = json!(2);
            continuation["NextToken"] = json!(token);
            let last = list(&handler, continuation.clone()).await;
            assert_eq!(last["SecretList"][0]["Name"], expected[2]);
            assert!(last.get("NextToken").is_none());

            continuation["SortBy"] = json!("last-changed-date");
            continuation["SortOrder"] = json!("desc");
            let error = handler.process(&request("ListSecrets", continuation)).await;
            assert!(matches!(error, Err(SecretsError::InvalidNextToken)));
        }

        for (body, code) in [
            (json!({"SortBy":"updated-date"}), "ValidationException"),
            (json!({"SortOrder":"descending"}), "ValidationException"),
        ] {
            let error = handler
                .process(&request("ListSecrets", body))
                .await
                .unwrap_err();
            assert_eq!(AwsError::from(error).code, code);
        }
    }

    #[tokio::test]
    async fn access_metadata_tracks_successful_reads_and_survives_restart() {
        let (_, kms, registry) = setup();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-state")
            .join(format!("sm-access-{}", Uuid::new_v4()))
            .join("state.sqlite3");
        let state = Arc::new(StateDb::open(path.clone()).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        for name in ["single", "batch", "unread"] {
            create(&handler, name, "000000000000").await;
        }

        kms.decrypt_mode.store(1, Ordering::SeqCst);
        assert!(matches!(
            handler
                .process(&request("GetSecretValue", json!({"SecretId": "unread"})))
                .await,
            Err(SecretsError::DecryptionFailure)
        ));
        kms.decrypt_mode.store(0, Ordering::SeqCst);
        let db = state.connection().unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_access BEFORE UPDATE ON sm_secrets
             WHEN OLD.name = 'unread' BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
        )
        .unwrap();
        let failed = handler
            .handle(request("GetSecretValue", json!({"SecretId": "unread"})))
            .await;
        assert_eq!(failed.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
        db.execute_batch("DROP TRIGGER reject_access").unwrap();
        drop(db);

        // A foreign ARN with a same-name secret in the caller's account must update
        // only the owner record. Otherwise the persisted caller row fails validation at load.
        let foreign = create(&handler, "unread", "777777777777").await;
        handler
            .process(&request("GetSecretValue", json!({"SecretId": foreign})))
            .await
            .unwrap();
        handler
            .process(&request("GetSecretValue", json!({"SecretId": "single"})))
            .await
            .unwrap();
        let result = batch(&handler, json!({"SecretIdList": ["batch"]})).await;
        assert_eq!(result["SecretValues"].as_array().unwrap().len(), 1);
        drop(handler);

        let reopened = SecretsManagerHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        let result = list(
            &reopened,
            json!({"SortBy":"last-accessed-date","SortOrder":"desc"}),
        )
        .await;
        assert_eq!(result["SecretList"][2]["Name"], "unread");
        assert!(result["SecretList"][2].get("LastAccessedDate").is_none());
        let mut owner_describe = request("DescribeSecret", json!({"SecretId": "unread"}));
        owner_describe.account_id = "777777777777".into();
        let owner: Value =
            serde_json::from_slice(&reopened.process(&owner_describe).await.unwrap()).unwrap();
        assert_eq!(owner["ARN"], foreign);
        assert!(owner["LastAccessedDate"].is_u64());
        for name in ["single", "batch"] {
            let describe = reopened
                .process(&request("DescribeSecret", json!({"SecretId": name})))
                .await
                .unwrap();
            let describe: Value = serde_json::from_slice(&describe).unwrap();
            let day = describe["LastAccessedDate"].as_u64().unwrap();
            assert_eq!(day % 86_400, 0);
            assert_eq!(describe["CreatedDate"], describe["LastChangedDate"]);

            let versions = reopened
                .process(&request("ListSecretVersionIds", json!({"SecretId": name})))
                .await
                .unwrap();
            let versions: Value = serde_json::from_slice(&versions).unwrap();
            assert_eq!(versions["Versions"][0]["LastAccessedDate"], day);
            let entry = result["SecretList"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["Name"] == name)
                .unwrap();
            assert_eq!(entry["LastAccessedDate"], day);
        }
        drop(reopened);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    async fn list(handler: &SecretsManagerHandler, body: Value) -> Value {
        serde_json::from_slice(
            &handler
                .process(&request("ListSecrets", body))
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn nonempty_filter_pages_bind_query_identity_and_scope_and_recheck_current_gates() {
        let (handler, kms, registry) = setup();
        create(&handler, "page/a", "000000000000").await;
        create(&handler, "page/b", "000000000000").await;
        create(&handler, "page/foreign", "777777777777").await;
        let gates = gates(&registry);
        let filters = json!([{"Key":"name","Values":["page/"]}]);
        for operation in ["BatchGetSecretValue", "ListSecrets"] {
            let first: Value = serde_json::from_slice(
                &handler
                    .process(&request(
                        operation,
                        json!({"Filters":filters,"MaxResults":1}),
                    ))
                    .await
                    .unwrap(),
            )
            .unwrap();
            let token = first["NextToken"].as_str().unwrap();
            for changed in [
                json!({"Filters":[{"Key":"name","Values":["page/b"]}],"MaxResults":1,"NextToken":token}),
                json!({"Filters":filters,"MaxResults":2,"NextToken":token}),
            ] {
                assert!(matches!(
                    handler.process(&request(operation, changed)).await,
                    Err(SecretsError::InvalidNextToken)
                ));
            }
            let continuation = json!({"Filters":filters,"MaxResults":1,"NextToken":token});
            let mut other = request(operation, continuation.clone());
            other.account_id = "777777777777".into();
            assert!(matches!(
                handler.process(&other).await,
                Err(SecretsError::InvalidNextToken)
            ));
            other = request(operation, continuation.clone());
            other.region = "us-west-2".into();
            assert!(matches!(
                handler.process(&other).await,
                Err(SecretsError::InvalidNextToken)
            ));
            other = request(operation, continuation.clone());
            other.headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=other-key/20261210/us-east-1/secretsmanager/aws4_request, SignedHeaders=host, Signature=00".parse().unwrap());
            assert!(matches!(
                handler.process(&other).await,
                Err(SecretsError::InvalidNextToken)
            ));
            gates.list.store(false, Ordering::SeqCst);
            assert!(matches!(
                handler
                    .process(&request(operation, continuation.clone()))
                    .await,
                Err(SecretsError::AccessDenied)
            ));
            gates.list.store(true, Ordering::SeqCst);
            let before = kms.decrypt_calls.load(Ordering::SeqCst);
            gates.get.store(false, Ordering::SeqCst);
            let current: Value = serde_json::from_slice(
                &handler
                    .process(&request(operation, continuation.clone()))
                    .await
                    .unwrap(),
            )
            .unwrap();
            if operation == "BatchGetSecretValue" {
                assert_eq!(current["SecretValues"], json!([]));
                assert_eq!(current["Errors"][0]["SecretId"], "page/b");
                assert_eq!(current["Errors"][0]["ErrorCode"], "AccessDeniedException");
            } else {
                assert_eq!(current["SecretList"][0]["Name"], "page/b");
            }
            assert_eq!(kms.decrypt_calls.load(Ordering::SeqCst), before);
            gates.get.store(true, Ordering::SeqCst);
        }
    }
}
