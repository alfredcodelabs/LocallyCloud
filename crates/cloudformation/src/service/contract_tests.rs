use super::*;
use axum::response::IntoResponse;
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_state::{StateCipher, StateDb};

const ACCOUNT: &str = "000000000000";
const REGION: &str = "us-east-1";

struct Fixture {
    handler: CfnHandler,
    registry: Arc<ServiceRegistry>,
    db: StateDb,
    root: std::path::PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let registry = ServiceRegistry::with_known_services();
        locallycloud_sqs::register(&registry);
        locallycloud_s3::register(&registry);
        registry.set_internal_dispatcher(Arc::new(InternalDispatcher::new_shared(
            &registry,
            ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: std::time::Duration::from_secs(1),
            },
            LegacyHealth::new(false),
            REGION.into(),
            ACCOUNT.into(),
        )));
        let root = std::env::temp_dir().join(format!(
            "locallycloud-cfn-contract-tests-{}",
            uuid::Uuid::new_v4()
        ));
        let db = StateDb::open(root.join("state.sqlite3")).unwrap();
        let handler = CfnHandler {
            store: CfnStore::with_cipher(&db, StateCipher::with_key(&[9; 32])).unwrap(),
            ..CfnHandler::new(Arc::downgrade(&registry))
        };
        Self {
            handler,
            registry,
            db,
            root,
        }
    }
    fn restart(&mut self) {
        self.handler = CfnHandler {
            store: CfnStore::with_cipher(&self.db, StateCipher::with_key(&[9; 32])).unwrap(),
            ..CfnHandler::new(Arc::downgrade(&self.registry))
        };
    }
    async fn call(&self, action: &str, pairs: &[(&str, String)]) -> (http::StatusCode, String) {
        let mut fields = vec![("Action", action.to_owned())];
        if action != "GetTemplateSummary" && !pairs.iter().any(|(key, _)| *key == "StackName") {
            fields.push(("StackName", "contract".into()));
        }
        fields.extend_from_slice(pairs);
        let body = fields
            .into_iter()
            .map(|(key, value)| {
                let value = value
                    .bytes()
                    .map(|byte| format!("%{byte:02X}"))
                    .collect::<String>();
                format!("{key}={value}")
            })
            .collect::<Vec<_>>()
            .join("&");
        let response = self
            .handler
            .handle(ServiceRequest {
                method: Method::POST,
                uri: "/".parse().unwrap(),
                headers: [
                (http::header::AUTHORIZATION,http::HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=OPERATOR/19700101/us-east-1/cloudformation/aws4_request")),
                (http::header::HeaderName::from_static("x-locallycloud-verified-external-sigv4"),http::HeaderValue::from_static("1")),
            ].into_iter().collect(),
                body: Bytes::from(body),
                region: REGION.into(),
                account_id: ACCOUNT.into(),
                request_id: uuid::Uuid::new_v4().to_string(),
            })
            .await;
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }
    async fn ok(&self, action: &str, pairs: &[(&str, String)]) -> String {
        let (status, body) = self.call(action, pairs).await;
        assert!(status.is_success(), "{action}: {body}");
        body
    }
    async fn terminal(&self) -> Stack {
        self.terminal_named("contract").await
    }
    async fn terminal_named(&self, name: &str) -> Stack {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let stack = self.handler.store.get(ACCOUNT, REGION, name).or_else(|| {
                    self.handler
                        .store
                        .list_with_deleted(ACCOUNT, REGION)
                        .into_iter()
                        .find(|stack| stack.stack_name == name)
                });
                // The stack can briefly be absent while it moves into the deletion archive.
                if let Some(stack) = stack.filter(|stack| {
                    !stack.status.is_in_progress()
                        && self.handler.store.operation(ACCOUNT, REGION, name).is_ok()
                }) {
                    return stack;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("stack {name} did not reach a terminal state"))
    }
    async fn queue_visibility(&self, url: &str) -> String {
        let headers = [(
            http::header::HeaderName::from_static("x-amz-target"),
            http::HeaderValue::from_static("AmazonSQS.GetQueueAttributes"),
        )]
        .into_iter()
        .collect();
        let (status, bytes) = self
            .handler
            .provisioner(REGION, ACCOUNT)
            .call(
                "sqs",
                Method::POST,
                "/",
                headers,
                Bytes::from(
                    serde_json::json!({"QueueUrl":url,"AttributeNames":["VisibilityTimeout"]})
                        .to_string(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        value["Attributes"]["VisibilityTimeout"]
            .as_str()
            .unwrap()
            .to_owned()
    }
    async fn finish(self) {
        let root = self.root.clone();
        drop(self);
        tokio::fs::remove_dir_all(root).await.unwrap();
    }
}
fn queue(timeout: u32) -> Value {
    serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue","Properties":{"VisibilityTimeout":timeout}},"Other":{"Type":"AWS::SQS::Queue"}}})
}
fn body(template: &Value) -> (&'static str, String) {
    ("TemplateBody", template.to_string())
}

#[tokio::test]
async fn dhcp_replacement_rollback_restores_the_association_on_the_same_vpc() {
    let f = Fixture::new();
    locallycloud_ec2::register(&f.registry);
    let template = |server: &str| {
        serde_json::json!({
            "Resources": {
                "Options": {"Type":"AWS::EC2::DHCPOptions","Properties":{"DomainNameServers":[server]}},
                "VPC": {"Type":"AWS::EC2::VPC","Properties":{"CidrBlock":"10.52.0.0/16"}},
                "Binding": {"Type":"AWS::EC2::VPCDHCPOptionsAssociation","Properties":{
                    "DhcpOptionsId":{"Ref":"Options"},"VpcId":{"Ref":"VPC"}
                }}
            }
        })
    };
    f.ok("CreateStack", &[body(&template("AmazonProvidedDNS"))])
        .await;
    let created = f.terminal().await;
    assert_eq!(created.status, StackStatus::CreateComplete);
    let physical = |logical: &str| {
        created
            .resources
            .iter()
            .find(|item| item.logical_id == logical)
            .unwrap()
            .physical_id
            .clone()
    };
    let original = physical("Options");
    let vpc = physical("VPC");
    let mut updated = template("10.52.0.2");
    updated["Resources"]["Broken"] = serde_json::json!({
        "Type":"AWS::SQS::Queue","DependsOn":"Binding","Properties":{"VisibilityTimeout":999999}
    });
    f.ok("UpdateStack", &[body(&updated)]).await;
    let restored = f.terminal().await;
    assert_eq!(restored.status, StackStatus::UpdateRollbackComplete);
    let (status, response) = f
        .handler
        .provisioner(REGION, ACCOUNT)
        .call(
            "ec2",
            Method::POST,
            "/",
            http::HeaderMap::new(),
            Bytes::from(format!(
                "Action=DescribeVpcs&Version=2016-11-15&VpcId.1={vpc}"
            )),
        )
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert!(String::from_utf8_lossy(&response)
        .contains(&format!("<dhcpOptionsId>{original}</dhcpOptionsId>")));
    f.finish().await;
}

#[tokio::test]
async fn unsupported_generated_secret_update_preserves_rollback() {
    struct Secret;
    #[async_trait::async_trait]
    impl NativeHandler for Secret {
        async fn handle(&self, request: ServiceRequest) -> Response {
            match request.headers.get("x-amz-target").and_then(|value| value.to_str().ok()) {
                Some("secretsmanager.GetRandomPassword") => {
                    axum::Json(serde_json::json!({"RandomPassword":"synthetic"})).into_response()
                }
                Some("secretsmanager.CreateSecret") => {
                    axum::Json(serde_json::json!({"ARN":"arn:aws:secretsmanager:us-east-1:000000000000:secret:example-abc123"})).into_response()
                }
                _ => http::StatusCode::BAD_REQUEST.into_response(),
            }
        }
    }
    let f = Fixture::new();
    f.registry.register_native(
        ServiceName::new("secretsmanager"),
        ServiceMetadata::new(AwsProtocol::Json11, None),
        Arc::new(Secret),
    );
    let template = |length| {
        serde_json::json!({
            "Resources": {"Secret":{"Type":"AWS::SecretsManager::Secret","Properties":{
                "Name":"example","GenerateSecretString":{"PasswordLength":length}
            }}},
            "Outputs":{"SecretArn":{"Value":{"Ref":"Secret"}}}
        })
    };
    f.ok("CreateStack", &[body(&template(24))]).await;
    let created = f.terminal().await;
    assert_eq!(created.status, StackStatus::CreateComplete);
    f.ok("UpdateStack", &[body(&template(32))]).await;
    let restored = f.terminal().await;
    assert_eq!(restored.status, StackStatus::UpdateRollbackComplete);
    assert_eq!(
        restored.resources[0].physical_id,
        created.resources[0].physical_id
    );
    assert!(restored.events.iter().any(|event| {
        event
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("changing GenerateSecretString in place"))
    }));
    f.finish().await;
}

#[tokio::test]
async fn protection_and_policy_survive_restart_and_guard_actual_resources() {
    let mut f = Fixture::new();
    let deny=serde_json::json!({"Statement":[{"Effect":"Deny","Action":"Update:*","Principal":"*","Resource":"*"}]}).to_string();
    let allow=serde_json::json!({"Statement":[{"Effect":"Allow","Action":"Update:*","Principal":"*","Resource":"*"}]}).to_string();
    f.ok(
        "CreateStack",
        &[
            body(&queue(60)),
            ("EnableTerminationProtection", "true".into()),
            ("StackPolicyBody", deny.clone()),
        ],
    )
    .await;
    let created = f.terminal().await;
    assert_eq!(created.status, StackStatus::CreateComplete);
    let url = created.resource("Queue").unwrap().physical_id.clone();
    f.restart();
    assert!(f
        .ok("DescribeStacks", &[])
        .await
        .contains("<EnableTerminationProtection>true</EnableTerminationProtection>"));
    assert!(f.ok("GetStackPolicy", &[]).await.contains("Update:*"));
    let before = f.terminal().await.events.len();
    let (status, reason) = f.call("DeleteStack", &[]).await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert!(reason.contains("termination protection"));
    assert_eq!(f.terminal().await.events.len(), before);
    assert_eq!(f.queue_visibility(&url).await, "60");
    f.ok("UpdateStack", &[body(&queue(120))]).await;
    assert_eq!(
        f.terminal().await.status,
        StackStatus::UpdateRollbackComplete
    );
    assert_eq!(f.queue_visibility(&url).await, "60");
    f.ok(
        "UpdateStack",
        &[
            body(&queue(120)),
            ("StackPolicyDuringUpdateBody", allow.clone()),
        ],
    )
    .await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    assert_eq!(f.queue_visibility(&url).await, "120");
    assert!(f.ok("GetStackPolicy", &[]).await.contains("Deny"));
    let removed = serde_json::json!({"Resources":{"Other":{"Type":"AWS::SQS::Queue"}}});
    f.ok("UpdateStack", &[body(&removed)]).await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateFailed);
    assert_eq!(f.queue_visibility(&url).await, "120");
    f.ok("SetStackPolicy", &[("StackPolicyBody", allow)]).await;
    f.ok("UpdateStack", &[body(&queue(240))]).await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    assert_eq!(f.queue_visibility(&url).await, "240");
    f.ok(
        "UpdateTerminationProtection",
        &[("EnableTerminationProtection", "false".into())],
    )
    .await;
    f.restart();
    f.ok("DeleteStack", &[]).await;
    assert_eq!(f.terminal().await.status, StackStatus::DeleteComplete);
    f.finish().await;
}

#[tokio::test]
async fn retention_recovers_failed_delete_without_losing_bucket_objects() {
    let mut f = Fixture::new();
    let bucket = format!("contract-{}", uuid::Uuid::new_v4().simple());
    let template = serde_json::json!({"Resources":{"Bucket":{"Type":"AWS::S3::Bucket","Properties":{"BucketName":bucket}}}});
    f.ok("CreateStack", &[body(&template)]).await;
    assert_eq!(f.terminal().await.status, StackStatus::CreateComplete);
    let provisioner = f.handler.provisioner(REGION, ACCOUNT);
    assert!(f
        .call(
            "DeleteStack",
            &[("RetainResources.member.1", "Bucket".into())]
        )
        .await
        .0
        .is_client_error());
    let (status, _) = provisioner
        .call(
            "s3",
            Method::PUT,
            &format!("/{bucket}/record"),
            Default::default(),
            Bytes::from_static(b"preserved"),
        )
        .await
        .unwrap();
    assert!(status < 300);
    f.ok("DeleteStack", &[]).await;
    assert_eq!(f.terminal().await.status, StackStatus::DeleteFailed);
    f.restart();
    assert!(f
        .call(
            "DeleteStack",
            &[("RetainResources.member.1", "Unknown".into())]
        )
        .await
        .0
        .is_client_error());
    f.ok(
        "DeleteStack",
        &[("RetainResources.member.1", "Bucket".into())],
    )
    .await;
    let deleted = f.terminal().await;
    assert_eq!(deleted.status, StackStatus::DeleteComplete);
    assert_eq!(deleted.resource("Bucket").unwrap().status, "DELETE_SKIPPED");
    let (status, bytes) = provisioner
        .call(
            "s3",
            Method::GET,
            &format!("/{bucket}/record"),
            Default::default(),
            Bytes::new(),
        )
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(bytes, b"preserved"[..]);
    drop(provisioner);
    f.finish().await;
}

#[tokio::test]
async fn parameter_constraints_previous_template_and_resource_lookups_share_the_public_contract() {
    let f = Fixture::new();
    let template = serde_json::json!({"Parameters":{"Mode":{"Type":"String","Default":"good","AllowedValues":["good"],"AllowedPattern":"[a-z]+","MinLength":2,"MaxLength":8},"Numbers":{"Type":"List<Number>","Default":"2,3"}},"Resources":{"Queue":{"Type":"AWS::SQS::Queue"},"Other":{"Type":"AWS::SQS::Queue"}},"Outputs":{"Second":{"Value":{"Fn::Select":[1,{"Ref":"Numbers"}]}}}});
    let invalid = f
        .call(
            "CreateStack",
            &[
                body(&template),
                ("Parameters.member.1.ParameterKey", "Mode".into()),
                ("Parameters.member.1.ParameterValue", "bad".into()),
            ],
        )
        .await;
    assert!(invalid.0.is_client_error());
    assert!(f.handler.store.get(ACCOUNT, REGION, "contract").is_none());
    f.ok("CreateStack", &[body(&template)]).await;
    let stack = f.terminal().await;
    assert_eq!(stack.status, StackStatus::CreateComplete);
    assert_eq!(stack.outputs[0].value, "3");
    f.ok(
        "UpdateStack",
        &[
            ("UsePreviousTemplate", "true".into()),
            ("Tags.member.1.Key", "revision".into()),
            ("Tags.member.1.Value", "two".into()),
        ],
    )
    .await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    assert!(f
        .call(
            "UpdateStack",
            &[body(&template), ("UsePreviousTemplate", "true".into())]
        )
        .await
        .0
        .is_client_error());
    let resource = f
        .ok(
            "DescribeStackResources",
            &[("LogicalResourceId", "Queue".into())],
        )
        .await;
    assert_eq!(resource.matches("<member>").count(), 1);
    assert!(resource.contains("<LogicalResourceId>Queue</LogicalResourceId>"));
    let physical = stack.resource("Queue").unwrap().physical_id.clone();
    // Call the same target resolver without the default StackName injected by this fixture.
    let q = Query {
        documents: Default::default(),
        resolved_ssm: Default::default(),
        params: [("PhysicalResourceId".into(), physical)].into(),
    };
    assert_eq!(
        f.handler
            .describe_stack_resources(&q, REGION, ACCOUNT)
            .unwrap()
            .matches("<member>")
            .count(),
        2
    );
    assert!(f
        .handler
        .describe_stack_resources(&q, REGION, "111111111111")
        .is_err());
    let large = serde_json::json!({"Metadata":{"Padding":"x".repeat(documents::INLINE_TEMPLATE_LIMIT)},"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}}});
    assert!(f
        .call("UpdateStack", &[body(&large)])
        .await
        .0
        .is_client_error());
    f.finish().await;
}

#[tokio::test]
async fn request_receipts_survive_restart_reject_changed_payloads_and_label_events() {
    let mut f = Fixture::new();
    let initial = queue(60);
    let response = f
        .ok(
            "CreateStack",
            &[
                body(&initial),
                ("ClientRequestToken", "create-token".into()),
            ],
        )
        .await;
    let created = f.terminal().await;
    let url = created.resource("Queue").unwrap().physical_id.clone();
    assert!(created
        .events
        .iter()
        .all(|event| event.client_request_token.as_deref() == Some("create-token")));
    f.restart();
    let repeated = f
        .ok(
            "CreateStack",
            &[
                body(&initial),
                ("ClientRequestToken", "create-token".into()),
            ],
        )
        .await;
    assert!(response.contains(&created.stack_id));
    assert!(repeated.contains(&created.stack_id));
    assert_eq!(f.terminal().await.events.len(), created.events.len());
    f.ok(
        "UpdateStack",
        &[
            body(&queue(120)),
            ("ClientRequestToken", "update-token".into()),
        ],
    )
    .await;
    let updated = f.terminal().await;
    assert!(updated.events[created.events.len()..]
        .iter()
        .all(|event| event.client_request_token.as_deref() == Some("update-token")));
    f.restart();
    f.ok(
        "UpdateStack",
        &[
            body(&queue(120)),
            ("ClientRequestToken", "update-token".into()),
        ],
    )
    .await;
    assert_eq!(f.terminal().await.events.len(), updated.events.len());
    let (status, reason) = f
        .call(
            "UpdateStack",
            &[
                body(&queue(240)),
                ("ClientRequestToken", "update-token".into()),
            ],
        )
        .await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert!(reason.contains("TokenAlreadyExistsException"));
    assert_eq!(f.queue_visibility(&url).await, "120");
    assert_eq!(f.terminal().await.events.len(), updated.events.len());
    let events = f.ok("DescribeStackEvents", &[]).await;
    assert_eq!(
        events.matches("<ClientRequestToken>").count(),
        updated.events.len()
    );
    f.finish().await;
}

#[tokio::test]
async fn scoped_imports_resolve_native_properties_and_protect_exports_across_restart() {
    let mut f = Fixture::new();
    let producer = |timeout: u32, value: &str| serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue","Properties":{"VisibilityTimeout":timeout}}},"Outputs":{"Shared":{"Value":value,"Export":{"Name":"SharedVisibility"}}}});
    f.ok(
        "CreateStack",
        &[("StackName", "Producer".into()), body(&producer(60, "120"))],
    )
    .await;
    let before = f.terminal_named("Producer").await;
    assert_eq!(before.status, StackStatus::CreateComplete);
    let producer_url = before.resource("Queue").unwrap().physical_id.clone();
    let consumer = serde_json::json!({"Mappings":{"Regional":{"us-east-1":{"Delay":"2"}}},"Resources":{"Queue":{"Type":"AWS::SQS::Queue","Properties":{"VisibilityTimeout":{"Fn::ImportValue":"SharedVisibility"},"DelaySeconds":{"Fn::FindInMap":["Regional",{"Ref":"AWS::Region"},"Delay"]}}}},"Outputs":{"Shared":{"Value":{"Fn::ImportValue":"SharedVisibility"}},"Mapped":{"Value":{"Fn::FindInMap":["Regional",{"Ref":"AWS::Region"},"Delay"]}}}});
    f.ok(
        "CreateStack",
        &[("StackName", "Consumer".into()), body(&consumer)],
    )
    .await;
    let consumed = f.terminal_named("Consumer").await;
    assert_eq!(consumed.status, StackStatus::CreateComplete);
    assert_eq!(
        f.queue_visibility(&consumed.resource("Queue").unwrap().physical_id)
            .await,
        "120"
    );
    assert_eq!(
        consumed
            .outputs
            .iter()
            .find(|output| output.key == "Mapped")
            .unwrap()
            .value,
        "2"
    );
    f.restart();
    let exports = f.ok("ListExports", &[]).await;
    assert!(exports.contains("SharedVisibility"));
    assert!(exports.contains(&before.stack_id));
    let imports = f
        .ok("ListImports", &[("ExportName", "SharedVisibility".into())])
        .await;
    assert!(imports.contains("<member>Consumer</member>"));
    assert!(f
        .call("DeleteStack", &[("StackName", "Producer".into())])
        .await
        .0
        .is_client_error());
    assert!(f
        .call(
            "CreateStack",
            &[
                ("StackName", "Duplicate".into()),
                body(&producer(30, "120"))
            ]
        )
        .await
        .0
        .is_client_error());
    assert!(f.handler.store.get(ACCOUNT, REGION, "Duplicate").is_none());
    f.ok(
        "UpdateStack",
        &[
            ("StackName", "Producer".into()),
            body(&producer(240, "240")),
        ],
    )
    .await;
    assert_eq!(
        f.terminal_named("Producer").await.status,
        StackStatus::UpdateRollbackComplete
    );
    assert_eq!(f.queue_visibility(&producer_url).await, "60");
    assert_eq!(
        f.handler.store.export_values(ACCOUNT, REGION)["SharedVisibility"],
        "120"
    );
    f.ok("DeleteStack", &[("StackName", "Consumer".into())])
        .await;
    assert_eq!(
        f.terminal_named("Consumer").await.status,
        StackStatus::DeleteComplete
    );
    f.ok(
        "UpdateStack",
        &[
            ("StackName", "Producer".into()),
            body(&producer(240, "240")),
        ],
    )
    .await;
    assert_eq!(
        f.terminal_named("Producer").await.status,
        StackStatus::UpdateComplete
    );
    assert_eq!(
        f.handler.store.export_values(ACCOUNT, REGION)["SharedVisibility"],
        "240"
    );
    f.ok("DeleteStack", &[("StackName", "Producer".into())])
        .await;
    assert_eq!(
        f.terminal_named("Producer").await.status,
        StackStatus::DeleteComplete
    );
    f.finish().await;
}

#[tokio::test]
async fn url_documents_are_snapshotted_and_changesets_expose_the_processed_template() {
    let f = Fixture::new();
    let bucket = format!("documents-{}", uuid::Uuid::new_v4().simple());
    let provisioner = f.handler.provisioner(REGION, ACCOUNT);
    let (status, _) = provisioner
        .call(
            "s3",
            Method::PUT,
            &format!("/{bucket}"),
            Default::default(),
            Bytes::new(),
        )
        .await
        .unwrap();
    assert!(status < 300);
    let template = serde_json::json!({"Metadata":{"Padding":"x".repeat(documents::INLINE_TEMPLATE_LIMIT)},"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}}});
    let (status, _) = provisioner
        .call(
            "s3",
            Method::PUT,
            &format!("/{bucket}/template.json"),
            Default::default(),
            Bytes::from(template.to_string()),
        )
        .await
        .unwrap();
    assert!(status < 300);
    let url = format!("https://{bucket}.s3.amazonaws.com/template.json");
    assert!(f
        .call(
            "CreateStack",
            &[body(&queue(60)), ("TemplateURL", url.clone())]
        )
        .await
        .0
        .is_client_error());
    f.ok("CreateStack", &[("TemplateURL", url)]).await;
    assert_eq!(f.terminal().await.status, StackStatus::CreateComplete);
    let policy=serde_json::json!({"Statement":[{"Effect":"Deny","Action":"Update:*","Principal":"*","Resource":"*"}]}).to_string();
    let (status, _) = provisioner
        .call(
            "s3",
            Method::PUT,
            &format!("/{bucket}/policy.json"),
            Default::default(),
            Bytes::from(policy),
        )
        .await
        .unwrap();
    assert!(status < 300);
    f.ok(
        "SetStackPolicy",
        &[(
            "StackPolicyURL",
            format!("https://{bucket}.s3.amazonaws.com/policy.json"),
        )],
    )
    .await;
    assert!(f.ok("GetStackPolicy", &[]).await.contains("Deny"));
    let mut changed = template;
    changed["Metadata"]["Revision"] = serde_json::json!(2);
    f.ok(
        "CreateChangeSet",
        &[
            ("ChangeSetName", "Previous".into()),
            ("ChangeSetType", "UPDATE".into()),
            ("UsePreviousTemplate", "true".into()),
            ("Tags.member.1.Key", "revision".into()),
            ("Tags.member.1.Value", "two".into()),
        ],
    )
    .await;
    let requested = Query {
        documents: Default::default(),
        resolved_ssm: Default::default(),
        params: [
            ("StackName".into(), "contract".into()),
            ("ChangeSetName".into(), "Previous".into()),
        ]
        .into(),
    };
    let cs = f
        .handler
        .lookup_change_set(&requested, REGION, ACCOUNT)
        .unwrap();
    let q = Query {
        documents: Default::default(),
        resolved_ssm: Default::default(),
        params: [("ChangeSetName".into(), cs.id)].into(),
    };
    let fetched = f.handler.get_template(&q, REGION, ACCOUNT).unwrap();
    assert!(fetched.contains("<StagesAvailable>"));
    assert!(fetched.contains("Padding"));
    f.ok("ExecuteChangeSet", &[("ChangeSetName", "Previous".into())])
        .await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    // The template engine must reject an unknown function before even the first resource is created.
    let unsupported = serde_json::json!({"Resources":{"First":{"Type":"AWS::SQS::Queue"}},"Outputs":{"Bad":{"Value":{"Fn::Unimplemented":"value"}}}});
    assert!(f
        .call("UpdateStack", &[body(&unsupported)])
        .await
        .0
        .is_client_error());
    let before = f.terminal().await;
    assert!(before.resource("First").is_none());
    let sam = serde_json::json!({"Transform":"AWS::Serverless-2016-10-31","Resources":{"Table":{"Type":"AWS::Serverless::SimpleTable"}}});
    f.ok(
        "CreateChangeSet",
        &[
            ("ChangeSetName", "TransformPreview".into()),
            ("ChangeSetType", "UPDATE".into()),
            body(&sam),
        ],
    )
    .await;
    let processed = f
        .ok(
            "GetTemplate",
            &[("ChangeSetName", "TransformPreview".into())],
        )
        .await;
    let original = f
        .ok(
            "GetTemplate",
            &[
                ("ChangeSetName", "TransformPreview".into()),
                ("TemplateStage", "Original".into()),
            ],
        )
        .await;
    assert!(processed.contains("AWS::DynamoDB::Table"));
    assert!(!processed.contains("AWS::Serverless::SimpleTable"));
    assert!(original.contains("AWS::Serverless::SimpleTable"));
    drop(provisioner);
    f.finish().await;
}

struct ScopedGate {
    stack: String,
    allow: std::sync::atomic::AtomicBool,
    seen: std::sync::Mutex<Vec<(String, String)>>,
}
impl locallycloud_core::integration::authorization::AuthorizationEvaluator for ScopedGate {
    fn strict_sigv4_required(&self) -> bool {
        true
    }
    fn authorize(
        &self,
        request: locallycloud_core::integration::authorization::AuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        self.seen
            .lock()
            .unwrap()
            .push((request.action.clone(), request.resource.clone()));
        if self.allow.load(std::sync::atomic::Ordering::Acquire) && request.resource == self.stack {
            Ok(())
        } else {
            Err(locallycloud_core::integration::authorization::AuthorizationError::Denied)
        }
    }
}
#[async_trait]
impl NativeHandler for ScopedGate {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::builder().status(501).body(Body::empty()).unwrap()
    }
}

#[tokio::test]
async fn controls_require_stack_permission_and_global_reads_cannot_smuggle_stack_scope() {
    let f = Fixture::new();
    f.ok("CreateStack", &[body(&queue(60))]).await;
    let stack = f.terminal().await;
    let gate = Arc::new(ScopedGate {
        stack: stack.stack_id.clone(),
        allow: std::sync::atomic::AtomicBool::new(false),
        seen: Default::default(),
    });
    f.registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        gate.clone(),
        gate.clone(),
    );
    for (operation,pairs) in [
        ("GetStackPolicy",vec![]),
        ("SetStackPolicy",vec![("StackPolicyBody",serde_json::json!({"Statement":[{"Effect":"Deny","Action":"Update:*","Principal":"*","Resource":"*"}]}).to_string())]),
        ("UpdateTerminationProtection",vec![("EnableTerminationProtection","true".into())]),
    ]{
        assert_eq!(f.call(operation,&pairs).await.0,http::StatusCode::FORBIDDEN);
    }
    let unchanged = f.terminal().await;
    assert!(!unchanged.termination_protection);
    assert!(unchanged.stack_policy.is_none());
    assert_eq!(unchanged.events.len(), stack.events.len());
    gate.allow.store(true, std::sync::atomic::Ordering::Release);
    f.ok("GetStackPolicy", &[]).await;
    f.ok(
        "UpdateTerminationProtection",
        &[("EnableTerminationProtection", "true".into())],
    )
    .await;
    assert!(f.terminal().await.termination_protection);
    // All three requests carry an existing StackName; that extra field must never narrow a collection action's IAM resource.
    for operation in ["ListStacks", "ListExports", "ListImports"] {
        assert_eq!(
            f.call(operation, &[("ExportName", "AnyName".into())])
                .await
                .0,
            http::StatusCode::FORBIDDEN
        );
    }
    let seen = gate.seen.lock().unwrap().clone();
    assert!(seen
        .iter()
        .filter(|(action, _)| matches!(
            action.as_str(),
            "cloudformation:ListStacks"
                | "cloudformation:ListExports"
                | "cloudformation:ListImports"
        ))
        .all(|(_, resource)| resource == "*"));
    f.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_metadata_commit_does_not_stall_the_async_runtime() {
    let f = Fixture::new();
    let connection = f.db.connection().unwrap();
    let ready = Arc::new(tokio::sync::Notify::new());
    let entered = ready.clone();
    let (release, wait) = std::sync::mpsc::channel();
    let writer = tokio::task::spawn_blocking(move || {
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        entered.notify_one();
        let _ = wait.recv_timeout(std::time::Duration::from_secs(5));
        connection.execute_batch("ROLLBACK").unwrap();
    });
    ready.notified().await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    let pairs = [body(&queue(60))];
    let (created, probe) = tokio::join!(f.call("CreateStack", &pairs), async {
        let result = tokio::time::timeout_at(deadline, async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            f.call("ListStacks", &[]).await
        })
        .await;
        let _ = release.send(());
        result
    });
    writer.await.unwrap();
    assert!(probe
        .expect("SQLite must not block the runtime")
        .0
        .is_success());
    assert!(created.0.is_success(), "{}", created.1);
    assert_eq!(f.terminal().await.status, StackStatus::CreateComplete);
    f.finish().await;
}

#[tokio::test]
async fn aws_template_validation_rejects_empty_resources_and_unknown_intrinsics_before_effects() {
    let f = Fixture::new();
    for template in [
        serde_json::json!({"Resources":{}}),
        serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Outputs":{"Unknown":{"Value":{"Fn::Imaginary":"x"}}}}),
    ] {
        for action in ["ValidateTemplate", "CreateStack", "CreateChangeSet"] {
            let (status, xml) = f
                .call(
                    action,
                    &[body(&template), ("ChangeSetName", "contract-probe".into())],
                )
                .await;
            assert_eq!(status, http::StatusCode::BAD_REQUEST, "{action}: {xml}");
            assert!(xml.contains("<Code>ValidationError</Code>"), "{xml}");
        }
        assert!(f
            .handler
            .store
            .list_with_deleted(ACCOUNT, REGION)
            .is_empty());
    }
    f.finish().await;
}

#[tokio::test]
async fn validate_template_sam_reports_the_transform_capability() {
    let f = Fixture::new();
    // Read-only AWS ValidateTemplate observations in us-east-1 on 2026-12-21.
    for (field, code) in [
        ("InlineCode", "def handler(event, context): return {}"),
        ("CodeUri", "s3://sample-artifacts/function.zip"),
    ] {
        let template = serde_json::json!({
            "Transform": crate::sam::TRANSFORM_NAME,
            "Resources": {"Worker": {
                "Type": "AWS::Serverless::Function",
                "Properties": {"Runtime": "python3.13", "Handler": "index.handler", (field): code}
            }}
        });
        let xml = f.ok("ValidateTemplate", &[body(&template)]).await;
        assert!(
            xml.contains("<Capabilities><member>CAPABILITY_AUTO_EXPAND</member></Capabilities>"),
            "{xml}"
        );
        assert!(!xml.contains("<DeclaredTransforms>"), "{xml}");
        let summary = f.ok("GetTemplateSummary", &[body(&template)]).await;
        assert!(
            summary.contains("<Capabilities><member>CAPABILITY_IAM</member></Capabilities>"),
            "{summary}"
        );
        assert!(summary.contains("<DeclaredTransforms>"), "{summary}");
    }
    f.finish().await;
}

#[tokio::test]
async fn validate_template_counts_unicode_characters_at_the_measured_aws_boundary() {
    let f = Fixture::new();
    for symbol in ["x", "é", "😀"] {
        for size in [
            documents::INLINE_TEMPLATE_LIMIT,
            documents::INLINE_TEMPLATE_LIMIT + 1,
        ] {
            let mut template = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Metadata":{"Padding":symbol}});
            let overhead = template.to_string().chars().count();
            template["Metadata"]["Padding"] =
                Value::String(format!("{symbol}{}", "x".repeat(size - overhead)));
            assert_eq!(template.to_string().chars().count(), size);
            let (status, xml) = f.call("ValidateTemplate", &[body(&template)]).await;
            assert_eq!(
                status.is_success(),
                size == documents::INLINE_TEMPLATE_LIMIT,
                "{symbol} {size}: {xml}"
            );
            if status.is_client_error() {
                assert!(xml.contains("<Code>ValidationError</Code>"));
            }
        }
    }
    f.finish().await;
}

#[tokio::test]
async fn change_set_history_survives_later_updates_and_stale_previews_cannot_run() {
    let mut f = Fixture::new();
    f.ok("CreateStack", &[body(&queue(30))]).await;
    assert_eq!(f.terminal().await.status, StackStatus::CreateComplete);
    for (name, timeout) in [("First", 40), ("Second", 50)] {
        f.ok(
            "CreateChangeSet",
            &[("ChangeSetName", name.into()), body(&queue(timeout))],
        )
        .await;
    }
    f.ok("ExecuteChangeSet", &[("ChangeSetName", "First".into())])
        .await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    let first = ("ChangeSetName", "First".to_owned());
    assert!(f
        .ok("DescribeChangeSet", std::slice::from_ref(&first))
        .await
        .contains("<ExecutionStatus>EXECUTE_COMPLETE</ExecutionStatus>"));
    let (status, xml) = f
        .call("DescribeChangeSet", &[("ChangeSetName", "Second".into())])
        .await;
    assert_eq!(
        status, 404,
        "executing a change set deletes the others: {xml}"
    );
    f.ok(
        "CreateChangeSet",
        &[("ChangeSetName", "Stale".into()), body(&queue(60))],
    )
    .await;
    f.ok("UpdateStack", &[body(&queue(70))]).await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateComplete);
    f.restart();
    let stale = ("ChangeSetName", "Stale".to_owned());
    assert!(f
        .ok("DescribeChangeSet", std::slice::from_ref(&stale))
        .await
        .contains("<ExecutionStatus>OBSOLETE</ExecutionStatus>"));
    let (status, xml) = f.call("ExecuteChangeSet", &[stale]).await;
    assert_eq!(status, 400, "{xml}");
    assert!(xml.contains("<Code>InvalidChangeSetStatus</Code>"), "{xml}");
    assert!(f
        .ok("DescribeChangeSet", &[first])
        .await
        .contains("<ExecutionStatus>EXECUTE_COMPLETE</ExecutionStatus>"));
    let stack = f.terminal().await;
    assert_eq!(stack.status, StackStatus::UpdateComplete);
    assert_eq!(stack.revision, 3);
    f.finish().await;
}

fn failing_update(timeout: u32) -> Value {
    serde_json::json!({"Resources":{
        "Queue":{"Type":"AWS::SQS::Queue","Properties":{"VisibilityTimeout":timeout}},
        "Other":{"Type":"AWS::SQS::Queue"},
        "Bad":{"Type":"AWS::SQS::Queue","DependsOn":"Queue","Properties":{"VisibilityTimeout":99999}}}})
}

#[tokio::test]
async fn rollback_stack_restores_a_failed_update_and_removes_a_failed_creation() {
    let f = Fixture::new();
    f.ok("CreateStack", &[body(&queue(30))]).await;
    let created = f.terminal().await;
    let url = created.resource("Queue").unwrap().physical_id.clone();
    f.ok(
        "UpdateStack",
        &[
            body(&failing_update(40)),
            ("DisableRollback", "true".into()),
        ],
    )
    .await;
    assert_eq!(f.terminal().await.status, StackStatus::UpdateFailed);
    assert_eq!(f.queue_visibility(&url).await, "40");
    let response = f.ok("RollbackStack", &[]).await;
    assert!(response.contains(&created.stack_id), "{response}");
    let restored = f.terminal().await;
    assert_eq!(
        restored.status,
        StackStatus::UpdateRollbackComplete,
        "{:?}",
        restored.events.last()
    );
    assert_eq!(f.queue_visibility(&url).await, "30");
    assert_eq!(restored.template_body, created.template_body);
    assert!(restored.resource("Bad").is_none());
    let (status, xml) = f.call("RollbackStack", &[]).await;
    assert_eq!(status, 400, "{xml}");

    let fresh = ("StackName", "fresh".to_owned());
    f.ok(
        "CreateStack",
        &[
            fresh.clone(),
            body(&failing_update(30)),
            ("DisableRollback", "true".into()),
        ],
    )
    .await;
    let failed = f.terminal_named("fresh").await;
    assert_eq!(failed.status, StackStatus::CreateFailed);
    let orphan = failed.resource("Queue").unwrap().physical_id.clone();
    assert_eq!(f.queue_visibility(&orphan).await, "30");
    f.ok("RollbackStack", std::slice::from_ref(&fresh)).await;
    let rolled_back = f.terminal_named("fresh").await;
    assert_eq!(rolled_back.status, StackStatus::RollbackComplete);
    assert!(rolled_back.resources.is_empty());
    assert!(!f
        .ok("DescribeStackResources", std::slice::from_ref(&fresh))
        .await
        .contains("<member>"));
    let headers = [(
        http::header::HeaderName::from_static("x-amz-target"),
        http::HeaderValue::from_static("AmazonSQS.GetQueueAttributes"),
    )]
    .into_iter()
    .collect();
    let (status, _) = f
        .handler
        .provisioner(REGION, ACCOUNT)
        .call(
            "sqs",
            Method::POST,
            "/",
            headers,
            Bytes::from(serde_json::json!({"QueueUrl":orphan}).to_string()),
        )
        .await
        .unwrap();
    assert_eq!(status, 400, "the created queue must be deleted");
    f.finish().await;
}

#[tokio::test]
async fn cancel_update_stack_rolls_back_through_resource_compensation() {
    let f = Fixture::new();
    f.ok("CreateStack", &[body(&queue(30))]).await;
    let created = f.terminal().await;
    let url = created.resource("Queue").unwrap().physical_id.clone();
    let (status, xml) = f.call("CancelUpdateStack", &[]).await;
    assert_eq!(status, 400, "{xml}");
    assert!(xml.contains("<Code>ValidationError</Code>"), "{xml}");
    let mut running = created.clone();
    running.status = StackStatus::UpdateInProgress;
    f.handler.store.put(ACCOUNT, REGION, running).unwrap();
    f.ok("CancelUpdateStack", &[]).await;
    let update = Query::parse(
        format!(
            "StackName=contract&TemplateBody={}",
            queue(45)
                .to_string()
                .bytes()
                .map(|byte| format!("%{byte:02X}"))
                .collect::<String>()
        )
        .as_bytes(),
    );
    f.handler
        .update_stack(&update, REGION, ACCOUNT)
        .await
        .unwrap();
    let stack = f.terminal().await;
    assert_eq!(stack.status, StackStatus::UpdateRollbackComplete);
    assert_eq!(stack.template_body, created.template_body);
    assert!(stack
        .events
        .iter()
        .any(|event| event.reason.as_deref() == Some("Stack update cancelled")));
    assert_eq!(f.queue_visibility(&url).await, "30");
    f.finish().await;
}

#[tokio::test]
async fn resources_to_skip_accepts_only_resources_whose_rollback_failed() {
    let f = Fixture::new();
    f.ok("CreateStack", &[body(&queue(30))]).await;
    let mut stuck = f.terminal().await;
    stuck.status = StackStatus::UpdateRollbackFailed;
    for resource in &mut stuck.resources {
        resource.rollback = None;
        if resource.logical_id == "Queue" {
            resource.status = "UPDATE_ROLLBACK_FAILED".into();
        }
    }
    f.handler.store.put(ACCOUNT, REGION, stuck).unwrap();
    let (status, xml) = f
        .call(
            "ContinueUpdateRollback",
            &[("ResourcesToSkip.member.1", "Other".into())],
        )
        .await;
    assert_eq!(status, 400, "{xml}");
    f.ok(
        "ContinueUpdateRollback",
        &[("ResourcesToSkip.member.1", "Queue".into())],
    )
    .await;
    let recovered = f.terminal().await;
    assert_eq!(recovered.status, StackStatus::UpdateRollbackComplete);
    assert_eq!(
        recovered.resource("Queue").unwrap().status,
        "UPDATE_COMPLETE"
    );
    assert!(recovered.events.iter().any(|event| {
        event.logical_id == "Queue" && event.reason.as_deref() == Some(rollback::SKIPPED_REASON)
    }));
    f.finish().await;
}

async fn kinesis(f: &Fixture, operation: &str, body: Value) -> (u16, Value) {
    let headers = [
        (
            http::header::HeaderName::from_static("x-amz-target"),
            http::HeaderValue::from_str(&format!("Kinesis_20131202.{operation}")).unwrap(),
        ),
        (
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/x-amz-json-1.1"),
        ),
    ]
    .into_iter()
    .collect();
    let (status, bytes) = f
        .handler
        .provisioner(REGION, ACCOUNT)
        .call(
            "kinesis",
            Method::POST,
            "/",
            headers,
            Bytes::from(body.to_string()),
        )
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn kinesis_name_change_replaces_the_stream_and_rollback_keeps_its_records() {
    let f = Fixture::new();
    locallycloud_kinesis::register(&f.registry);
    let stream = |name: &str, shards: u32, bad: bool| {
        let mut template = serde_json::json!({"Resources":{"Stream":{"Type":"AWS::Kinesis::Stream",
            "Properties":{"Name":name,"ShardCount":shards}}}});
        if bad {
            template["Resources"]["Bad"] = serde_json::json!({"Type":"AWS::SQS::Queue",
                "DependsOn":"Stream","Properties":{"VisibilityTimeout":99999}});
        }
        template
    };
    f.ok("CreateStack", &[body(&stream("first", 1, false))])
        .await;
    assert_eq!(f.terminal().await.status, StackStatus::CreateComplete);
    f.ok("UpdateStack", &[body(&stream("second", 1, false))])
        .await;
    let updated = f.terminal().await;
    assert_eq!(updated.status, StackStatus::UpdateComplete);
    assert_eq!(updated.resource("Stream").unwrap().physical_id, "second");
    let summary = |name: &str| serde_json::json!({"StreamName":name});
    assert_eq!(
        kinesis(&f, "DescribeStreamSummary", summary("first"))
            .await
            .0,
        400
    );
    let (status, reply) = kinesis(
        &f,
        "PutRecord",
        serde_json::json!({"StreamName":"second","Data":"aGVsbG8=","PartitionKey":"k"}),
    )
    .await;
    assert_eq!(status, 200, "{reply}");
    f.ok("UpdateStack", &[body(&stream("third", 1, true))])
        .await;
    let rolled_back = f.terminal().await;
    assert_eq!(rolled_back.status, StackStatus::UpdateRollbackComplete);
    assert_eq!(
        rolled_back.resource("Stream").unwrap().physical_id,
        "second"
    );
    assert_eq!(
        kinesis(&f, "DescribeStreamSummary", summary("third"))
            .await
            .0,
        400
    );
    let (_, shards) = kinesis(&f, "ListShards", summary("second")).await;
    let shard = shards["Shards"][0]["ShardId"].as_str().unwrap().to_owned();
    let (_, iterator) = kinesis(
        &f,
        "GetShardIterator",
        serde_json::json!({"StreamName":"second","ShardId":shard,"ShardIteratorType":"TRIM_HORIZON"}),
    )
    .await;
    let (_, records) = kinesis(
        &f,
        "GetRecords",
        serde_json::json!({"ShardIterator":iterator["ShardIterator"]}),
    )
    .await;
    assert_eq!(records["Records"].as_array().unwrap().len(), 1);
    let (status, xml) = f
        .call("UpdateStack", &[body(&stream("second", 2, false))])
        .await;
    assert!(status.is_success(), "{xml}");
    let denied = f.terminal().await;
    assert_eq!(denied.status, StackStatus::UpdateRollbackComplete);
    assert!(denied.events.iter().any(|event| event
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("resharding"))));
    f.finish().await;
}

async fn sqs(f: &Fixture, operation: &str, body: Value) -> (u16, Value) {
    let headers = [(
        http::header::HeaderName::from_static("x-amz-target"),
        http::HeaderValue::from_str(&format!("AmazonSQS.{operation}")).unwrap(),
    )]
    .into_iter()
    .collect();
    let (status, bytes) = f
        .handler
        .provisioner(REGION, ACCOUNT)
        .call(
            "sqs",
            Method::POST,
            "/",
            headers,
            Bytes::from(body.to_string()),
        )
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn create_only_changes_replace_resources_and_rollback_keeps_the_original() {
    let f = Fixture::new();
    let named = |name: &str, fifo: bool, bad: bool| {
        let mut queue =
            serde_json::json!({"Type":"AWS::SQS::Queue","Properties":{"QueueName":name}});
        if fifo {
            queue["Properties"]["FifoQueue"] = Value::Bool(true);
        }
        let mut template = serde_json::json!({"Resources":{"Queue":queue}});
        if bad {
            template["Resources"]["Bad"] = serde_json::json!({"Type":"AWS::SQS::Queue",
                "DependsOn":"Queue","Properties":{"VisibilityTimeout":99999}});
        }
        template
    };
    let url = |stack: &Stack| stack.resource("Queue").unwrap().physical_id.clone();
    f.ok("CreateStack", &[body(&named("first", false, false))])
        .await;
    let first = url(&f.terminal().await);
    f.ok("UpdateStack", &[body(&named("second", false, false))])
        .await;
    let updated = f.terminal().await;
    assert_eq!(updated.status, StackStatus::UpdateComplete);
    let second = url(&updated);
    assert!(second.ends_with("/second"), "{second}");
    assert_eq!(
        sqs(&f, "GetQueueUrl", serde_json::json!({"QueueName":"first"}))
            .await
            .0,
        400
    );
    let (status, _) = sqs(
        &f,
        "SendMessage",
        serde_json::json!({"QueueUrl":second,"MessageBody":"kept"}),
    )
    .await;
    assert_eq!(status, 200);
    assert_ne!(first, second);

    f.ok("UpdateStack", &[body(&named("third", false, true))])
        .await;
    let rolled_back = f.terminal().await;
    assert_eq!(rolled_back.status, StackStatus::UpdateRollbackComplete);
    assert_eq!(url(&rolled_back), second);
    assert_eq!(
        sqs(&f, "GetQueueUrl", serde_json::json!({"QueueName":"third"}))
            .await
            .0,
        400
    );
    let (_, received) = sqs(
        &f,
        "ReceiveMessage",
        serde_json::json!({"QueueUrl":second,"MaxNumberOfMessages":1}),
    )
    .await;
    assert_eq!(received["Messages"][0]["Body"], "kept");

    f.ok("UpdateStack", &[body(&named("second", true, false))])
        .await;
    let kept_name = f.terminal().await;
    assert_eq!(kept_name.status, StackStatus::UpdateRollbackComplete);
    assert!(kept_name.events.iter().any(|event| event
        .reason
        .as_deref()
        .is_some_and(|reason| reason.contains("custom-named resource requires replacing"))));
    assert_eq!(url(&kept_name), second);
    f.finish().await;
}

#[tokio::test]
async fn missing_iam_capability_uses_the_sdk_modeled_error_code_before_effects() {
    let f = Fixture::new();
    let role = serde_json::json!({"Resources":{"Role":{"Type":"AWS::IAM::Role","Properties":{
        "AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}}}}});
    let (status, xml) = f.call("CreateStack", &[body(&role)]).await;
    assert_eq!(status, 400, "{xml}");
    assert!(
        xml.contains("<Code>InsufficientCapabilitiesException</Code>"),
        "{xml}"
    );
    assert!(
        xml.contains("Requires capabilities : [CAPABILITY_IAM]"),
        "{xml}"
    );
    assert!(f
        .handler
        .store
        .list_with_deleted(ACCOUNT, REGION)
        .is_empty());
    f.finish().await;
}

#[tokio::test]
async fn get_template_summary_accepts_bodies_beyond_the_validate_template_limit() {
    let f = Fixture::new();
    for (symbol, characters) in [("x", 240_000), ("😀", documents::INLINE_TEMPLATE_LIMIT + 1)] {
        let mut template = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Metadata":{"Padding":""}});
        let overhead = template.to_string().chars().count();
        template["Metadata"]["Padding"] = Value::String(symbol.repeat(characters - overhead));
        let (status, xml) = f.call("GetTemplateSummary", &[body(&template)]).await;
        assert!(status.is_success(), "{symbol}: {xml}");
    }
    let oversized = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},
        "Metadata":{"Padding":"x".repeat(documents::SUMMARY_TEMPLATE_BYTES)}});
    let (status, xml) = f.call("GetTemplateSummary", &[body(&oversized)]).await;
    assert!(status.is_client_error(), "{xml}");
    f.finish().await;
}

#[tokio::test]
async fn allowed_patterns_apply_to_defaults_and_updates_without_changing_failed_stack_state() {
    let f = Fixture::new();
    let template = serde_json::json!({"Resources":{"Queue":{"Type":"AWS::SQS::Queue"}},"Parameters":{"Mode":{"Type":"String","Default":"a","AllowedPattern":"(?=a)a"}}});
    f.ok("ValidateTemplate", &[body(&template)]).await;
    f.ok("CreateStack", &[body(&template)]).await;
    let before = f.terminal().await;
    let invalid = f
        .call(
            "UpdateStack",
            &[
                ("UsePreviousTemplate", "true".into()),
                ("Parameters.member.1.ParameterKey", "Mode".into()),
                ("Parameters.member.1.ParameterValue", "b".into()),
            ],
        )
        .await;
    assert_eq!(invalid.0, http::StatusCode::BAD_REQUEST);
    assert!(invalid.1.contains("<Code>ValidationError</Code>"));
    let after = f.handler.store.find(ACCOUNT, REGION, "contract").unwrap();
    assert_eq!(before.parameters, after.parameters);
    assert_eq!(
        before.resources[0].physical_id,
        after.resources[0].physical_id
    );
    assert_eq!(after.status, StackStatus::CreateComplete);
    f.finish().await;
}

#[tokio::test]
async fn ssm_stack_parameters_snapshot_change_sets_and_refresh_previous_keys() {
    // https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-supplied-parameter-types.html
    let mut fixture = Fixture::new();
    locallycloud_ssm::register(&fixture.registry);

    async fn put(fixture: &Fixture, name: &str, kind: &str, value: &str) {
        let headers = [
            (
                http::header::HeaderName::from_static("x-amz-target"),
                http::HeaderValue::from_static("AmazonSSM.PutParameter"),
            ),
            (
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("application/x-amz-json-1.1"),
            ),
        ]
        .into_iter()
        .collect();
        let (status, body) = fixture
            .handler
            .provisioner(REGION, ACCOUNT)
            .call(
                "ssm",
                Method::POST,
                "/",
                headers,
                Bytes::from(
                    serde_json::json!({
                        "Name": name, "Type": kind, "Value": value, "Overwrite": true
                    })
                    .to_string(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(status, 200, "PutParameter {kind} {name}: {body:?}");
    }

    let template = serde_json::json!({
        "Parameters": {
            "QueueName": {
                "Type": "AWS::SSM::Parameter::Value<String>",
                "Default": "/default-queue"
            }
        },
        "Resources": {"Queue": {
            "Type": "AWS::SQS::Queue",
            "Properties": {"QueueName": {"Ref": "QueueName"}}
        }},
        "Outputs": {"Name": {"Value": {"Ref": "QueueName"}}}
    })
    .to_string();
    let parameter = ("Parameters.member.1.ParameterKey", "QueueName".into());
    let selected = (
        "Parameters.member.1.ParameterValue",
        "/selected-queue".into(),
    );
    let (status, error) = fixture
        .call(
            "CreateStack",
            &[
                ("TemplateBody", template.clone()),
                parameter.clone(),
                selected.clone(),
            ],
        )
        .await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert!(
        error.contains("SSM stack parameter was not found"),
        "{error}"
    );
    assert!(fixture
        .handler
        .store
        .get(ACCOUNT, REGION, "contract")
        .is_none());

    put(&fixture, "/wrong-kind", "StringList", "one,two").await;
    let (status, error) = fixture
        .call(
            "CreateStack",
            &[
                ("TemplateBody", template.clone()),
                parameter.clone(),
                ("Parameters.member.1.ParameterValue", "/wrong-kind".into()),
            ],
        )
        .await;
    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert!(
        error.contains("SSM stack parameter must be a String"),
        "{error}"
    );
    assert!(fixture
        .handler
        .store
        .get(ACCOUNT, REGION, "contract")
        .is_none());

    put(&fixture, "/selected-queue", "String", "ssm-first-queue").await;
    let change_set = ("ChangeSetName", "from-ssm".into());
    fixture
        .ok(
            "CreateChangeSet",
            &[
                ("ChangeSetType", "CREATE".into()),
                ("TemplateBody", template),
                change_set.clone(),
                parameter.clone(),
                selected,
            ],
        )
        .await;
    let details = fixture
        .ok("DescribeChangeSet", std::slice::from_ref(&change_set))
        .await;
    assert!(details.contains("<ParameterValue>/selected-queue</ParameterValue>"));
    assert!(details.contains("<ResolvedValue>ssm-first-queue</ResolvedValue>"));

    put(&fixture, "/selected-queue", "String", "ssm-next-queue").await;
    fixture.restart();
    fixture.ok("ExecuteChangeSet", &[change_set]).await;
    let created = fixture.terminal().await;
    assert_eq!(created.status, StackStatus::CreateComplete);
    assert_eq!(created.outputs[0].value, "ssm-first-queue");
    assert!(created
        .resource("Queue")
        .unwrap()
        .physical_id
        .ends_with("/ssm-first-queue"));

    fixture.restart();
    let details = fixture.ok("DescribeStacks", &[]).await;
    assert!(details.contains("<ParameterValue>/selected-queue</ParameterValue>"));
    assert!(details.contains("<ResolvedValue>ssm-first-queue</ResolvedValue>"));
    fixture
        .ok(
            "UpdateStack",
            &[
                ("UsePreviousTemplate", "true".into()),
                parameter,
                ("Parameters.member.1.UsePreviousValue", "true".into()),
            ],
        )
        .await;
    let updated = fixture.terminal().await;
    assert_eq!(updated.status, StackStatus::UpdateComplete);
    assert_eq!(updated.outputs[0].value, "ssm-next-queue");
    assert!(updated
        .resource("Queue")
        .unwrap()
        .physical_id
        .ends_with("/ssm-next-queue"));
    let details = fixture.ok("DescribeStacks", &[]).await;
    assert!(details.contains("<ParameterValue>/selected-queue</ParameterValue>"));
    assert!(details.contains("<ResolvedValue>ssm-next-queue</ResolvedValue>"));
}
