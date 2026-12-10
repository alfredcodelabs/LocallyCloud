use super::*;
use locallycloud_core::integration::authorization::{
    AuthorizationError, AuthorizationEvaluator, AuthorizationRequest, ResourcePolicyError,
};
use locallycloud_core::registry::{ServiceMetadata, ServiceName};
use std::sync::Mutex;

const OWNER: &str = "123456789012";
const CONSUMER: &str = "987654321098";
const REGION: &str = "us-east-1";

#[derive(Default)]
pub(super) struct Evaluator {
    pub(super) calls: Mutex<Vec<(AuthorizationRequest, Option<String>, String)>>,
    pub(super) deny: AtomicBool,
    pub(super) deny_identity: AtomicBool,
    pub(super) attested_organization: Mutex<Option<String>>,
}
impl AuthorizationEvaluator for Evaluator {
    fn strict_sigv4_required(&self) -> bool {
        true
    }
    fn authorize(&self, _: AuthorizationRequest) -> Result<(), AuthorizationError> {
        if self.deny_identity.load(Ordering::SeqCst) {
            Err(AuthorizationError::Denied)
        } else {
            Ok(())
        }
    }
    fn validate_resource_policy(&self, document: &str) -> Result<(), ResourcePolicyError> {
        let value: Value = serde_json::from_str(document)
            .map_err(|_| ResourcePolicyError::Malformed("JSON".into()))?;
        if value.get("Statement").is_none() {
            return Err(ResourcePolicyError::Malformed("Statement".into()));
        }
        Ok(())
    }
    fn authorize_resource_policy(
        &self,
        request: AuthorizationRequest,
        document: Option<&str>,
        owner: &str,
    ) -> Result<(), AuthorizationError> {
        let missing = document.is_none();
        // A narrow conditional seam, not a replacement IAM policy evaluator.
        let attested = self.attested_organization.lock().unwrap().clone();
        let wrong_organization = attested.as_deref().is_some_and(|current| {
            document
                .and_then(|document| serde_json::from_str::<Value>(document).ok())
                .and_then(|document| document.get("Statement").and_then(Value::as_array).cloned())
                .into_iter()
                .flatten()
                .any(|statement| {
                    statement
                        .pointer("/Condition/StringEquals/aws:PrincipalOrgID")
                        .and_then(Value::as_str)
                        .is_some_and(|grant| grant != current)
                })
        });
        self.calls
            .lock()
            .unwrap()
            .push((request, document.map(str::to_string), owner.into()));
        if missing || wrong_organization || self.deny.load(Ordering::SeqCst) {
            Err(AuthorizationError::Denied)
        } else {
            Ok(())
        }
    }
}
struct EmptyHandler;
#[async_trait]
impl NativeHandler for EmptyHandler {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}
pub(super) fn fixture() -> (Arc<ServiceRegistry>, SsmHandler, Arc<Evaluator>) {
    let registry = ServiceRegistry::with_known_services();
    let evaluator = Arc::new(Evaluator::default());
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        Arc::new(EmptyHandler),
        evaluator.clone(),
    );
    let handler = SsmHandler::new(Arc::downgrade(&registry));
    (registry, handler, evaluator)
}
pub(super) fn request(account: &str, operation: &str, body: Value) -> ServiceRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        "x-locallycloud-verified-external-sigv4",
        "1".parse().unwrap(),
    );
    headers.insert(
        http::header::CONTENT_TYPE,
        protocol::CONTENT_TYPE.parse().unwrap(),
    );
    headers.insert(
        "x-amz-target",
        format!("AmazonSSM.{operation}").parse().unwrap(),
    );
    headers.insert(http::header::AUTHORIZATION, "AWS4-HMAC-SHA256 Credential=synthetic-key/20261209/us-east-1/ssm/aws4_request, SignedHeaders=host, Signature=00".parse().unwrap());
    ServiceRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: body.to_string().into(),
        region: REGION.into(),
        account_id: account.into(),
        request_id: "resource-policy".into(),
    }
}
pub(super) async fn call(
    handler: &SsmHandler,
    account: &str,
    operation: &str,
    body: Value,
) -> Result<Value, SsmError> {
    handler.process(&request(account, operation, body)).await
}
fn arn(name: &str) -> String {
    Scope::new(OWNER, REGION).parameter_arn(name)
}
fn policy() -> String {
    json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":CONSUMER},"Action":["ssm:GetParameter","ssm:GetParameters"],"Resource":arn("/shared")}]}).to_string()
}

// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutParameter.html
#[tokio::test]
async fn advanced_values_promote_retain_tier_and_reject_downgrade_without_effects() {
    let (_registry, handler, _) = fixture();
    let standard = call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"old"}),
    )
    .await
    .unwrap();
    assert_eq!(standard["Tier"], "Standard");
    assert!(call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/too-big","Value":"x".repeat(crate::model::STANDARD_PARAMETER_BYTES + 1)})
    )
    .await
    .is_err());
    assert!(handler
        .store
        .get(&Scope::new(OWNER, REGION), "/too-big")
        .is_err());
    let promoted = call(&handler, OWNER, "PutParameter", json!({"Name":"/shared","Value":"é".repeat(crate::model::ADVANCED_PARAMETER_BYTES / 2),"Tier":"Advanced","Overwrite":true})).await.unwrap();
    assert_eq!(promoted["Tier"], "Advanced");
    assert_eq!(promoted["Version"], 2);
    let updated = call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"new","Overwrite":true}),
    )
    .await
    .unwrap();
    assert_eq!(updated["Tier"], "Advanced");
    assert_eq!(updated["Version"], 3);
    assert!(call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"downgraded","Tier":"Standard","Overwrite":true})
    )
    .await
    .is_err());
    let stored = call(&handler, OWNER, "GetParameter", json!({"Name":"/shared"}))
        .await
        .unwrap();
    assert_eq!(stored["Parameter"]["Value"], "new");
    assert_eq!(stored["Parameter"]["Version"], 3);
    assert!(call(&handler, OWNER, "PutParameter", json!({"Name":"/too-large","Value":"x".repeat(crate::model::ADVANCED_PARAMETER_BYTES + 1),"Tier":"Advanced"})).await.is_err());
    assert!(matches!(
        call(
            &handler,
            OWNER,
            "PutParameter",
            json!({"Name":"/unsupported","Value":"secret","Type":"SecureString","Tier":"Advanced"})
        )
        .await,
        Err(SsmError::UnsupportedOperation(_))
    ));
    assert!(handler
        .store
        .get(&Scope::new(OWNER, REGION), "/unsupported")
        .is_err());
}

// Direct policy reads work before RAM promotion; --shared discovery requires RAM.
// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PutResourcePolicy.html
#[tokio::test]
async fn direct_reads_use_receiver_policy_and_owner_tags_without_same_name_fallback() {
    let (_registry, handler, evaluator) = fixture();
    call(&handler, OWNER, "PutParameter", json!({"Name":"/shared","Value":"owner-value","Tier":"Advanced","Tags":[{"Key":"team","Value":"owner"}]})).await.unwrap();
    call(
        &handler,
        CONSUMER,
        "PutParameter",
        json!({"Name":"/shared","Value":"consumer-decoy"}),
    )
    .await
    .unwrap();
    assert!(matches!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn("/shared")})
        )
        .await,
        Err(SsmError::AccessDenied)
    ));
    let grant = call(
        &handler,
        OWNER,
        "PutResourcePolicy",
        json!({"ResourceArn":arn("/shared"),"Policy":policy()}),
    )
    .await
    .unwrap();
    let read = call(
        &handler,
        CONSUMER,
        "GetParameter",
        json!({"Name":format!("{}:1",arn("/shared"))}),
    )
    .await
    .unwrap();
    assert_eq!(read["Parameter"]["Value"], "owner-value");
    assert_eq!(read["Parameter"]["ARN"], arn("/shared"));
    assert_eq!(read["Parameter"]["Selector"], ":1");
    {
        let calls = evaluator.calls.lock().unwrap();
        let (request, document, owner) = calls.last().unwrap();
        assert_eq!(owner, OWNER);
        assert_eq!(request.request_identity.account_id, CONSUMER);
        assert_eq!(request.resource, arn("/shared"));
        assert_eq!(request.context["aws:resourceaccount"], [OWNER]);
        assert_eq!(request.context["aws:resourcetag/team"], ["owner"]);
        assert!(document.as_ref().unwrap().contains(CONSUMER));
    }
    let batch = call(
        &handler,
        CONSUMER,
        "GetParameters",
        json!({"Names":[arn("/shared"),"/missing","/shared"]}),
    )
    .await
    .unwrap();
    assert_eq!(batch["Parameters"].as_array().unwrap().len(), 2);
    assert_eq!(batch["InvalidParameters"], json!(["/missing"]));
    evaluator.deny.store(true, Ordering::SeqCst);
    assert!(matches!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn("/shared")})
        )
        .await,
        Err(SsmError::AccessDenied)
    ));
    assert!(call(
        &handler,
        CONSUMER,
        "GetParameters",
        json!({"Names":["/shared",arn("/shared")]})
    )
    .await
    .is_err());
    evaluator.deny.store(false, Ordering::SeqCst);
    assert!(matches!(call(&handler, CONSUMER, "DeleteResourcePolicy", json!({"ResourceArn":arn("/shared"),"PolicyId":grant["PolicyId"],"PolicyHash":grant["PolicyHash"]})).await, Err(SsmError::AccessDenied)));
    call(&handler, OWNER, "DeleteResourcePolicy", json!({"ResourceArn":arn("/shared"),"PolicyId":grant["PolicyId"],"PolicyHash":grant["PolicyHash"]})).await.unwrap();
    assert!(matches!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn("/shared")})
        )
        .await,
        Err(SsmError::AccessDenied)
    ));
    let local = call(
        &handler,
        CONSUMER,
        "GetParameter",
        json!({"Name":"/shared"}),
    )
    .await
    .unwrap();
    assert_eq!(local["Parameter"]["Value"], "consumer-decoy");
    // A direct policy alone is not a standard RAM share and must not enter discovery.
    let shared = call(
        &handler,
        CONSUMER,
        "DescribeParameters",
        json!({"Shared":true}),
    )
    .await
    .unwrap();
    assert!(shared["Parameters"].as_array().unwrap().is_empty());
}

// PolicyHash protects concurrent updates and deletion; max page size is50.
// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetResourcePolicies.html
#[tokio::test]
async fn policy_mutations_validate_cas_and_pages_are_resource_bound() {
    let (_registry, handler, _) = fixture();
    call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/standard","Value":"value"}),
    )
    .await
    .unwrap();
    assert!(matches!(
        call(
            &handler,
            OWNER,
            "PutResourcePolicy",
            json!({"ResourceArn":arn("/standard"),"Policy":policy()})
        )
        .await,
        Err(SsmError::ResourcePolicyInvalidParameter)
    ));
    assert_eq!(
        call(
            &handler,
            OWNER,
            "GetResourcePolicies",
            json!({"ResourceArn":arn("/standard")})
        )
        .await
        .unwrap()["Policies"],
        json!([])
    );

    for name in ["/shared", "/other"] {
        call(
            &handler,
            OWNER,
            "PutParameter",
            json!({"Name":name,"Value":"value","Tier":"Advanced"}),
        )
        .await
        .unwrap();
    }
    let first = call(
        &handler,
        OWNER,
        "PutResourcePolicy",
        json!({"ResourceArn":arn("/shared"),"Policy":policy()}),
    )
    .await
    .unwrap();
    call(
        &handler,
        OWNER,
        "PutResourcePolicy",
        json!({"ResourceArn":arn("/shared"),"Policy":policy()}),
    )
    .await
    .unwrap();
    let updated = call(&handler, OWNER, "PutResourcePolicy", json!({"ResourceArn":arn("/shared"),"Policy":policy(),"PolicyId":first["PolicyId"],"PolicyHash":first["PolicyHash"]})).await.unwrap();
    assert_eq!(first["PolicyId"], updated["PolicyId"]);
    assert_ne!(first["PolicyHash"], updated["PolicyHash"]);
    assert!(matches!(call(&handler, OWNER, "DeleteResourcePolicy", json!({"ResourceArn":arn("/shared"),"PolicyId":first["PolicyId"],"PolicyHash":first["PolicyHash"]})).await, Err(SsmError::ResourcePolicyConflict)));
    let page = call(
        &handler,
        OWNER,
        "GetResourcePolicies",
        json!({"ResourceArn":arn("/shared"),"MaxResults":1}),
    )
    .await
    .unwrap();
    assert_eq!(page["Policies"].as_array().unwrap().len(), 1);
    let next = call(
        &handler,
        OWNER,
        "GetResourcePolicies",
        json!({"ResourceArn":arn("/shared"),"MaxResults":1,"NextToken":page["NextToken"]}),
    )
    .await
    .unwrap();
    assert_eq!(next["Policies"].as_array().unwrap().len(), 1);
    assert_ne!(
        page["Policies"][0]["PolicyId"],
        next["Policies"][0]["PolicyId"]
    );
    assert!(call(
        &handler,
        OWNER,
        "GetResourcePolicies",
        json!({"ResourceArn":arn("/other"),"MaxResults":1,"NextToken":page["NextToken"]})
    )
    .await
    .is_err());
    assert!(matches!(
        call(
            &handler,
            OWNER,
            "PutResourcePolicy",
            json!({"ResourceArn":arn("/shared"),"Policy":"{}"})
        )
        .await,
        Err(SsmError::MalformedResourcePolicyDocument)
    ));
    assert!(matches!(call(&handler, OWNER, "PutResourcePolicy", json!({"ResourceArn":arn("/shared"),"Policy":"x".repeat(crate::model::RESOURCE_POLICY_BYTES+1)})).await, Err(SsmError::ResourcePolicyLimitExceeded)));
    let all = call(
        &handler,
        OWNER,
        "GetResourcePolicies",
        json!({"ResourceArn":arn("/shared")}),
    )
    .await
    .unwrap();
    assert_eq!(all["Policies"].as_array().unwrap().len(), 2);
}

#[derive(Default)]
struct CountingKms(std::sync::atomic::AtomicUsize);
impl locallycloud_core::integration::kms::KmsInternalApi for CountingKms {
    fn encrypt(
        &self,
        request: KmsEncryptRequest,
    ) -> Result<locallycloud_core::integration::kms::KmsEncryptOutput, KmsInternalError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(locallycloud_core::integration::kms::KmsEncryptOutput {
            ciphertext: SensitiveBytes::new(request.plaintext.as_slice().to_vec()),
            key_id: format!("arn:aws:kms:{REGION}:{OWNER}:key/test"),
        })
    }
    fn validate_key(
        &self,
        _: locallycloud_core::integration::kms::KmsValidateKeyRequest,
    ) -> Result<locallycloud_core::integration::kms::KmsValidateKeyOutput, KmsInternalError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(locallycloud_core::integration::kms::KmsValidateKeyOutput {
            key_arn: format!("arn:aws:kms:{REGION}:{OWNER}:key/test"),
        })
    }
    fn generate_data_key(
        &self,
        _: locallycloud_core::integration::kms::KmsGenerateDataKeyRequest,
    ) -> Result<locallycloud_core::integration::kms::KmsGenerateDataKeyOutput, KmsInternalError>
    {
        Err(KmsInternalError::Unavailable)
    }
    fn decrypt(
        &self,
        _: KmsDecryptRequest,
    ) -> Result<locallycloud_core::integration::kms::KmsDecryptOutput, KmsInternalError> {
        Err(KmsInternalError::Unavailable)
    }
}

#[tokio::test]
async fn invalid_downgrade_or_overwrite_does_not_call_kms() {
    let (registry, handler, _) = fixture();
    let kms = Arc::new(CountingKms::default());
    registry.register_native_with_kms_api(
        ServiceName::new("kms"),
        ServiceMetadata::new(AwsProtocol::Json11, None),
        Arc::new(EmptyHandler),
        kms.clone(),
    );
    registry.set_internal_dispatcher(Arc::new(
        locallycloud_core::integration::InternalDispatcher::new_shared(
            &registry,
            locallycloud_core::proxy::ProxyConfig {
                backend_url: "http://127.0.0.1:1".into(),
                upstream_timeout: Duration::from_secs(1),
            },
            locallycloud_core::proxy::LegacyHealth::new(false),
            REGION.into(),
            OWNER.into(),
        ),
    ));
    call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"plaintext","Tier":"Advanced"}),
    )
    .await
    .unwrap();
    assert!(matches!(call(&handler, OWNER, "PutParameter", json!({"Name":"/shared","Value":"bad-downgrade","Tier":"Standard","Type":"SecureString","Overwrite":true})).await, Err(SsmError::Validation)));
    assert_eq!(kms.0.load(Ordering::SeqCst), 0);
    let original = call(&handler, OWNER, "GetParameter", json!({"Name":"/shared"}))
        .await
        .unwrap();
    assert_eq!(original["Parameter"]["Value"], "plaintext");
    assert_eq!(original["Parameter"]["Version"], 1);
    call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/secure","Value":"control","Type":"SecureString"}),
    )
    .await
    .unwrap();
    assert_eq!(kms.0.load(Ordering::SeqCst), 2);
    assert!(matches!(
        call(
            &handler,
            OWNER,
            "PutParameter",
            json!({"Name":"/secure","Value":"invalid-overwrite","Type":"SecureString"})
        )
        .await,
        Err(SsmError::ParameterAlreadyExists)
    ));
    assert!(matches!(call(&handler, OWNER, "PutParameter", json!({"Name":"/secure","Value":"invalid-tags","Type":"SecureString","Overwrite":true,"Tags":[]})).await, Err(SsmError::Validation)));
    assert_eq!(kms.0.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn missing_reads_authorize_owner_resource_and_existing_reads_keep_policy_composition() {
    let (_registry, handler, evaluator) = fixture();
    call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"owner-value","Tier":"Advanced"}),
    )
    .await
    .unwrap();
    let direct_grant = json!({"Statement":{"Effect":"Allow","Principal":"*","Action":"ssm:GetParameter","Resource":arn("/shared")}}).to_string();
    call(
        &handler,
        OWNER,
        "PutResourcePolicy",
        json!({"ResourceArn":arn("/shared"),"Policy":direct_grant}),
    )
    .await
    .unwrap();
    evaluator.deny_identity.store(true, Ordering::SeqCst);
    for (operation, body) in [
        ("GetParameter", json!({"Name":"/missing"})),
        ("GetParameters", json!({"Names":["/missing"]})),
    ] {
        assert!(matches!(
            call(&handler, OWNER, operation, body).await,
            Err(SsmError::AccessDenied)
        ));
    }
    // The existing-record path still delegates composition to the shared evaluator.
    let existing = call(&handler, OWNER, "GetParameter", json!({"Name":"/shared"}))
        .await
        .unwrap();
    assert_eq!(existing["Parameter"]["Value"], "owner-value");
    assert!(matches!(
        call(
            &handler,
            CONSUMER,
            "GetParameter",
            json!({"Name":arn("/missing")})
        )
        .await,
        Err(SsmError::AccessDenied)
    ));
    {
        let calls = evaluator.calls.lock().unwrap();
        let (request, document, owner) = calls.last().unwrap();
        assert_eq!(request.request_identity.account_id, CONSUMER);
        assert_eq!(request.resource, arn("/missing"));
        assert_eq!(request.context["aws:resourceaccount"], [OWNER]);
        assert!(request
            .context
            .keys()
            .all(|key| !key.contains(":resourcetag/")));
        assert!(document.is_none());
        assert_eq!(owner, OWNER);
    }
    evaluator.deny_identity.store(false, Ordering::SeqCst);
    assert!(matches!(
        call(&handler, OWNER, "GetParameter", json!({"Name":"/missing"})).await,
        Err(SsmError::ParameterNotFound)
    ));
    let batch = call(
        &handler,
        OWNER,
        "GetParameters",
        json!({"Names":["/missing"]}),
    )
    .await
    .unwrap();
    assert_eq!(batch["InvalidParameters"], json!(["/missing"]));
}

#[tokio::test]
async fn policy_operations_authorize_before_exposing_resource_presence() {
    let (_registry, handler, evaluator) = fixture();
    call(
        &handler,
        OWNER,
        "PutParameter",
        json!({"Name":"/shared","Value":"owner-value","Tier":"Advanced"}),
    )
    .await
    .unwrap();
    for operation in [
        "PutResourcePolicy",
        "GetResourcePolicies",
        "DeleteResourcePolicy",
    ] {
        let body_for = |name: &str| {
            let mut body = json!({"ResourceArn":arn(name)});
            match operation {
                "PutResourcePolicy" => body["Policy"] = policy().into(),
                "DeleteResourcePolicy" => {
                    body["PolicyId"] = "synthetic-id".into();
                    body["PolicyHash"] = "synthetic-hash".into();
                }
                _ => {}
            }
            body
        };
        evaluator.deny_identity.store(true, Ordering::SeqCst);
        for name in ["/shared", "/missing"] {
            let result = call(&handler, OWNER, operation, body_for(name)).await;
            assert!(
                matches!(result, Err(SsmError::AccessDenied)),
                "{operation}/{name}: {result:?}"
            );
        }
        evaluator.deny_identity.store(false, Ordering::SeqCst);
        let missing = call(&handler, OWNER, operation, body_for("/missing")).await;
        assert!(
            matches!(missing, Err(SsmError::ResourceNotFound)),
            "{operation}: {missing:?}"
        );
    }
}
