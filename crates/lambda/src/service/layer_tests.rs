//! Contract: https://docs.aws.amazon.com/lambda/latest/dg/permissions-layer-cross-account.html
//! and https://docs.aws.amazon.com/lambda/latest/api/API_AddLayerVersionPermission.html.
use super::*;
use crate::layer_policy::LayerReference;
use locallycloud_state::{StateCipher, StateDb};

const OWNER: &str = "111111111111";
const CALLER: &str = "222222222222";
const REGION: &str = "us-east-1";
const EMPTY_ZIP: &str = "UEsFBgAAAAAAAAAAAAAAAAAAAAAAAA==";
const ORGANIZATION: &str = "o-layercontracts";

#[derive(Default)]
struct Organizations {
    caller:
        std::sync::RwLock<Option<locallycloud_core::integration::sharing::ServiceControlPolicySet>>,
}
impl Organizations {
    fn member(&self, organization: Option<&str>, levels: Option<Vec<Vec<String>>>) {
        *self.caller.write().unwrap() = organization.map(|organization| {
            locallycloud_core::integration::sharing::ServiceControlPolicySet {
                organization_id: organization.into(),
                levels,
            }
        });
    }
}
impl locallycloud_core::integration::sharing::OrganizationsApi for Organizations {
    fn organization_for_account(
        &self,
        account: &str,
    ) -> Result<
        Option<locallycloud_core::integration::sharing::OrganizationMembership>,
        locallycloud_core::integration::sharing::SharingError,
    > {
        Ok((account == CALLER)
            .then(|| self.caller.read().unwrap().clone())
            .flatten()
            .map(
                |policies| locallycloud_core::integration::sharing::OrganizationMembership {
                    organization_arn: format!(
                        "arn:aws:organizations::{OWNER}:organization/{}",
                        policies.organization_id
                    ),
                    organization_id: policies.organization_id,
                    management_account_id: OWNER.into(),
                    feature_set:
                        locallycloud_core::integration::sharing::OrganizationFeatureSet::All,
                },
            ))
    }
    fn service_control_policies(
        &self,
        account: &str,
    ) -> Result<
        Option<locallycloud_core::integration::sharing::ServiceControlPolicySet>,
        locallycloud_core::integration::sharing::SharingError,
    > {
        Ok((account == CALLER)
            .then(|| self.caller.read().unwrap().clone())
            .flatten())
    }
    fn service_access_enabled(
        &self,
        _: &str,
        _: &str,
    ) -> Result<bool, locallycloud_core::integration::sharing::SharingError> {
        Ok(false)
    }
    fn enable_service_access(
        &self,
        _: locallycloud_core::integration::authorization::AuthorizationRequest,
        _: &str,
    ) -> Result<(), locallycloud_core::integration::sharing::SharingError> {
        Err(locallycloud_core::integration::sharing::SharingError::Unsupported)
    }
}
#[async_trait]
impl NativeHandler for Organizations {
    async fn handle(&self, _: ServiceRequest) -> Response {
        Response::new(Body::empty())
    }
}
fn organizations(registry: &Arc<ServiceRegistry>) -> Arc<Organizations> {
    let api = Arc::new(Organizations::default());
    registry.register_native_with_organizations_api(
        ServiceName::new("organizations"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        api.clone(),
        api.clone(),
    );
    api
}

fn request(account: &str, method: Method, path: &str, body: Value) -> ServiceRequest {
    ServiceRequest {
        method,
        uri: path.parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::from(body.to_string()),
        account_id: account.into(),
        region: REGION.into(),
        request_id: "layer-sharing".into(),
    }
}
async fn call(
    handler: &LambdaHandler,
    account: &str,
    method: Method,
    path: &str,
    body: Value,
) -> (u16, Value) {
    let response = handler.handle(request(account, method, path, body)).await;
    let status = response.status().as_u16();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}
fn restore_blocking(db: Arc<StateDb>) -> LambdaHandler {
    let handler = LambdaHandler::new();
    let persistence = Arc::new(
        crate::persistence::LambdaPersistence::with_cipher(
            db.clone(),
            StateCipher::with_key(&[0x52; 32]),
        )
        .unwrap(),
    );
    handler.initialize_state(db, persistence).unwrap();
    handler
}
async fn restore(db: Arc<StateDb>) -> LambdaHandler {
    tokio::task::spawn_blocking(move || restore_blocking(db))
        .await
        .unwrap()
}
async fn state_fixture(label: &str) -> (std::path::PathBuf, Arc<StateDb>, LambdaHandler) {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("{label}-{}", uuid::Uuid::new_v4()));
    let directory = root.clone();
    let (db, handler) = tokio::task::spawn_blocking(move || {
        let db = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        let handler = restore_blocking(db.clone());
        (db, handler)
    })
    .await
    .unwrap();
    (root, db, handler)
}
async fn execute(db: &Arc<StateDb>, sql: &'static str) {
    let db = db.clone();
    tokio::task::spawn_blocking(move || db.connection().unwrap().execute_batch(sql).unwrap())
        .await
        .unwrap();
}
fn grant(principal: &str, id: &str) -> Value {
    json!({"StatementId":id,"Action":"lambda:GetLayerVersion","Principal":principal})
}
fn function(name: &str, arn: &str) -> Value {
    json!({"FunctionName":name,"Runtime":"python3.12","Role":format!("arn:aws:iam::{CALLER}:role/execution"),"Handler":"index.handler","Code":{"ZipFile":EMPTY_ZIP},"Layers":[arn]})
}

#[tokio::test]
async fn layer_grants_are_version_scoped_durable_and_revocable() {
    let (root, db, mut handler) = state_fixture("lambda-layer-policy").await;
    for account in [OWNER, CALLER] {
        for _ in 0..2 {
            assert_eq!(
                call(
                    &handler,
                    account,
                    Method::POST,
                    "/2018-10-31/layers/shared/versions",
                    json!({"Content":{"ZipFile":EMPTY_ZIP}})
                )
                .await
                .0,
                201
            );
        }
    }
    let owner_layer = format!("arn:aws:lambda:{REGION}:{OWNER}:layer:shared");
    let path = format!("/2018-10-31/layers/{owner_layer}/versions/1");
    assert_eq!(
        call(&handler, OWNER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::POST,
            "/2015-03-31/functions",
            function("denied", &format!("{owner_layer}:1"))
        )
        .await
        .0,
        403
    );
    assert!(handler.store.get(CALLER, REGION, "denied").is_none());
    let policy_path = format!("{path}/policy");
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::POST,
            &policy_path,
            grant(CALLER, "forged")
        )
        .await
        .0,
        403
    );
    let (status, added) = call(
        &handler,
        OWNER,
        Method::POST,
        &policy_path,
        grant(CALLER, "consumer"),
    )
    .await;
    assert_eq!(status, 201, "{added}");
    let statement: Value = serde_json::from_str(added["Statement"].as_str().unwrap()).unwrap();
    assert_eq!(
        statement["Principal"]["AWS"],
        format!("arn:aws:iam::{CALLER}:root")
    );
    assert_eq!(statement["Resource"], format!("{owner_layer}:1"));
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &policy_path,
            grant(CALLER, "consumer")
        )
        .await
        .0,
        409
    );
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &format!("{policy_path}?RevisionId=stale"),
            grant("*", "public")
        )
        .await
        .0,
        412
    );
    let (_, policy) = call(&handler, OWNER, Method::GET, &policy_path, Value::Null).await;
    assert_eq!(policy["RevisionId"], added["RevisionId"]);
    assert_eq!(
        serde_json::from_str::<Value>(policy["Policy"].as_str().unwrap()).unwrap()["Statement"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::GET,
            &format!("/2018-10-31/layers/{owner_layer}/versions/2"),
            Value::Null
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::POST,
            "/2015-03-31/functions",
            function("attached", &format!("{owner_layer}:1"))
        )
        .await
        .0,
        201
    );
    drop(handler);
    handler = restore(db.clone()).await;
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    let revision = added["RevisionId"].as_str().unwrap();
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::DELETE,
            &format!("{policy_path}/consumer?RevisionId=stale"),
            Value::Null
        )
        .await
        .0,
        412
    );
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::DELETE,
            &format!("{policy_path}/consumer?RevisionId={revision}"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::PUT,
            "/2015-03-31/functions/attached/configuration",
            json!({"Layers":[format!("{owner_layer}:1")]})
        )
        .await
        .0,
        403
    );
    assert_eq!(
        call(&handler, OWNER, Method::GET, &policy_path, Value::Null)
            .await
            .0,
        404
    );
    // Existing attachments remain usable after revocation and version deletion.
    assert_eq!(
        handler
            .store
            .get(CALLER, REGION, "attached")
            .unwrap()
            .layers,
        vec![format!("{owner_layer}:1")]
    );
    assert_eq!(
        call(&handler, OWNER, Method::DELETE, &path, Value::Null)
            .await
            .0,
        204
    );
    drop(handler);
    handler = restore(db.clone()).await;
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert!(handler
        .layers
        .get_version_for_execution(OWNER, REGION, "shared", 1)
        .is_some());
    assert!(handler
        .layers
        .get_version(OWNER, REGION, "shared", 1)
        .is_none());
    // A wildcard grant shares exactly the named version, never the policy management API.
    let second = format!("/2018-10-31/layers/{owner_layer}/versions/2");
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &format!("{second}/policy"),
            grant("*", "public")
        )
        .await
        .0,
        201
    );
    assert_eq!(
        call(&handler, "333333333333", Method::GET, &second, Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::GET,
            &format!("{second}/policy"),
            Value::Null
        )
        .await
        .0,
        403
    );
    let mut org = grant("*", "org");
    org["OrganizationId"] = json!("o-1234567890");
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &format!("{second}/policy"),
            org
        )
        .await
        .0,
        201
    );
    drop(handler);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn strict_layer_access_requires_both_identity_permission_and_owner_grant() {
    use locallycloud_iam_sts::{
        enforcement::EnforcementMode, model::IamRole, store::IamStore, sts::SessionStore,
    };
    let registry = Arc::new(ServiceRegistry::new());
    let iam = Arc::new(IamStore::new());
    let sessions = Arc::new(SessionStore::new());
    let role_arn = format!("arn:aws:iam::{CALLER}:role/consumer");
    iam.create_role(
        CALLER,
        IamRole {
            role_name: "consumer".into(),
            role_id: "AROACONSUMER".into(),
            arn: role_arn.clone(),
            path: "/".into(),
            create_date: "2026-01-01T00:00:00Z".into(),
            assume_role_policy_document: "{}".into(),
            description: None,
            max_session_duration: 3600,
            tags: Default::default(),
            attached_policies: vec![],
            inline_policies: Default::default(),
            permission_boundary: None,
        },
    );
    let credentials = locallycloud_iam_sts::sts::issue_service_role_credentials(
        &iam, &sessions, CALLER, &role_arn,
    )
    .unwrap();
    locallycloud_iam_sts::register_with_store_and_mode(
        &registry,
        iam.clone(),
        sessions,
        EnforcementMode::Strict,
    );
    let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
    crate::control_plane::publish_layer_version(
        &handler.layers,
        REGION,
        OWNER,
        "shared",
        &json!({"Content":{"ZipFile":EMPTY_ZIP}}),
    )
    .unwrap();
    let reference = LayerReference::parse(
        &format!("arn:aws:lambda:{REGION}:{OWNER}:layer:shared:1"),
        REGION,
    )
    .unwrap();
    let mut req = request(
        CALLER,
        Method::GET,
        &format!("/2018-10-31/layers/arn:aws:lambda:{REGION}:{OWNER}:layer:shared/versions/1"),
        Value::Null,
    );
    req.headers.insert(
        "x-locallycloud-verified-external-sigv4",
        "1".parse().unwrap(),
    );
    req.headers.insert(
        "authorization",
        format!(
            "AWS4-HMAC-SHA256 Credential={}/20261006/{REGION}/lambda/aws4_request",
            credentials.access_key_id
        )
        .parse()
        .unwrap(),
    );
    let set_identity = |effect: &str| {
        iam.update_role(CALLER,"consumer",|role| { role.inline_policies.insert("get".into(),json!({"Statement":{"Effect":effect,"Action":"lambda:GetLayerVersion","Resource":"*"}}).to_string()); });
    };
    let mut by_arn = req.clone();
    by_arn.uri = format!(
        "/2018-10-31/layers?find=LayerVersion&Arn={}",
        reference.arn(REGION)
    )
    .parse()
    .unwrap();
    let route = authorization::route_action(
        &["2018-10-31", "layers"],
        "GET",
        by_arn.uri.query().unwrap(),
    )
    .unwrap();
    assert_eq!(route.action, "GetLayerVersion");
    assert_eq!(route.operation(), "GetLayerVersionByArn");
    set_identity("Allow");
    assert!(authorization::check(&handler, &by_arn).is_err());
    assert!(
        authorization::check(&handler, &req).is_err(),
        "identity Allow must not bypass absent owner policy"
    );
    handler
        .layers
        .add_layer_permission(&reference, REGION, &grant(CALLER, "consumer"), None)
        .unwrap();
    authorization::check(&handler, &req).unwrap();
    authorization::check(&handler, &by_arn).unwrap();
    let metadata = handler.handle(by_arn.clone()).await;
    assert_eq!(metadata.status(), 200);
    let metadata: Value = serde_json::from_slice(
        &axum::body::to_bytes(metadata.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let location: http::Uri = metadata["Content"]["Location"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let download = request(
        "333333333333",
        Method::GET,
        location.path_and_query().unwrap().as_str(),
        Value::Null,
    );
    assert_eq!(handler.handle(download.clone()).await.status(), 200);
    handler
        .validate_layer_references(&req, &json!({"Layers":[reference.arn(REGION)]}))
        .unwrap();
    iam.update_role(CALLER, "consumer", |role| role.inline_policies.clear());
    assert_eq!(handler.handle(by_arn.clone()).await.status(), 403);
    assert_eq!(handler.handle(download.clone()).await.status(), 200);
    assert!(authorization::check(&handler, &by_arn).is_err());
    assert!(
        authorization::check(&handler, &req).is_err(),
        "owner grant alone must not grant cross-account access"
    );
    set_identity("Deny");
    assert!(authorization::check(&handler, &by_arn).is_err());
    assert!(
        authorization::check(&handler, &req).is_err(),
        "explicit identity deny overrides the owner grant"
    );
    assert!(handler
        .validate_layer_references(&req, &json!({"Layers":[reference.arn(REGION)]}))
        .is_err());
    set_identity("Allow");
    handler
        .layers
        .remove_layer_permission(&reference, REGION, "consumer", None)
        .unwrap();
    handler
        .layers
        .add_layer_permission(
            &reference,
            REGION,
            &json!({
                "StatementId":"organization","Action":"lambda:GetLayerVersion",
                "Principal":"*","OrganizationId":ORGANIZATION
            }),
            None,
        )
        .unwrap();
    let organization = organizations(&registry);
    assert!(authorization::check(&handler, &by_arn).is_err());
    organization.member(Some("o-othermembers"), None);
    assert!(authorization::check(&handler, &by_arn).is_err());
    organization.member(Some(ORGANIZATION), None);
    authorization::check(&handler, &by_arn).unwrap();
    handler
        .validate_layer_references(&req, &json!({"Layers":[reference.arn(REGION)]}))
        .unwrap();
    organization.member(
        Some(ORGANIZATION),
        Some(vec![vec![json!({"Statement":[
            {"Effect":"Allow","Action":"*","Resource":"*"},
            {"Effect":"Deny","Action":"lambda:GetLayerVersion","Resource":reference.arn(REGION)}
        ]})
        .to_string()]]),
    );
    assert!(authorization::check(&handler, &by_arn).is_err());
    organization.member(None, None);
    assert!(handler
        .validate_layer_references(&req, &json!({"Layers":[reference.arn(REGION)]}))
        .is_err());
    organization.member(Some(ORGANIZATION), None);
    iam.update_role(CALLER, "consumer", |role| role.inline_policies.clear());
    assert!(authorization::check(&handler, &by_arn).is_err());
    set_identity("Deny");
    assert!(authorization::check(&handler, &by_arn).is_err());
    set_identity("Allow");
    authorization::check(&handler, &by_arn).unwrap();
    // Version aliases must resolve to the same resource for IAM and the mutation.
    crate::control_plane::publish_layer_version(
        &handler.layers,
        REGION,
        CALLER,
        "shared",
        &json!({"Content":{"ZipFile":EMPTY_ZIP}}),
    )
    .unwrap();
    iam.update_role(CALLER, "consumer", |role| {
        role.inline_policies.insert(
            "alias-only".into(),
            json!({"Statement":{
                "Effect":"Allow","Action":"lambda:AddLayerVersionPermission",
                "Resource":format!("arn:aws:lambda:{REGION}:{CALLER}:layer:shared:01")
            }})
            .to_string(),
        );
    });
    let mut alias = req.clone();
    alias.method = Method::POST;
    alias.uri = "/2018-10-31/layers/shared/versions/01/policy"
        .parse()
        .unwrap();
    alias.body = Bytes::from(grant(OWNER, "alias").to_string());
    assert_eq!(handler.handle(alias.clone()).await.status(), 403);
    let own = LayerReference::from_path("shared", "1", REGION, CALLER).unwrap();
    assert!(handler.layers.policy(&own, REGION).is_none());
    iam.update_role(CALLER, "consumer", |role| {
        role.inline_policies.insert(
            "canonical".into(),
            json!({"Statement":{
                "Effect":"Allow","Action":"lambda:AddLayerVersionPermission",
                "Resource":own.arn(REGION)
            }})
            .to_string(),
        );
    });
    assert_eq!(handler.handle(alias).await.status(), 201);
    handler
        .layers
        .remove_layer_permission(&own, REGION, "alias", None)
        .unwrap();
    let mut owned_read = by_arn.clone();
    owned_read.uri = format!(
        "/2018-10-31/layers?find=LayerVersion&Arn={}",
        own.arn(REGION)
    )
    .parse()
    .unwrap();
    assert_eq!(handler.handle(owned_read).await.status(), 200);
    handler
        .layers
        .remove_layer_permission(&reference, REGION, "organization", None)
        .unwrap();
    assert_eq!(handler.handle(by_arn).await.status(), 403);
}

#[tokio::test]
async fn layer_policy_commit_failures_preserve_previous_authorization() {
    let (root, db, handler) = state_fixture("lambda-layer-rollback").await;
    let path = "/2018-10-31/layers/shared/versions/1/policy";
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            "/2018-10-31/layers/shared/versions",
            json!({"Content":{"ZipFile":EMPTY_ZIP}})
        )
        .await
        .0,
        201
    );
    let reference = LayerReference::parse(
        &format!("arn:aws:lambda:{REGION}:{OWNER}:layer:shared:1"),
        REGION,
    )
    .unwrap();
    execute(&db, "CREATE TRIGGER reject_layer_update BEFORE UPDATE ON lambda_entities WHEN NEW.kind='layer' BEGIN SELECT RAISE(ABORT,'injected layer failure'); END;").await;
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            path,
            grant(CALLER, "consumer")
        )
        .await
        .0,
        500
    );
    assert!(handler
        .layers
        .require_layer_access(&reference, REGION, CALLER, None)
        .is_err());
    assert_eq!(
        call(&handler, OWNER, Method::GET, path, Value::Null)
            .await
            .0,
        404
    );
    execute(&db, "DROP TRIGGER reject_layer_update;").await;
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            path,
            grant(CALLER, "consumer")
        )
        .await
        .0,
        201
    );
    let (_, before) = call(&handler, OWNER, Method::GET, path, Value::Null).await;
    execute(&db, "CREATE TRIGGER reject_layer_update BEFORE UPDATE ON lambda_entities WHEN NEW.kind='layer' BEGIN SELECT RAISE(ABORT,'injected layer failure'); END;").await;
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::DELETE,
            &format!("{path}/consumer"),
            Value::Null
        )
        .await
        .0,
        500
    );
    let (_, after) = call(&handler, OWNER, Method::GET, path, Value::Null).await;
    assert_eq!(before, after);
    handler
        .layers
        .require_layer_access(&reference, REGION, CALLER, None)
        .unwrap();
    drop(handler);
    let restored = restore(db.clone()).await;
    restored
        .layers
        .require_layer_access(&reference, REGION, CALLER, None)
        .unwrap();
    assert_eq!(
        call(&restored, OWNER, Method::GET, path, Value::Null)
            .await
            .1,
        before
    );
    drop(restored);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

// SDK contract: GET /layers?find=LayerVersion&Arn=<version ARN>, authorized as GetLayerVersion.
#[tokio::test]
async fn get_layer_by_arn_uses_version_grants_and_rejects_revoked_access() {
    let handler = LambdaHandler::new();
    for account in [OWNER, CALLER] {
        for _ in 0..2 {
            assert_eq!(
                call(
                    &handler,
                    account,
                    Method::POST,
                    "/2018-10-31/layers/shared/versions",
                    json!({"Content":{"ZipFile":EMPTY_ZIP}})
                )
                .await
                .0,
                201
            );
        }
    }
    let arn = format!("arn:aws:lambda:{REGION}:{OWNER}:layer:shared:1");
    let path = format!(
        "/2018-10-31/layers?find=LayerVersion&Arn={}",
        arn.replace(':', "%3A")
    );
    let version_path =
        format!("/2018-10-31/layers/arn:aws:lambda:{REGION}:{OWNER}:layer:shared/versions/1");
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    let (_, mut owner) = call(&handler, OWNER, Method::GET, &path, Value::Null).await;
    let root_principal = format!("arn:aws:iam::{CALLER}:root");
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &format!("{version_path}/policy"),
            grant(&root_principal, "consumer")
        )
        .await
        .0,
        201
    );
    let (status, mut shared) = call(&handler, CALLER, Method::GET, &path, Value::Null).await;
    assert_eq!(status, 200);
    for metadata in [&mut owner, &mut shared] {
        let location = metadata["Content"]
            .as_object_mut()
            .unwrap()
            .remove("Location")
            .unwrap();
        let location: http::Uri = location.as_str().unwrap().parse().unwrap();
        let response = handler
            .handle(request(
                CALLER,
                Method::GET,
                location.path_and_query().unwrap().as_str(),
                Value::Null,
            ))
            .await;
        assert_eq!(response.status(), 200);
        let zip = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            zip.as_ref(),
            crate::model::decode_inline_zip(EMPTY_ZIP).unwrap()
        );
    }
    assert_eq!(shared, owner);
    assert_eq!(shared["LayerVersionArn"], arn);
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::GET,
            &format!("{path}0"),
            Value::Null
        )
        .await
        .0,
        403
    );
    for invalid in [
        "/2018-10-31/layers?find=LayerVersion".to_string(),
        "/2018-10-31/layers?find=LayerVersion&Arn=bad".to_string(),
        format!(
            "/2018-10-31/layers?find=LayerVersion&Arn={}",
            arn.replace(REGION, "eu-west-1")
        ),
    ] {
        assert_eq!(
            call(&handler, CALLER, Method::GET, &invalid, Value::Null)
                .await
                .0,
            400
        );
    }
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::DELETE,
            &format!("{version_path}/policy/consumer"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
}

#[tokio::test]
async fn organization_layer_grants_validate_persist_and_follow_current_membership() {
    let (root, db, mut handler) = state_fixture("lambda-org-layer").await;
    let registry = Arc::new(ServiceRegistry::new());
    let organization = organizations(&registry);
    handler.registry = Arc::downgrade(&registry);
    let published = call(
        &handler,
        OWNER,
        Method::POST,
        "/2018-10-31/layers/shared/versions",
        json!({"Content":{"ZipFile":EMPTY_ZIP}}),
    )
    .await;
    assert_eq!(published.0, 201);
    let reference = LayerReference::parse(
        &format!("arn:aws:lambda:{REGION}:{OWNER}:layer:shared:1"),
        REGION,
    )
    .unwrap();
    let path =
        format!("/2018-10-31/layers/arn:aws:lambda:{REGION}:{OWNER}:layer:shared/versions/1");
    let policy_path = format!("{path}/policy");
    let org_grant = json!({"StatementId":"organization","Action":"lambda:GetLayerVersion","Principal":"*","OrganizationId":ORGANIZATION});
    for invalid in [
        json!("o-short"),
        json!(format!("o-{}", "a".repeat(33))),
        json!("o-ABCDEFGHIJ"),
        json!(123),
        Value::Null,
    ] {
        let mut input = org_grant.clone();
        input["OrganizationId"] = invalid;
        assert_eq!(
            call(&handler, OWNER, Method::POST, &policy_path, input)
                .await
                .0,
            400
        );
        assert!(handler.layers.policy(&reference, REGION).is_none());
    }
    let mut wrong_principal = org_grant.clone();
    wrong_principal["Principal"] = json!(CALLER);
    assert_eq!(
        call(&handler, OWNER, Method::POST, &policy_path, wrong_principal)
            .await
            .0,
        400
    );
    assert!(handler.layers.policy(&reference, REGION).is_none());
    let added = call(&handler, OWNER, Method::POST, &policy_path, org_grant).await;
    assert_eq!(added.0, 201);
    let statement: Value = serde_json::from_str(added.1["Statement"].as_str().unwrap()).unwrap();
    assert_eq!(
        statement["Condition"],
        json!({"StringEquals":{"aws:PrincipalOrgID":ORGANIZATION}})
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    organization.member(Some(ORGANIZATION), None);
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        call(&handler, "333333333333", Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::POST,
            "/2015-03-31/functions",
            function("org-attached", &reference.arn(REGION))
        )
        .await
        .0,
        201
    );
    organization.member(Some("o-othermembers"), None);
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert_eq!(
        call(
            &handler,
            CALLER,
            Method::POST,
            "/2015-03-31/functions",
            function("org-denied", &reference.arn(REGION))
        )
        .await
        .0,
        403
    );
    assert!(handler.store.get(CALLER, REGION, "org-denied").is_none());
    assert!(handler.store.get(CALLER, REGION, "org-attached").is_some());
    drop(handler);
    handler = restore(db.clone()).await;
    handler.registry = Arc::downgrade(&registry);
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    organization.member(Some(ORGANIZATION), None);
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::DELETE,
            &format!("{policy_path}/organization"),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        403
    );
    assert!(handler.store.get(CALLER, REGION, "org-attached").is_some());
    assert_eq!(
        call(
            &handler,
            OWNER,
            Method::POST,
            &policy_path,
            grant(CALLER, "direct")
        )
        .await
        .0,
        201
    );
    organization.member(None, None);
    assert_eq!(
        call(&handler, CALLER, Method::GET, &path, Value::Null)
            .await
            .0,
        200
    );
    drop(handler);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

// License metadata is part of both full and list responses:
// https://docs.aws.amazon.com/lambda/latest/api/API_PublishLayerVersion.html
// https://docs.aws.amazon.com/lambda/latest/api/API_LayerVersionsListItem.html
#[tokio::test]
async fn layer_license_metadata_is_versioned_and_durable() {
    let (root, db, handler) = state_fixture("lambda-layer-license").await;
    let path = "/2018-10-31/layers/licensed/versions";
    let published = call(
        &handler,
        OWNER,
        Method::POST,
        path,
        json!({"Content":{"ZipFile":EMPTY_ZIP},"LicenseInfo":"MIT"}),
    )
    .await;
    assert_eq!(published.0, 201);
    assert_eq!(published.1["LicenseInfo"], "MIT");
    for license in [
        json!(true),
        json!(123),
        Value::Null,
        json!("x".repeat(crate::model::MAX_LAYER_LICENSE_CHARACTERS + 1)),
    ] {
        let invalid = call(
            &handler,
            OWNER,
            Method::POST,
            path,
            json!({"Content":{"ZipFile":EMPTY_ZIP},"LicenseInfo":license}),
        )
        .await;
        assert_eq!(invalid.0, 400);
        assert!(invalid.1["Message"].is_string());
    }
    let absent = call(
        &handler,
        OWNER,
        Method::POST,
        path,
        json!({"Content":{"ZipFile":EMPTY_ZIP}}),
    )
    .await;
    assert_eq!(absent.0, 201);
    assert_eq!(absent.1["Version"], 2);
    assert!(absent.1.get("LicenseInfo").is_none());
    let maximum = "x".repeat(crate::model::MAX_LAYER_LICENSE_CHARACTERS);
    for (version, license) in [(3, ""), (4, maximum.as_str())] {
        let created = call(
            &handler,
            OWNER,
            Method::POST,
            path,
            json!({"Content":{"ZipFile":EMPTY_ZIP},"LicenseInfo":license}),
        )
        .await;
        assert_eq!(created.0, 201);
        assert_eq!(created.1["Version"], version);
        assert_eq!(created.1["LicenseInfo"], license);
    }
    let (_, versions) = call(&handler, OWNER, Method::GET, path, Value::Null).await;
    assert_eq!(versions["LayerVersions"].as_array().unwrap().len(), 4);
    assert_eq!(versions["LayerVersions"][0]["LicenseInfo"], maximum);
    assert_eq!(versions["LayerVersions"][1]["LicenseInfo"], "");
    assert!(versions["LayerVersions"][2].get("LicenseInfo").is_none());
    assert_eq!(versions["LayerVersions"][3]["LicenseInfo"], "MIT");
    let (_, layers) = call(
        &handler,
        OWNER,
        Method::GET,
        "/2018-10-31/layers",
        Value::Null,
    )
    .await;
    assert_eq!(
        layers["Layers"][0]["LatestMatchingVersion"]["LicenseInfo"],
        maximum
    );
    let key = crate::model::LayerStore::key(OWNER, REGION, "licensed");
    let record = serde_json::to_value(handler.layers.records.get(&key).unwrap().value()).unwrap();
    // An omitted optional license has the same persisted shape as a legacy version.
    assert!(record["versions"]["2"].get("license_info").is_none());
    drop(handler);
    let restored = restore(db.clone()).await;
    for (version, expected) in [
        (1, Some("MIT")),
        (2, None),
        (3, Some("")),
        (4, Some(maximum.as_str())),
    ] {
        let read = call(
            &restored,
            OWNER,
            Method::GET,
            &format!("{path}/{version}"),
            Value::Null,
        )
        .await;
        assert_eq!(read.0, 200);
        assert_eq!(read.1.get("LicenseInfo").and_then(Value::as_str), expected);
    }
    assert_eq!(
        call(
            &restored,
            OWNER,
            Method::DELETE,
            &format!("{path}/1"),
            Value::Null
        )
        .await
        .0,
        204
    );
    drop(restored);
    let restored = restore(db.clone()).await;
    let retained = restored
        .layers
        .get_version_for_execution(OWNER, REGION, "licensed", 1)
        .unwrap();
    assert_eq!(
        retained.to_json(REGION, OWNER, "licensed")["LicenseInfo"],
        "MIT"
    );
    drop(restored);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}
