//! STS AssumeRole session attributes, checked through Query responses and policy effects.
//! https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html
//! https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
//! https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
//! Per-action tag context: https://docs.aws.amazon.com/service-authorization/latest/reference/list_sts.html
//! https://docs.aws.amazon.com/appstream2/latest/developerguide/agent-access-agent-identity-ndj.html
use super::*;
use crate::model::urlencode_doc;
use locallycloud_core::integration::authorization::AuthorizationRequest;
use serde_json::{json, Value};

const CALLER: &str = "111111111111";
const OWNER: &str = "222222222222";
const NEXT: &str = "333333333333";
const KEY: &str = "AKIAATTRIBUTESTEST001";
const ROLE: &str = "arn:aws:iam::222222222222:role/shared";
const NEXT_ROLE: &str = "arn:aws:iam::333333333333:role/shared";
const ACTIONS: [&str; 3] = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"];
const ATTRIBUTES: &str = "&Tags.member.1.Key=department&Tags.member.1.Value=engineering&Tags.member.2.Key=project&Tags.member.2.Value=platform&TransitiveTagKeys.member.1=project&SourceIdentity=alice@example.com";

fn create_role(state: &IamStsState, account: &str, principal: &str, actions: &[&str]) {
    let trust =
        json!({"Statement":{"Effect":"Allow","Principal":{"AWS":principal},"Action":actions}});
    iam::create_role(
        &state.store,
        account,
        &QueryRequest::parse(
            format!(
                "RoleName=shared&AssumeRolePolicyDocument={}",
                urlencode_doc(&trust.to_string())
            )
            .as_bytes(),
        ),
    )
    .unwrap();
}

fn fixture(actions: &[&str]) -> Arc<IamStsState> {
    let state = Arc::new(IamStsState::with_mode(
        Arc::new(IamStore::new()),
        Arc::new(SessionStore::new()),
        EnforcementMode::Strict,
    ));
    configure(&state, actions);
    state
}

fn configure(state: &IamStsState, actions: &[&str]) {
    seed_bootstrap_user(
        &state.store,
        CALLER,
        BootstrapCredentials {
            access_key_id: KEY.into(),
            secret_access_key: "s".repeat(40),
        },
    );
    state
        .store
        .update_user(CALLER, "locallycloud-bootstrap", |user| {
            user.inline_policies = BTreeMap::from([(
                "assume".into(),
                json!({"Statement":{"Effect":"Allow","Action":ACTIONS,"Resource":ROLE}})
                    .to_string(),
            )]);
        });
    create_role(state, OWNER, CALLER, actions);
    state.store.update_role(OWNER, "shared", |role| {
        role.tags = BTreeMap::from([("Department".into(),"Marketing".into()),("RoleOnly".into(),"owner".into())]);
        role.inline_policies = BTreeMap::from([("use".into(),json!({"Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/department":"engineering","aws:SourceIdentity":"alice@example.com"}}},
            {"Effect":"Allow","Action":ACTIONS,"Resource":NEXT_ROLE}
        ]}).to_string())]);
    });
    create_role(state, NEXT, ROLE, &ACTIONS);
    state.store.update_role(NEXT, "shared", |role| {
        role.tags = BTreeMap::from([
            ("project".into(), "owner".into()),
            ("Department".into(), "support".into()),
        ]);
    });
}

fn request(account: &str, key: &str, target: &str, extra: &str) -> ServiceRequest {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        format!("AWS4-HMAC-SHA256 Credential={key}/20261209/us-east-1/sts/aws4_request")
            .parse()
            .unwrap(),
    );
    ServiceRequest {
        method: http::Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: format!(
            "Action=AssumeRole&RoleArn={target}&RoleSessionName=attribute-session{extra}"
        )
        .into(),
        region: "us-east-1".into(),
        account_id: account.into(),
        request_id: "attributes".into(),
    }
}

async fn assume(
    state: Arc<IamStsState>,
    account: &str,
    key: &str,
    target: &str,
    extra: &str,
) -> (u16, String) {
    let request = request(account, key, target, extra);
    let response = StsHandler { state }.handle(request).await;
    let status = response.status().as_u16();
    let body = axum::body::to_bytes(response.into_body(), 65536)
        .await
        .unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn diagnostic(body: &str) -> &str {
    if body.contains("<Credentials>") {
        "STS returned credentials (redacted)"
    } else {
        body
    }
}

fn field<'a>(body: &'a str, name: &str) -> &'a str {
    body.split_once(&format!("<{name}>"))
        .unwrap()
        .1
        .split_once(&format!("</{name}>"))
        .unwrap()
        .0
}

fn operation(key: &str, context: BTreeMap<String, Vec<String>>) -> AuthorizationRequest {
    AuthorizationRequest {
        request_identity: RequestIdentity {
            account_id: OWNER.into(),
            access_key_id: Some(key.into()),
            arn: None,
        },
        delegated_identity: None,
        source_service: "s3".into(),
        action: "s3:GetObject".into(),
        resource: "arn:aws:s3:::synthetic/key".into(),
        context,
    }
}

#[tokio::test]
async fn session_tags_and_source_identity_require_each_trust_and_cross_account_caller_permission() {
    for missing in ACTIONS {
        let actions: Vec<_> = ACTIONS
            .into_iter()
            .filter(|action| *action != missing)
            .collect();
        let state = fixture(&actions);
        let denied = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
        assert_eq!(denied.0, 403, "trust missing {missing}: {}", denied.1);
        assert!(!denied.1.contains("<Credentials>"));
        let state = fixture(&ACTIONS);
        state
            .store
            .update_user(CALLER, "locallycloud-bootstrap", |user| {
                user.inline_policies = BTreeMap::from([(
                    "allow".into(),
                    json!({"Statement":{"Effect":"Allow","Action":actions,"Resource":ROLE}})
                        .to_string(),
                )]);
            });
        assert_eq!(
            assume(state, CALLER, KEY, ROLE, ATTRIBUTES).await.0,
            403,
            "caller missing {missing}"
        );
    }
    let state = fixture(&ACTIONS);
    let accepted = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
    assert_eq!(accepted.0, 200, "{}", diagnostic(&accepted.1));
    assert_eq!(field(&accepted.1, "SourceIdentity"), "alice@example.com");
    let key = field(&accepted.1, "AccessKeyId");
    assert!(state.authorize(operation(key, BTreeMap::new())).is_ok());
    // An otherwise identical untagged session must not gain the verified attributes from request context.
    let untagged =
        sts::issue_service_role_credentials(&state.store, &state.sessions, OWNER, ROLE).unwrap();
    let forged = BTreeMap::from([
        (
            "AWS:SourceIdentity".into(),
            vec!["alice@example.com".into()],
        ),
        (
            "aws:PrincipalTag/department".into(),
            vec!["engineering".into()],
        ),
    ]);
    assert!(state
        .authorize(operation(&untagged.access_key_id, forged))
        .is_err());
    state.store.update_role(OWNER,"shared",|role| {
        role.inline_policies.insert("deny".into(),json!({"Statement":{"Effect":"Deny","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:SourceIdentity":"alice@example.com"}}}}).to_string());
    });
    let forged = BTreeMap::from([
        ("AWS:SourceIdentity".into(), vec!["someone-else".into()]),
        (
            "aws:PrincipalTag/department".into(),
            vec!["Marketing".into()],
        ),
    ]);
    assert!(state.authorize(operation(key, forged)).is_err());
}

#[tokio::test]
async fn chaining_retains_only_transitive_tags_and_immutable_source_identity() {
    let state = fixture(&ACTIONS);
    let first = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
    assert_eq!(first.0, 200, "{}", diagnostic(&first.1));
    let key = field(&first.1, "AccessKeyId");
    state.store.update_role(NEXT,"shared",|role| {
        let mut trust:Value=serde_json::from_str(&role.assume_role_policy_document).unwrap();
        // Incoming transitive project must not replace this owner's ResourceTag until after trust evaluation.
        trust["Statement"]["Condition"]=json!({"StringEquals":{"aws:ResourceTag/project":"owner","aws:SourceIdentity":"alice@example.com"}});
        role.assume_role_policy_document=trust.to_string();
    });
    for extra in [
        "&Tags.member.1.Key=PROJECT&Tags.member.1.Value=overridden",
        "&SourceIdentity=mallory@example.com",
    ] {
        let denied = assume(state.clone(), OWNER, key, NEXT_ROLE, extra).await;
        assert_ne!(denied.0, 200, "{}", diagnostic(&denied.1));
        assert!(!denied.1.contains("<Credentials>"));
    }
    let second = assume(state.clone(), OWNER, key, NEXT_ROLE, "").await;
    assert_eq!(second.0, 200, "{}", diagnostic(&second.1));
    let next = state
        .sessions
        .resolve(field(&second.1, "AccessKeyId"))
        .unwrap();
    assert_eq!(
        next.attributes.tags,
        BTreeMap::from([("project".into(), "platform".into())])
    );
    assert_eq!(
        next.attributes.source_identity.as_deref(),
        Some("alice@example.com")
    );
    let caller = state
        .enforcement
        .resolve_caller(NEXT, field(&second.1, "AccessKeyId"))
        .unwrap();
    let mut context = BTreeMap::new();
    caller.apply_attributes(&mut context);
    assert_eq!(context["aws:principaltag/department"], ["support"]);
    assert_eq!(context["aws:principaltag/project"], ["platform"]);
    assert!(!context.contains_key("aws:principaltag/roleonly"));
    for action in ["sts:TagSession", "sts:SetSourceIdentity"] {
        state.store.update_role(NEXT, "shared", |role| {
            role.assume_role_policy_document = json!({"Statement":[
                {"Effect":"Allow","Principal":{"AWS":ROLE},"Action":ACTIONS},
                {"Effect":"Deny","Principal":"*","Action":action}
            ]})
            .to_string();
        });
        assert_eq!(
            assume(state.clone(), OWNER, key, NEXT_ROLE, "").await.0,
            403,
            "{action}"
        );
    }
}

#[tokio::test]
async fn assume_context_keeps_requested_and_existing_source_identities_distinct() {
    let state = fixture(&ACTIONS);
    state.store.update_role(OWNER, "shared", |role| {
        role.assume_role_policy_document = json!({"Statement":[
            {"Effect":"Allow","Principal":{"AWS":CALLER},"Action":["sts:AssumeRole","sts:TagSession"],
                "Condition":{"StringEquals":{"sts:SourceIdentity":"alice@example.com","aws:RequestTag/department":"engineering"},"Null":{"aws:SourceIdentity":"true"},"ForAllValues:StringEquals":{"sts:TransitiveTagKeys":["project"]}}},
            {"Effect":"Allow","Principal":{"AWS":CALLER},"Action":"sts:SetSourceIdentity",
                "Condition":{"StringEquals":{"sts:SourceIdentity":"alice@example.com"},"Null":{"aws:RequestTag/department":"true","aws:TagKeys":"true","sts:TransitiveTagKeys":"true"}}}
        ]}).to_string();
    });
    let accepted = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
    assert_eq!(accepted.0, 200, "{}", diagnostic(&accepted.1));
    assert_eq!(
        assume(
            state,
            CALLER,
            KEY,
            ROLE,
            &ATTRIBUTES.replace("engineering", "finance")
        )
        .await
        .0,
        403
    );
}

#[test]
fn durable_sessions_restore_attributes_and_failed_registration_exposes_nothing() {
    use crate::persistence::IamPersistence;
    use crate::session_attributes::AssumeRoleAttributes;
    use locallycloud_state::{StateCipher, StateDb};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("iam-attributes-{}", uuid::Uuid::new_v4()));
    let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
    let persistence = Arc::new(
        IamPersistence::with_cipher(db.clone(), StateCipher::with_key(&[0x35; 32])).unwrap(),
    );
    let store = Arc::new(IamStore::durable(persistence.clone()).unwrap());
    let sessions = Arc::new(SessionStore::durable(persistence.clone()).unwrap());
    let state = IamStsState::with_mode(store, sessions.clone(), EnforcementMode::Strict);
    configure(&state, &ACTIONS);
    let query = QueryRequest::parse(
        format!("RoleArn={ROLE}&RoleSessionName=persisted{ATTRIBUTES}").as_bytes(),
    );
    let body = sts::assume_role(&state.store, &sessions, CALLER, &query).unwrap();
    let key = field(&body, "AccessKeyId");
    let restored = SessionStore::durable(persistence.clone()).unwrap();
    let session = restored.resolve(key).unwrap();
    assert_eq!(session.attributes.tags["department"], "engineering");
    assert_eq!(
        session.attributes.source_identity.as_deref(),
        Some("alice@example.com")
    );
    let mut legacy = serde_json::to_value(&session).unwrap();
    legacy.as_object_mut().unwrap().remove("attributes");
    let legacy: sts::Session = serde_json::from_value(legacy).unwrap();
    assert!(legacy.attributes.tags.is_empty());
    assert!(legacy.attributes.transitive_keys.is_empty());
    assert!(legacy.attributes.source_identity.is_none());
    let next =
        AssumeRoleAttributes::parse(&QueryRequest::parse(b""), Some(&session.attributes)).unwrap();
    assert_eq!(
        next.session.tags,
        BTreeMap::from([("project".into(), "platform".into())])
    );
    db.connection().unwrap().execute_batch("CREATE TRIGGER fail_new_session BEFORE INSERT ON iam_sessions BEGIN SELECT RAISE(FAIL,'synthetic session failure'); END;").unwrap();
    assert!(sessions
        .register("ASIAFAILEDATTRIBUTES", session.clone())
        .is_err());
    assert!(sessions.resolve("ASIAFAILEDATTRIBUTES").is_none());
    assert!(restored.resolve("ASIAFAILEDATTRIBUTES").is_none());
    let rows: i64 = db
        .connection()
        .unwrap()
        .query_row("SELECT count(*) FROM iam_sessions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    drop(state);
    drop(restored);
    drop(sessions);
    drop(persistence);
    drop(db);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn malformed_attributes_are_rejected_without_credentials_in_both_modes() {
    let invalid=[
        "&Tags.member.1.Key=team", // Missing Value is distinct from the permitted empty value.
        "&Tags.member.2.Key=team&Tags.member.2.Value=value",
        "&Tags.member.1.Key=Team&Tags.member.1.Value=a&Tags.member.2.Key=team&Tags.member.2.Value=b",
        "&Tags.member.1.Key=aws:reserved&Tags.member.1.Value=x",
        "&Tags.member.1.Key=team&Tags.member.1.Value=bad%09value",
        "&TransitiveTagKeys.member.0=team",
        "&TransitiveTagKeys.member.2=team",
        "&TransitiveTagKeys.member.1=team&TransitiveTagKeys.member.2=TEAM",
        "&SourceIdentity=",
        "&SourceIdentity=a",
        "&SourceIdentity=aws:reserved",
        "&SourceIdentity=bad%20identity",
    ];
    for mode in [EnforcementMode::Strict, EnforcementMode::Permissive] {
        let mut state = fixture(&ACTIONS);
        Arc::get_mut(&mut state).unwrap().mode = mode;
        for extra in invalid {
            let response = assume(state.clone(), CALLER, KEY, ROLE, extra).await;
            assert_eq!(response.0, 400, "{mode:?} {extra}: {}", response.1);
            assert!(
                response.1.contains("<Code>ValidationError</Code>"),
                "{mode:?} {extra}: {}",
                diagnostic(&response.1)
            );
            assert!(!response.1.contains("<Credentials>"));
        }
    }
    let state = fixture(&ACTIONS);
    let accepted=assume(state,CALLER,KEY,ROLE,"&Tags.member.1.Key=departm%C3%A9nt&Tags.member.1.Value=&TransitiveTagKeys.member.1=departm%C3%A9nt").await;
    assert_eq!(accepted.0, 200, "{}", diagnostic(&accepted.1));
}

#[tokio::test]
async fn same_account_role_chain_still_requires_caller_set_source_identity_permission() {
    let state = fixture(&ACTIONS);
    let first = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
    assert_eq!(first.0, 200, "{}", diagnostic(&first.1));
    let key = field(&first.1, "AccessKeyId");
    state.store.update_role(OWNER,"shared",|role| {
        role.assume_role_policy_document=json!({"Statement":{"Effect":"Allow","Principal":{"AWS":ROLE},"Action":ACTIONS}}).to_string();
        role.inline_policies=BTreeMap::from([("assume".into(),json!({"Statement":{"Effect":"Allow","Action":["sts:AssumeRole","sts:TagSession"],"Resource":ROLE}}).to_string())]);
    });
    assert_eq!(assume(state.clone(), OWNER, key, ROLE, "").await.0, 403);
    state.store.update_role(OWNER,"shared",|role| {
        role.inline_policies.insert("source".into(),json!({"Statement":{"Effect":"Allow","Action":"sts:SetSourceIdentity","Resource":ROLE}}).to_string());
    });
    assert_eq!(assume(state, OWNER, key, ROLE, "").await.0, 200);
}

#[test]
fn session_tag_count_and_unicode_lengths_follow_the_model() {
    use crate::session_attributes::AssumeRoleAttributes;
    let parse =
        |text: &str| AssumeRoleAttributes::parse(&QueryRequest::parse(text.as_bytes()), None);
    for (count, accepted) in [(50, true), (51, false)] {
        let body = (1..=count)
            .map(|index| {
                format!("Tags.member.{index}.Key=tag{index}&Tags.member.{index}.Value=value")
            })
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(parse(&body).is_ok(), accepted, "{count}");
    }
    for (key_size, value_size, accepted) in [(128, 256, true), (129, 256, false), (128, 257, false)]
    {
        let body = format!(
            "Tags.member.1.Key={}&Tags.member.1.Value={}",
            urlencode_doc(&"é".repeat(key_size)),
            urlencode_doc(&"界".repeat(value_size))
        );
        assert_eq!(parse(&body).is_ok(), accepted, "{key_size}/{value_size}");
    }
    assert!(parse("Tags.member.1.Key=team&Tags.member.1.Value=allowed%20space").is_ok());
    assert!(parse("Tags.member.1.Key=team&Tags.member.1.Value=bad%0Anewline").is_err());
    for (size, accepted) in [(1, false), (2, true), (256, true), (257, false)] {
        assert_eq!(
            parse(&format!("SourceIdentity={}", "a".repeat(size))).is_ok(),
            accepted,
            "{size}"
        );
    }
}

#[tokio::test]
async fn authorized_snapshot_keeps_chain_attributes_and_duration_when_caller_expires() {
    let state = fixture(&ACTIONS);
    let first = assume(state.clone(), CALLER, KEY, ROLE, ATTRIBUTES).await;
    assert_eq!(first.0, 200, "{}", diagnostic(&first.1));
    let key = field(&first.1, "AccessKeyId");
    state
        .store
        .update_role(NEXT, "shared", |role| role.max_session_duration = 7200);
    let too_long = request(OWNER, key, NEXT_ROLE, "&DurationSeconds=7200");
    let query = QueryRequest::parse(&too_long.body);
    assert!(matches!(
        state.authorize_assume_role(&too_long, &query),
        Err(IamStsError::ValidationError(_))
    ));
    let valid = request(OWNER, key, NEXT_ROLE, "");
    let query = QueryRequest::parse(&valid.body);
    let prepared = state.authorize_assume_role(&valid, &query).unwrap();
    assert!(prepared.chained);
    let mut expired = state.sessions.resolve(key).unwrap();
    expired.expires_at = time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    state.sessions.register(key, expired).unwrap();
    assert!(state.sessions.resolve(key).is_none());
    let output = dispatch_sts(
        &state,
        OWNER,
        "AssumeRole",
        &query,
        Some(key),
        Some(prepared),
    )
    .unwrap();
    let issued = state
        .sessions
        .resolve(field(&output, "AccessKeyId"))
        .unwrap();
    assert_eq!(
        issued.attributes.source_identity.as_deref(),
        Some("alice@example.com")
    );
    assert_eq!(
        issued.attributes.tags,
        BTreeMap::from([("project".into(), "platform".into())])
    );
    assert!((issued.expires_at - time::OffsetDateTime::now_utc()).whole_seconds() <= 3600);
    assert!(matches!(
        dispatch_sts(&state, OWNER, "AssumeRole", &query, Some(key), None),
        Err(IamStsError::InternalFailure(_))
    ));
}
