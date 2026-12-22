//! STS temporary-credential generation, session store, and operations.
//!
//! Every STS operation returns the inner `<{Action}Result>` XML body; the service layer
//! wraps it in the Query response envelope. Temporary credentials use the `ASIA` prefix and
//! are registered in the `SessionStore` keyed by their AccessKeyId so `GetCallerIdentity`
//! and strict-mode enforcement can resolve the caller.

use crate::persistence::IamPersistence;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

use crate::error::IamStsError;
use crate::ids;
use crate::model::{IamRole, IamUser};
use crate::policy::PolicyDocument;
use crate::query::{text_el, QueryRequest};
use crate::store::IamStore;

/// AWS credential lifetimes (seconds).
const MIN_SESSION_DURATION: i64 = 900;
const ASSUME_ROLE_DEFAULT: i64 = 3600;
const ROLE_SESSION_MAX: i64 = 43_200;
const ROLE_CHAINING_MAX: i64 = 3600;
const SESSION_TOKEN_DEFAULT: i64 = 43_200;
const LONG_TERM_SESSION_MAX: i64 = 129_600;
/// Root-issued GetSessionToken/GetFederationToken sessions default to, and are capped at,
/// one hour.
const ROOT_SESSION_MAX: i64 = 3600;

/// A generated temporary credential.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: String,
}

impl Credentials {
    fn generate(duration_seconds: i64) -> Result<(Self, OffsetDateTime), IamStsError> {
        let expires_at = OffsetDateTime::now_utc() + Duration::seconds(duration_seconds);
        // Session storage serializes timestamps at second precision.
        let expires_at = expires_at - Duration::nanoseconds(i64::from(expires_at.nanosecond()));
        let expiration = expires_at.format(&Rfc3339).map_err(|_| {
            IamStsError::InternalFailure("Could not format session expiration".into())
        })?;
        let credentials = Self {
            access_key_id: ids::unique_id(ids::TEMP_CREDENTIAL),
            secret_access_key: ids::secret_access_key(),
            session_token: ids::session_token(),
            expiration,
        };
        Ok((credentials, expires_at))
    }

    fn xml(&self) -> String {
        format!(
            "<Credentials>{}{}{}{}</Credentials>",
            text_el("AccessKeyId", &self.access_key_id),
            text_el("SecretAccessKey", &self.secret_access_key),
            text_el("SessionToken", &self.session_token),
            text_el("Expiration", &self.expiration),
        )
    }
}

/// A registered temporary-credential session.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub account: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub arn: String,
    pub user_id: String,
    #[serde(default)]
    pub(crate) root_account: bool,
    pub role_arn: Option<String>,
    pub session_policy: Option<String>,
    #[serde(default)]
    pub(crate) attributes: crate::session_attributes::SessionAttributes,
    #[serde(with = "session_timestamp")]
    pub(crate) expires_at: OffsetDateTime,
}

impl Session {
    /// Ordinary sessions carry no root claim; malformed root claims fail closed.
    pub(crate) fn root_provenance(&self, account: &str, store: &IamStore) -> Result<bool, ()> {
        if !self.root_account && !self.arn.ends_with(":root") {
            return Ok(false);
        }
        let valid = self.account == account
            && self.root_account
            && self.role_arn.is_none()
            && store.root_for_account(account).is_some()
            && self.arn == format!("arn:aws:iam::{account}:root");
        valid.then_some(true).ok_or(())
    }
}

/// Sessions keyed by AccessKeyId. Resolve evicts expired sessions from memory;
/// durable rows are pruned during restore.
#[derive(Default)]
pub struct SessionStore {
    sessions: DashMap<String, Session>,
    persistence: Option<Arc<IamPersistence>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn durable(persistence: Arc<IamPersistence>) -> Result<Self, IamStsError> {
        let sessions = persistence.load_sessions()?.into_iter().collect();
        Ok(Self {
            sessions,
            persistence: Some(persistence),
        })
    }
    pub(crate) fn register(
        &self,
        access_key_id: &str,
        session: Session,
    ) -> Result<(), IamStsError> {
        if let Some(persistence) = &self.persistence {
            persistence.save_session(access_key_id, &session)?;
        }
        self.sessions.insert(access_key_id.to_string(), session);
        Ok(())
    }

    /// Resolve a caller by AccessKeyId, removing and ignoring an expired session.
    pub fn resolve(&self, access_key_id: &str) -> Option<Session> {
        let now = OffsetDateTime::now_utc();
        let session = self.sessions.get(access_key_id)?;
        if session.expires_at > now {
            return Some(session.clone());
        }
        drop(session);
        self.sessions
            .remove_if(access_key_id, |_, session| session.expires_at <= now);
        None
    }
}

fn duration_or(q: &QueryRequest, default: i64, maximum: i64) -> Result<i64, IamStsError> {
    let duration = q.get("DurationSeconds").map_or(Ok(default), |value| {
        value
            .parse::<i64>()
            .map_err(|_| IamStsError::ValidationError("DurationSeconds must be an integer".into()))
    })?;
    if !(MIN_SESSION_DURATION..=maximum).contains(&duration) {
        return Err(IamStsError::ValidationError(format!(
            "DurationSeconds must be between {MIN_SESSION_DURATION} and {maximum}"
        )));
    }
    Ok(duration)
}

/// Duration of a GetSessionToken/GetFederationToken session: validated against the AWS
/// range, then capped at one hour (also the default) when root issues it.
fn long_term_session_duration(q: &QueryRequest, root_issuer: bool) -> Result<i64, IamStsError> {
    let default = if root_issuer {
        ROOT_SESSION_MAX
    } else {
        SESSION_TOKEN_DEFAULT
    };
    let duration = duration_or(q, default, LONG_TERM_SESSION_MAX)?;
    Ok(if root_issuer {
        duration.min(ROOT_SESSION_MAX)
    } else {
        duration
    })
}

fn assume_role_duration(
    q: &QueryRequest,
    role: &IamRole,
    chained: bool,
) -> Result<i64, IamStsError> {
    let maximum = i64::from(role.max_session_duration).min(ROLE_SESSION_MAX);
    duration_or(
        q,
        ASSUME_ROLE_DEFAULT,
        if chained {
            maximum.min(ROLE_CHAINING_MAX)
        } else {
            maximum
        },
    )
}

fn role_session_name(q: &QueryRequest) -> Result<&str, IamStsError> {
    let name = q.require("RoleSessionName")?;
    if !(2..=64).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
    {
        return Err(IamStsError::ValidationError(
            "Invalid RoleSessionName".into(),
        ));
    }
    Ok(name)
}

struct SessionRegistration<'a> {
    account: &'a str,
    arn: &'a str,
    user_id: &'a str,
    expires_at: OffsetDateTime,
    root_account: bool,
    role_arn: Option<&'a str>,
    session_policy: Option<&'a str>,
    attributes: crate::session_attributes::SessionAttributes,
}

fn register_session(
    sessions: &SessionStore,
    creds: &Credentials,
    registration: SessionRegistration<'_>,
) -> Result<(), IamStsError> {
    sessions.register(
        &creds.access_key_id,
        Session {
            account: registration.account.to_string(),
            secret_access_key: creds.secret_access_key.clone(),
            session_token: creds.session_token.clone(),
            arn: registration.arn.to_string(),
            user_id: registration.user_id.to_string(),
            root_account: registration.root_account,
            role_arn: registration.role_arn.map(str::to_string),
            session_policy: registration.session_policy.map(str::to_string),
            attributes: registration.attributes,
            expires_at: registration.expires_at,
        },
    )
}

mod session_timestamp {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(
        value: &time::OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_i64(value.unix_timestamp())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<time::OffsetDateTime, D::Error> {
        time::OffsetDateTime::from_unix_timestamp(i64::deserialize(deserializer)?)
            .map_err(serde::de::Error::custom)
    }
}

/// Short role name from a role ARN (`...:role/path/name` → `name`).
fn role_name_from_arn(arn: &str) -> &str {
    arn.rsplit('/').next().unwrap_or(arn)
}

pub(crate) fn resolve_role(
    store: &IamStore,
    account: &str,
    role_arn: &str,
) -> Result<IamRole, IamStsError> {
    let role = store
        .get_role(account, role_name_from_arn(role_arn))
        .ok_or_else(|| IamStsError::NoSuchEntity(format!("role {role_arn} cannot be found")))?;
    if role.arn != role_arn {
        return Err(IamStsError::NoSuchEntity(format!(
            "role {role_arn} cannot be found"
        )));
    }
    Ok(role)
}

/// Resolve a public AssumeRole target without changing the authenticated caller's account.
pub(crate) fn resolve_target_role(
    store: &IamStore,
    role_arn: &str,
) -> Result<(IamRole, String), IamStsError> {
    let arn = locallycloud_core::integration::arn::Arn::parse(role_arn)
        .map_err(|_| IamStsError::ValidationError("RoleArn must name an IAM role".into()))?;
    if arn.partition != "aws"
        || arn.service != "iam"
        || !arn.region.is_empty()
        || arn.account_id.is_empty()
        || !arn.resource.starts_with("role/")
    {
        return Err(IamStsError::ValidationError(
            "RoleArn must name an IAM role".into(),
        ));
    }
    let role = resolve_role(store, &arn.account_id, role_arn)?;
    Ok((role, arn.account_id))
}

/// Internal service execution session; caller authorization and trust are checked by IAM first.
pub fn issue_service_role_credentials(
    store: &IamStore,
    sessions: &SessionStore,
    account: &str,
    role_arn: &str,
) -> Result<Credentials, IamStsError> {
    let role = resolve_role(store, account, role_arn)?;
    let session_name = format!("locallycloud-lambda-{}", uuid::Uuid::new_v4().simple());
    issue_service_role_session(sessions, account, &role, &session_name, Default::default())
}

pub(crate) fn issue_service_role_session(
    sessions: &SessionStore,
    account: &str,
    role: &IamRole,
    session_name: &str,
    attributes: crate::session_attributes::SessionAttributes,
) -> Result<Credentials, IamStsError> {
    let role_arn = role.arn.as_str();
    let role_name = role.role_name.as_str();
    let (creds, expires_at) = Credentials::generate(ASSUME_ROLE_DEFAULT)?;
    let assumed_arn = format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}");
    let user_id = format!("{}:{session_name}", role.role_id);
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account,
            arn: &assumed_arn,
            user_id: &user_id,
            expires_at,
            root_account: false,
            role_arn: Some(role_arn),
            session_policy: None,
            attributes,
        },
    )?;
    Ok(creds)
}

fn session_policy(q: &QueryRequest) -> Result<Option<&str>, IamStsError> {
    if q.has_parameter_prefix("PolicyArns") {
        return Err(IamStsError::ValidationError(
            "Managed session policies are not supported; use an inline Policy".into(),
        ));
    }
    let policy = q.get("Policy");
    if let Some(document) = policy {
        if document.len() > 2048 {
            return Err(IamStsError::ValidationError(
                "Session policy exceeds 2048 characters".into(),
            ));
        }
        PolicyDocument::parse(document)?;
    }
    Ok(policy)
}

pub(crate) struct AssumeRoleContext {
    pub(crate) role: IamRole,
    pub(crate) target_account: String,
    session_name: String,
    duration: i64,
    session_policy: Option<String>,
    pub(crate) attributes: crate::session_attributes::AssumeRoleAttributes,
    pub(crate) chained: bool,
}

impl AssumeRoleContext {
    pub(crate) fn prepare(
        store: &IamStore,
        query: &QueryRequest,
        caller: Option<&Session>,
    ) -> Result<Self, IamStsError> {
        let attributes = crate::session_attributes::AssumeRoleAttributes::parse(
            query,
            caller.map(|session| &session.attributes),
        )?;
        let session_name = role_session_name(query)?.to_owned();
        let (role, target_account) = resolve_target_role(store, query.require("RoleArn")?)?;
        let chained = caller.is_some_and(|session| session.role_arn.is_some());
        let duration = assume_role_duration(query, &role, chained)?;
        let session_policy = session_policy(query)?.map(str::to_owned);
        Ok(Self {
            role,
            target_account,
            session_name,
            duration,
            session_policy,
            attributes,
            chained,
        })
    }
}

pub fn assume_role(
    store: &IamStore,
    sessions: &SessionStore,
    _account: &str,
    q: &QueryRequest,
) -> Result<String, IamStsError> {
    issue_assumed_role(sessions, AssumeRoleContext::prepare(store, q, None)?)
}

pub(crate) fn issue_assumed_role(
    sessions: &SessionStore,
    prepared: AssumeRoleContext,
) -> Result<String, IamStsError> {
    let AssumeRoleContext {
        role,
        target_account: account,
        session_name,
        duration,
        session_policy,
        attributes,
        chained: _,
    } = prepared;
    let role_arn = role.arn;
    let role_name = role_name_from_arn(&role_arn);
    let source_identity = attributes
        .session
        .source_identity
        .as_deref()
        .map(|value| text_el("SourceIdentity", value))
        .unwrap_or_default();
    let (creds, expires_at) = Credentials::generate(duration)?;
    let assumed_arn = format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}");
    let assumed_role_id = format!("{}:{session_name}", role.role_id);
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account: &account,
            arn: &assumed_arn,
            user_id: &assumed_role_id,
            expires_at,
            root_account: false,
            role_arn: Some(&role_arn),
            session_policy: session_policy.as_deref(),
            attributes: attributes.session,
        },
    )?;
    Ok(format!(
        "{}<AssumedRoleUser>{}{}</AssumedRoleUser>{source_identity}",
        creds.xml(),
        text_el("AssumedRoleId", &assumed_role_id),
        text_el("Arn", &assumed_arn),
    ))
}

pub fn assume_role_with_web_identity(
    store: &IamStore,
    sessions: &SessionStore,
    account: &str,
    q: &QueryRequest,
) -> Result<String, IamStsError> {
    let role_arn = q.require("RoleArn")?;
    let session_name = role_session_name(q)?;
    let _token = q.require("WebIdentityToken")?;
    let role = resolve_role(store, account, role_arn)?;
    let duration = assume_role_duration(q, &role, false)?;
    let session_policy = session_policy(q)?;
    let role_name = role_name_from_arn(role_arn);
    let (creds, expires_at) = Credentials::generate(duration)?;
    let assumed_arn = format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}");
    let assumed_role_id = format!("{}:{session_name}", role.role_id);
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account,
            arn: &assumed_arn,
            user_id: &assumed_role_id,
            expires_at,
            root_account: false,
            role_arn: Some(role_arn),
            session_policy,
            attributes: Default::default(),
        },
    )?;
    let subject = q.get("SubjectFromWebIdentityToken").unwrap_or("subject");
    let provider = q.get("ProviderId").unwrap_or("provider");
    Ok(format!(
        "{}<AssumedRoleUser>{}{}</AssumedRoleUser>{}{}",
        creds.xml(),
        text_el("AssumedRoleId", &assumed_role_id),
        text_el("Arn", &assumed_arn),
        text_el("SubjectFromWebIdentityToken", subject),
        text_el("Provider", provider),
    ))
}

pub fn assume_role_with_saml(
    store: &IamStore,
    sessions: &SessionStore,
    account: &str,
    q: &QueryRequest,
) -> Result<String, IamStsError> {
    let role_arn = q.require("RoleArn")?;
    let _principal = q.require("PrincipalArn")?;
    let _assertion = q.require("SAMLAssertion")?;
    let role = resolve_role(store, account, role_arn)?;
    let duration = assume_role_duration(q, &role, false)?;
    let session_policy = session_policy(q)?;
    let role_name = role_name_from_arn(role_arn);
    let session_name = "saml";
    let (creds, expires_at) = Credentials::generate(duration)?;
    let assumed_arn = format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}");
    let assumed_role_id = format!("{}:{session_name}", role.role_id);
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account,
            arn: &assumed_arn,
            user_id: &assumed_role_id,
            expires_at,
            root_account: false,
            role_arn: Some(role_arn),
            session_policy,
            attributes: Default::default(),
        },
    )?;
    Ok(format!(
        "{}<AssumedRoleUser>{}{}</AssumedRoleUser>{}",
        creds.xml(),
        text_el("AssumedRoleId", &assumed_role_id),
        text_el("Arn", &assumed_arn),
        text_el("Issuer", q.get("Issuer").unwrap_or("issuer")),
    ))
}

pub fn get_caller_identity(account: &str, caller: Option<Session>) -> String {
    let (arn, user_id) = match caller {
        Some(s) => (s.arn, s.user_id),
        None => (format!("arn:aws:iam::{account}:root"), account.to_string()),
    };
    format!(
        "{}{}{}",
        text_el("UserId", &user_id),
        text_el("Account", account),
        text_el("Arn", &arn),
    )
}

/// Return the stable IAM identity associated with an active user access key.
pub fn get_iam_caller_identity(account: &str, user: &IamUser) -> String {
    format!(
        "{}{}{}",
        text_el("UserId", &user.user_id),
        text_el("Account", account),
        text_el("Arn", &user.arn),
    )
}

pub fn get_session_token(
    sessions: &SessionStore,
    account: &str,
    q: &QueryRequest,
) -> Result<String, IamStsError> {
    get_session_token_for_issuer(
        sessions,
        account,
        q,
        &format!("arn:aws:iam::{account}:root"),
        account,
        false,
    )
}

pub(crate) fn get_session_token_for_issuer(
    sessions: &SessionStore,
    account: &str,
    q: &QueryRequest,
    arn: &str,
    user_id: &str,
    root_account: bool,
) -> Result<String, IamStsError> {
    let duration = long_term_session_duration(q, root_account)?;
    let (creds, expires_at) = Credentials::generate(duration)?;
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account,
            arn,
            user_id,
            expires_at,
            root_account,
            role_arn: None,
            session_policy: None,
            attributes: Default::default(),
        },
    )?;
    Ok(creds.xml())
}

pub fn get_federation_token(
    sessions: &SessionStore,
    account: &str,
    q: &QueryRequest,
    root_issuer: bool,
) -> Result<String, IamStsError> {
    let name = q.require("Name")?;
    let duration = long_term_session_duration(q, root_issuer)?;
    let session_policy = session_policy(q)?;
    let (creds, expires_at) = Credentials::generate(duration)?;
    let federated_arn = format!("arn:aws:sts::{account}:federated-user/{name}");
    let federated_id = format!("{account}:{name}");
    register_session(
        sessions,
        &creds,
        SessionRegistration {
            account,
            arn: &federated_arn,
            user_id: &federated_id,
            expires_at,
            root_account: false,
            role_arn: None,
            session_policy,
            attributes: Default::default(),
        },
    )?;
    Ok(format!(
        "{}<FederatedUser>{}{}</FederatedUser>",
        creds.xml(),
        text_el("FederatedUserId", &federated_id),
        text_el("Arn", &federated_arn),
    ))
}

pub fn decode_authorization_message(q: &QueryRequest) -> Result<String, IamStsError> {
    let encoded = q.require("EncodedMessage")?;
    // locallycloud does not encrypt authorization messages; echo the input back as the
    // decoded message so SDKs receive a well-formed response.
    Ok(text_el("DecodedMessage", encoded))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::arn::build_iam_arn;
    use crate::model::{urlencode_doc, IamRole};

    fn add_role(store: &IamStore, account: &str, path: &str, name: &str) -> String {
        let arn = build_iam_arn(account, "role", path, name);
        store.create_role(
            account,
            IamRole {
                role_name: name.to_string(),
                role_id: "AROAEXAMPLE".to_string(),
                arn: arn.clone(),
                path: path.to_string(),
                create_date: "2020-01-01T00:00:00Z".to_string(),
                assume_role_policy_document: r#"{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"lambda.amazonaws.com"}}}"#.to_string(),
                description: None,
                max_session_duration: 3600,
                tags: BTreeMap::new(),
                attached_policies: Vec::new(),
                inline_policies: BTreeMap::new(),
                permission_boundary: None,
            },
        );
        arn
    }

    #[test]
    fn expired_session_resolution_does_not_wait_for_sqlite_writer() {
        use locallycloud_state::{StateCipher, StateDb};
        use std::sync::mpsc;

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.locallycloud-tmp")
            .join(format!("iam-session-expiry-{}", uuid::Uuid::new_v4()));
        let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            IamPersistence::with_cipher(db.clone(), StateCipher::with_key(&[0x51; 32])).unwrap(),
        );
        let sessions = Arc::new(SessionStore::durable(persistence.clone()).unwrap());
        let expired = Session {
            account: "000000000000".into(),
            secret_access_key: "test-secret".into(),
            session_token: "test-token".into(),
            arn: "arn:aws:sts::000000000000:assumed-role/app/test".into(),
            user_id: "AROAEXAMPLE:test".into(),
            root_account: false,
            role_arn: Some("arn:aws:iam::000000000000:role/app".into()),
            session_policy: None,
            attributes: Default::default(),
            expires_at: OffsetDateTime::now_utc() - Duration::seconds(1),
        };
        let mut active = expired.clone();
        active.expires_at = OffsetDateTime::now_utc() + Duration::hours(1);
        sessions.register("expired", expired).unwrap();
        sessions.register("active", active).unwrap();

        let writer = db.connection().unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let (tx, rx) = mpsc::channel();
        let worker_sessions = sessions.clone();
        let worker = std::thread::spawn(move || {
            let result = (
                worker_sessions.resolve("missing").is_none(),
                worker_sessions.resolve("active").is_some(),
                worker_sessions.resolve("expired").is_none(),
            );
            tx.send(result).unwrap();
        });
        let resolved = rx.recv_timeout(std::time::Duration::from_secs(1));
        writer.execute_batch("ROLLBACK").unwrap();
        worker.join().unwrap();
        assert_eq!(resolved.unwrap(), (true, true, true));
        assert!(!sessions.sessions.contains_key("expired"));
        let count = || {
            writer
                .query_row("SELECT COUNT(*) FROM iam_sessions", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
        };
        assert_eq!(count(), 2);
        drop(sessions);
        let restored = SessionStore::durable(persistence).unwrap();
        assert!(restored.resolve("expired").is_none());
        assert!(restored.resolve("active").is_some());
        assert_eq!(count(), 1);
        drop(restored);
        drop(writer);
        drop(db);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn issued_session_expires_at_the_timestamp_in_the_response_after_restart() {
        use locallycloud_state::{StateCipher, StateDb};

        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.locallycloud-tmp")
            .join(format!("iam-issued-session-{}", uuid::Uuid::new_v4()));
        let db = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        let persistence =
            Arc::new(IamPersistence::with_cipher(db, StateCipher::with_key(&[0x51; 32])).unwrap());
        let sessions = SessionStore::durable(persistence.clone()).unwrap();
        let store = IamStore::new();
        let role = add_role(&store, "1", "/", "app");
        let credentials = issue_service_role_credentials(&store, &sessions, "1", &role).unwrap();
        let expected = OffsetDateTime::parse(&credentials.expiration, &Rfc3339).unwrap();
        let live = sessions.resolve(&credentials.access_key_id).unwrap();
        drop(sessions);
        let restored = SessionStore::durable(persistence).unwrap();
        let persisted = restored.resolve(&credentials.access_key_id).unwrap();
        drop(restored);
        std::fs::remove_dir_all(directory).unwrap();
        assert_eq!(live.expires_at, expected, "live session expiry");
        assert_eq!(persisted.expires_at, expected, "restored session expiry");
    }

    #[test]
    fn assume_role_returns_credentials_and_user() {
        let store = IamStore::new();
        let sessions = SessionStore::new();
        let role_arn = add_role(&store, "1", "/", "app");
        let q = QueryRequest::parse(
            format!("Action=AssumeRole&RoleArn={role_arn}&RoleSessionName=s1").as_bytes(),
        );
        let body = assume_role(&store, &sessions, "1", &q).unwrap();
        assert!(body.contains("<AccessKeyId>ASIA"));
        assert!(body.contains("assumed-role/app/s1"));
    }

    #[test]
    fn assume_role_requires_arn_and_session() {
        let store = IamStore::new();
        let sessions = SessionStore::new();
        let q = QueryRequest::parse(b"Action=AssumeRole&RoleArn=arn:aws:iam::1:role/app");
        assert!(matches!(
            assume_role(&store, &sessions, "1", &q),
            Err(IamStsError::ValidationError(_))
        ));
    }

    #[test]
    fn assume_role_requires_exact_existing_role_arn() {
        let store = IamStore::new();
        let sessions = SessionStore::new();
        add_role(&store, "1", "/team/", "app");
        for role_arn in [
            "arn:aws:iam::1:role/missing",
            "arn:aws:iam::1:role/app",
            "arn:aws:iam::2:role/team/app",
        ] {
            let q = QueryRequest::parse(
                format!("Action=AssumeRole&RoleArn={role_arn}&RoleSessionName=s1").as_bytes(),
            );
            assert!(matches!(
                assume_role(&store, &sessions, "1", &q),
                Err(IamStsError::NoSuchEntity(_))
            ));
        }
    }

    #[test]
    fn registered_session_keeps_role_and_session_policy() {
        let store = IamStore::new();
        let sessions = SessionStore::new();
        let role_arn = add_role(&store, "1", "/", "app");
        let policy = r#"{"Statement":{"Effect":"Allow","Action":"iam:GetUser","Resource":"*"}}"#;
        let q = QueryRequest::parse(
            format!(
                "Action=AssumeRole&RoleArn={role_arn}&RoleSessionName=s1&Policy={}",
                urlencode_doc(policy)
            )
            .as_bytes(),
        );
        let body = assume_role(&store, &sessions, "1", &q).unwrap();
        let akid = body
            .split("<AccessKeyId>")
            .nth(1)
            .and_then(|value| value.split("</AccessKeyId>").next())
            .unwrap();
        let session = sessions
            .resolve(akid)
            .expect("session registered under returned akid");
        assert_eq!(session.role_arn.as_deref(), Some(role_arn.as_str()));
        assert_eq!(session.session_policy.as_deref(), Some(policy));
        let identity = get_caller_identity("1", Some(session));
        assert!(identity.contains("assumed-role/app/s1"));
    }

    #[test]
    fn federated_assume_operations_reject_missing_roles() {
        let store = IamStore::new();
        let sessions = SessionStore::new();
        let web = QueryRequest::parse(
            b"Action=AssumeRoleWithWebIdentity&RoleArn=arn:aws:iam::1:role/missing&RoleSessionName=s1&WebIdentityToken=token",
        );
        let saml = QueryRequest::parse(
            b"Action=AssumeRoleWithSAML&RoleArn=arn:aws:iam::1:role/missing&PrincipalArn=arn:aws:iam::1:saml-provider/idp&SAMLAssertion=assertion",
        );
        assert!(matches!(
            assume_role_with_web_identity(&store, &sessions, "1", &web),
            Err(IamStsError::NoSuchEntity(_))
        ));
        assert!(matches!(
            assume_role_with_saml(&store, &sessions, "1", &saml),
            Err(IamStsError::NoSuchEntity(_))
        ));
    }

    #[test]
    fn caller_identity_defaults_to_root() {
        let identity = get_caller_identity("000000000000", None);
        assert!(identity.contains("arn:aws:iam::000000000000:root"));
        assert!(identity.contains("<Account>000000000000</Account>"));
    }

    #[test]
    fn federation_token_requires_name() {
        let sessions = SessionStore::new();
        let q = QueryRequest::parse(b"Action=GetFederationToken");
        assert!(matches!(
            get_federation_token(&sessions, "1", &q, false),
            Err(IamStsError::ValidationError(_))
        ));
    }
}
