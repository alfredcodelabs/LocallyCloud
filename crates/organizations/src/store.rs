use crate::error::Error;
use crate::model::{Attachments, Handshake, Member, Organization, OrganizationalUnit, Policy};
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::params;
use serde::{de::DeserializeOwned, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

// Native storage safeguard, independent of AWS Organizations quotas.
const MAX_NATIVE_RECORD_BYTES: usize = 64 * 1024;
// StateCipher adds its version marker, nonce and authentication tag.
const MAX_ENCRYPTED_RECORD_BYTES: usize = MAX_NATIVE_RECORD_BYTES + 64;
const CIPHER_DOMAIN: &str = "organizations-entity-v1";
// Bound lazy expiry work and startup deletion transactions independently of AWS quotas.
pub(crate) const HANDSHAKE_PRUNE_BATCH_SIZE: usize = 128;

#[derive(Clone)]
struct HandshakeExpiry {
    deadline: f64,
    id: String,
}
impl PartialEq for HandshakeExpiry {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for HandshakeExpiry {}
impl PartialOrd for HandshakeExpiry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HandshakeExpiry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.deadline
            .total_cmp(&other.deadline)
            .then_with(|| self.id.cmp(&other.id))
    }
}
impl From<&Handshake> for HandshakeExpiry {
    fn from(handshake: &Handshake) -> Self {
        Self {
            deadline: handshake.retention_deadline(),
            id: handshake.id.clone(),
        }
    }
}

#[derive(Default)]
pub(crate) struct State {
    pub(crate) organizations: BTreeMap<String, Organization>,
    pub(crate) members: BTreeMap<String, Member>,
    pub(crate) handshakes: BTreeMap<String, Handshake>,
    pub(crate) ous: BTreeMap<String, OrganizationalUnit>,
    pub(crate) policies: BTreeMap<String, Policy>,
    pub(crate) policies_by_org: BTreeMap<String, BTreeSet<String>>,
    pub(crate) policy_names: BTreeMap<(String, String), String>,
    pub(crate) attachments: BTreeMap<String, Attachments>,
    pub(crate) ous_by_parent: BTreeMap<String, BTreeSet<String>>,
    pub(crate) ous_by_org: BTreeMap<String, BTreeSet<String>>,
    pub(crate) accounts_by_parent: BTreeMap<String, BTreeSet<String>>,
    handshake_expiry: BTreeSet<HandshakeExpiry>,
    pub(crate) accounts_by_org: BTreeMap<String, BTreeSet<String>>,
    pub(crate) handshakes_by_org: BTreeMap<String, BTreeSet<String>>,
    pub(crate) handshakes_by_account: BTreeMap<String, BTreeSet<String>>,
}
impl State {
    pub(crate) fn organization_for(&self, account: &str) -> Option<&Organization> {
        self.members
            .get(account)
            .and_then(|member| self.organizations.get(&member.organization_id))
    }
    pub(crate) fn managed_organization(&self, account: &str) -> Result<&Organization, Error> {
        let org = self
            .organization_for(account)
            .ok_or(Error::NotInOrganization)?;
        if org.management_account != account {
            return Err(Error::AccessDenied);
        }
        Ok(org)
    }
    fn apply(&mut self, change: Change) {
        match change {
            Change::PutOu(ou) => {
                self.ous_by_parent
                    .entry(ou.parent_id.clone())
                    .or_default()
                    .insert(ou.id.clone());
                self.ous_by_org
                    .entry(ou.organization_id.clone())
                    .or_default()
                    .insert(ou.id.clone());
                self.ous.insert(ou.id.clone(), ou);
            }
            Change::DeleteOu(id) => {
                if let Some(ou) = self.ous.remove(&id) {
                    self.ous_by_parent.remove(&id);
                    self.accounts_by_parent.remove(&id);
                    if let Some(ids) = self.ous_by_parent.get_mut(&ou.parent_id) {
                        ids.remove(&id);
                    }
                    if let Some(ids) = self.ous_by_org.get_mut(&ou.organization_id) {
                        ids.remove(&id);
                    }
                }
            }
            Change::PutPolicy(policy) => {
                if let Some(previous) = self.policies.get(&policy.id) {
                    self.policy_names
                        .remove(&(previous.organization_id.clone(), previous.name.clone()));
                }
                self.policy_names.insert(
                    (policy.organization_id.clone(), policy.name.clone()),
                    policy.id.clone(),
                );
                self.policies_by_org
                    .entry(policy.organization_id.clone())
                    .or_default()
                    .insert(policy.id.clone());
                self.policies.insert(policy.id.clone(), policy);
            }
            Change::DeletePolicy(id) => {
                if let Some(policy) = self.policies.remove(&id) {
                    self.policy_names
                        .remove(&(policy.organization_id.clone(), policy.name));
                    if let Some(ids) = self.policies_by_org.get_mut(&policy.organization_id) {
                        ids.remove(&id);
                    }
                }
            }
            Change::PutAttachments(attachments) => {
                self.attachments
                    .insert(attachments.target_id.clone(), attachments);
            }
            Change::DeleteAttachments(id) => {
                self.attachments.remove(&id);
            }
            Change::PutOrganization(org) => {
                self.organizations.insert(org.id.clone(), org);
            }
            Change::DeleteOrganization(id) => {
                if let Some(org) = self.organizations.remove(&id) {
                    self.accounts_by_parent.remove(&org.root_id);
                    self.ous_by_parent.remove(&org.root_id);
                }
                self.accounts_by_org.remove(&id);
                self.ous_by_org.remove(&id);
                self.policies_by_org.remove(&id);
            }
            Change::PutMember(member) => {
                self.accounts_by_org
                    .entry(member.organization_id.clone())
                    .or_default()
                    .insert(member.account_id.clone());
                if let Some(previous) = self.members.get(&member.account_id) {
                    if let Some(org) = self.organizations.get(&previous.organization_id) {
                        if let Some(accounts) =
                            self.accounts_by_parent.get_mut(previous.parent(org))
                        {
                            accounts.remove(&previous.account_id);
                        }
                    }
                }
                if let Some(org) = self.organizations.get(&member.organization_id) {
                    self.accounts_by_parent
                        .entry(member.parent(org).into())
                        .or_default()
                        .insert(member.account_id.clone());
                }
                self.members.insert(member.account_id.clone(), member);
            }
            Change::DeleteMember(account) => {
                if let Some(member) = self.members.remove(&account) {
                    if let Some(org) = self.organizations.get(&member.organization_id) {
                        if let Some(accounts) = self.accounts_by_parent.get_mut(member.parent(org))
                        {
                            accounts.remove(&account);
                        }
                    }
                    if let Some(accounts) = self.accounts_by_org.get_mut(&member.organization_id) {
                        accounts.remove(&account);
                    }
                }
            }
            Change::DeleteHandshake(id) => {
                if let Some(handshake) = self.handshakes.remove(&id) {
                    self.handshake_expiry
                        .remove(&HandshakeExpiry::from(&handshake));
                    for (index, key) in [
                        (&mut self.handshakes_by_org, &handshake.organization_id),
                        (&mut self.handshakes_by_account, &handshake.invited_account),
                    ] {
                        if let Some(ids) = index.get_mut(key) {
                            ids.remove(&id);
                            if ids.is_empty() {
                                index.remove(key);
                            }
                        }
                    }
                }
            }
            Change::PutHandshake(handshake) => {
                if let Some(previous) = self.handshakes.get(&handshake.id) {
                    self.handshake_expiry
                        .remove(&HandshakeExpiry::from(previous));
                }
                self.handshake_expiry
                    .insert(HandshakeExpiry::from(&handshake));
                self.handshakes_by_org
                    .entry(handshake.organization_id.clone())
                    .or_default()
                    .insert(handshake.id.clone());
                self.handshakes_by_account
                    .entry(handshake.invited_account.clone())
                    .or_default()
                    .insert(handshake.id.clone());
                self.handshakes.insert(handshake.id.clone(), handshake);
            }
        }
    }
}
pub(crate) enum Change {
    PutOu(OrganizationalUnit),
    DeleteOu(String),
    PutPolicy(Policy),
    DeletePolicy(String),
    PutAttachments(Attachments),
    DeleteAttachments(String),
    PutOrganization(Organization),
    DeleteOrganization(String),
    PutMember(Member),
    DeleteMember(String),
    PutHandshake(Handshake),
    DeleteHandshake(String),
}
struct Row {
    kind: &'static str,
    id: String,
    payload: Option<Vec<u8>>,
}
impl Change {
    fn row(&self, cipher: &StateCipher) -> Result<Row, Error> {
        fn put(
            kind: &'static str,
            id: &str,
            value: &impl Serialize,
            cipher: &StateCipher,
        ) -> Result<Row, Error> {
            let plain = serde_json::to_vec(value).map_err(|_| Error::Internal)?;
            if plain.len() > MAX_NATIVE_RECORD_BYTES {
                return Err(Error::NativeCapacity);
            }
            let encrypted = cipher
                .seal(&[CIPHER_DOMAIN, kind, id], &plain)
                .map_err(|_| Error::Internal)?;
            Ok(Row {
                kind,
                id: id.to_owned(),
                payload: Some(encrypted),
            })
        }
        match self {
            Self::PutOu(ou) => put("ou", &ou.id, ou, cipher),
            Self::DeleteOu(id) => Ok(Row {
                kind: "ou",
                id: id.clone(),
                payload: None,
            }),
            Self::PutPolicy(policy) => put("policy", &policy.id, policy, cipher),
            Self::DeletePolicy(id) => Ok(Row {
                kind: "policy",
                id: id.clone(),
                payload: None,
            }),
            Self::PutAttachments(attachments) => {
                put("attachments", &attachments.target_id, attachments, cipher)
            }
            Self::DeleteAttachments(id) => Ok(Row {
                kind: "attachments",
                id: id.clone(),
                payload: None,
            }),
            Self::PutOrganization(org) => put("organization", &org.id, org, cipher),
            Self::DeleteOrganization(id) => Ok(Row {
                kind: "organization",
                id: id.clone(),
                payload: None,
            }),
            Self::PutMember(member) => put("member", &member.account_id, member, cipher),
            Self::DeleteMember(id) => Ok(Row {
                kind: "member",
                id: id.clone(),
                payload: None,
            }),
            Self::PutHandshake(handshake) => put("handshake", &handshake.id, handshake, cipher),
            Self::DeleteHandshake(id) => Ok(Row {
                kind: "handshake",
                id: id.clone(),
                payload: None,
            }),
        }
    }
}
pub(crate) struct Store {
    pub(crate) state: RwLock<State>,
    mutation: Mutex<()>,
    database: Option<Arc<StateDb>>,
    pub(crate) cipher: StateCipher,
}
impl Store {
    pub(crate) fn new() -> Result<Self, Error> {
        Self::with_persistence(None, StateCipher::ephemeral().map_err(|_| Error::Internal)?)
    }
    pub(crate) fn with_state(database: Arc<StateDb>) -> Result<Self, Error> {
        Self::with_persistence(
            Some(database),
            StateCipher::from_env().map_err(|_| Error::Internal)?,
        )
    }
    pub(crate) fn with_persistence(
        database: Option<Arc<StateDb>>,
        cipher: StateCipher,
    ) -> Result<Self, Error> {
        let store = Self {
            state: RwLock::new(State::default()),
            mutation: Mutex::new(()),
            database,
            cipher,
        };
        if let Some(db) = &store.database {
            let mut connection = db.connection().map_err(|_| Error::Internal)?;
            connection.execute_batch("CREATE TABLE IF NOT EXISTS organizations_entities (kind TEXT NOT NULL, id TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(kind,id))").map_err(|_| Error::Internal)?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::Internal)?
                .as_secs_f64();
            let batch_limit =
                i64::try_from(HANDSHAKE_PRUNE_BATCH_SIZE).map_err(|_| Error::Internal)?;
            let encrypted_limit =
                i64::try_from(MAX_ENCRYPTED_RECORD_BYTES).map_err(|_| Error::Internal)?;
            let mut after = (String::new(), String::new());
            let mut state = store.state.write().map_err(|_| Error::Internal)?;
            loop {
                let mut expired = Vec::new();
                let mut count = 0;
                {
                    let mut statement = connection.prepare(
                        "SELECT kind,id,length(payload),payload FROM organizations_entities WHERE (kind,id)>(?1,?2) ORDER BY kind,id LIMIT ?3"
                    ).map_err(|_| Error::Internal)?;
                    let mut rows = statement
                        .query(params![after.0, after.1, batch_limit])
                        .map_err(|_| Error::Internal)?;
                    while let Some(row) = rows.next().map_err(|_| Error::Internal)? {
                        let kind: String = row.get(0).map_err(|_| Error::Internal)?;
                        let id: String = row.get(1).map_err(|_| Error::Internal)?;
                        let encrypted_length: i64 = row.get(2).map_err(|_| Error::Internal)?;
                        if encrypted_length < 0 || encrypted_length > encrypted_limit {
                            return Err(Error::Internal);
                        }
                        let payload: Vec<u8> = row.get(3).map_err(|_| Error::Internal)?;
                        let plain = store
                            .cipher
                            .open(&[CIPHER_DOMAIN, &kind, &id], &payload)
                            .map_err(|_| Error::Internal)?;
                        if plain.len() > MAX_NATIVE_RECORD_BYTES {
                            return Err(Error::Internal);
                        }
                        after = (kind.clone(), id.clone());
                        count += 1;
                        let change = match kind.as_str() {
                            "ou" => {
                                let ou = decode::<OrganizationalUnit>(&plain)?;
                                if ou.id != id {
                                    return Err(Error::Internal);
                                }
                                Change::PutOu(ou)
                            }
                            "policy" => {
                                let policy = decode::<Policy>(&plain)?;
                                if policy.id != id {
                                    return Err(Error::Internal);
                                }
                                Change::PutPolicy(policy)
                            }
                            "attachments" => {
                                let attachments = decode::<Attachments>(&plain)?;
                                if attachments.target_id != id {
                                    return Err(Error::Internal);
                                }
                                Change::PutAttachments(attachments)
                            }
                            "organization" => {
                                let org = decode::<Organization>(&plain)?;
                                if org.id != id {
                                    return Err(Error::Internal);
                                }
                                Change::PutOrganization(org)
                            }
                            "member" => {
                                let member = decode::<Member>(&plain)?;
                                if member.account_id != id {
                                    return Err(Error::Internal);
                                }
                                Change::PutMember(member)
                            }
                            "handshake" => {
                                let handshake = decode::<Handshake>(&plain)?;
                                if handshake.id != id {
                                    return Err(Error::Internal);
                                }
                                if !handshake.visible(now) {
                                    expired.push(id);
                                    continue;
                                }
                                Change::PutHandshake(handshake)
                            }
                            _ => return Err(Error::Internal),
                        };
                        state.apply(change);
                    }
                }
                if !expired.is_empty() {
                    let transaction = connection.transaction().map_err(|_| Error::Internal)?;
                    for id in expired {
                        transaction.execute("DELETE FROM organizations_entities WHERE kind='handshake' AND id=?1", params![id])
                            .map_err(|_| Error::Internal)?;
                    }
                    transaction.commit().map_err(|_| Error::Internal)?;
                }
                if count < HANDSHAKE_PRUNE_BATCH_SIZE {
                    break;
                }
            }
            for (account, member) in &state.members {
                if account != &member.account_id
                    || !state.organizations.contains_key(&member.organization_id)
                {
                    return Err(Error::Internal);
                }
            }
            // Legacy member records have no parent; their canonical parent is the root.
            for member in state.members.values() {
                let org = state
                    .organizations
                    .get(&member.organization_id)
                    .ok_or(Error::Internal)?;
                state.validate_parent(org, member.parent(org))?;
            }
            let State {
                members,
                organizations,
                accounts_by_parent,
                ..
            } = &mut *state;
            accounts_by_parent.clear();
            for (account, member) in members {
                let org = organizations
                    .get(&member.organization_id)
                    .ok_or(Error::Internal)?;
                accounts_by_parent
                    .entry(member.parent(org).into())
                    .or_default()
                    .insert(account.clone());
            }
            state.validate_governance()?;
        }
        Ok(store)
    }
    /// Remove only the ordered expired prefix; membership getters never perform cleanup I/O.
    pub(crate) fn prune_handshakes(&self, now: f64) -> Result<usize, Error> {
        self.update(|state| {
            let changes: Vec<_> = state
                .handshake_expiry
                .iter()
                .take_while(|entry| entry.deadline <= now)
                .take(HANDSHAKE_PRUNE_BATCH_SIZE)
                .map(|entry| Change::DeleteHandshake(entry.id.clone()))
                .collect();
            Ok((changes.len(), changes))
        })
    }
    /// Call from a blocking worker. Readers retain the committed snapshot during SQL I/O.
    pub(crate) fn update<T>(
        &self,
        propose: impl FnOnce(&State) -> Result<(T, Vec<Change>), Error>,
    ) -> Result<T, Error> {
        let _serial = self.mutation.lock().map_err(|_| Error::Internal)?;
        let (output, changes) = {
            let state = self.state.read().map_err(|_| Error::Internal)?;
            propose(&state)?
        };
        if changes.is_empty() {
            return Ok(output);
        }
        let rows = changes
            .iter()
            .map(|change| change.row(&self.cipher))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(database) = &self.database {
            let mut connection = database.connection().map_err(|_| Error::Internal)?;
            let transaction = connection.transaction().map_err(|_| Error::Internal)?;
            for row in rows {
                match row.payload {
                    Some(payload) => {
                        transaction.execute("INSERT INTO organizations_entities(kind,id,payload) VALUES (?1,?2,?3) ON CONFLICT(kind,id) DO UPDATE SET payload=excluded.payload",params![row.kind,row.id,payload]).map_err(|_| Error::Internal)?;
                    }
                    None => {
                        transaction
                            .execute(
                                "DELETE FROM organizations_entities WHERE kind=?1 AND id=?2",
                                params![row.kind, row.id],
                            )
                            .map_err(|_| Error::Internal)?;
                    }
                }
            }
            transaction.commit().map_err(|_| Error::Internal)?;
        }
        let mut state = self.state.write().map_err(|_| Error::Internal)?;
        for change in changes {
            state.apply(change);
        }
        Ok(output)
    }
}
fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::Internal)
}
