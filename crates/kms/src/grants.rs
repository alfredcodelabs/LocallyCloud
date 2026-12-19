//! Durable grants for same-account IAM principals, scoped to one KMS key.

use std::collections::BTreeMap;

use locallycloud_state::StateCipher;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::KmsError, model::Scope};

const MAX_GRANTS_PER_KEY: i64 = 50_000;

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS kms_grants (
 account TEXT NOT NULL, region TEXT NOT NULL, key_id TEXT NOT NULL,
 grant_id TEXT NOT NULL, principal_id TEXT NOT NULL, record BLOB NOT NULL,
 PRIMARY KEY(account, region, key_id, grant_id),
 FOREIGN KEY(account, region, key_id) REFERENCES kms_keys(account, region, key_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS kms_grants_principal
 ON kms_grants(account, region, key_id, principal_id, grant_id);
";

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum Constraint {
    Equals(BTreeMap<String, String>),
    Subset(BTreeMap<String, String>),
}

impl Constraint {
    pub(crate) fn matches(&self, context: &BTreeMap<String, String>) -> bool {
        match self {
            Self::Equals(expected) => context == expected,
            Self::Subset(expected) => expected
                .iter()
                .all(|(key, value)| context.get(key) == Some(value)),
        }
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct DecryptGrant {
    pub(crate) grantee: String,
    pub(crate) principal_id: String,
    pub(crate) issued_by: String,
    pub(crate) name: Option<String>,
    pub(crate) constraint: Option<Constraint>,
    #[serde(default)]
    pub(crate) replication: bool,
}

fn row_context<'a>(
    scope: &'a Scope,
    key_id: &'a str,
    grant_id: &'a str,
    principal_id: &'a str,
) -> [&'a str; 6] {
    [
        "kms-grant",
        &scope.account_id,
        &scope.region,
        key_id,
        grant_id,
        principal_id,
    ]
}

fn scoped_grants(
    conn: &Connection,
    cipher: &StateCipher,
    scope: &Scope,
    key_id: &str,
    principal_id: &str,
    mut visit: impl FnMut(String, DecryptGrant) -> bool,
) -> Result<(), KmsError> {
    let mut statement = conn.prepare(
        "SELECT grant_id,record FROM kms_grants WHERE account=?1 AND region=?2 AND key_id=?3 AND principal_id=?4 ORDER BY grant_id",
    ).map_err(|_| KmsError::Internal)?;
    let mut rows = statement
        .query(params![
            scope.account_id,
            scope.region,
            key_id,
            principal_id
        ])
        .map_err(|_| KmsError::Internal)?;
    while let Some(row) = rows.next().map_err(|_| KmsError::Internal)? {
        let id: String = row.get(0).map_err(|_| KmsError::Internal)?;
        let ciphertext: Vec<u8> = row.get(1).map_err(|_| KmsError::Internal)?;
        let plaintext = cipher
            .open(&row_context(scope, key_id, &id, principal_id), &ciphertext)
            .map_err(|_| KmsError::Internal)?;
        let grant: DecryptGrant =
            serde_json::from_slice(&plaintext).map_err(|_| KmsError::Internal)?;
        if grant.principal_id != principal_id {
            return Err(KmsError::Internal);
        }
        if visit(id, grant) {
            break;
        }
    }
    Ok(())
}

pub(crate) fn create(
    conn: &mut Connection,
    cipher: &StateCipher,
    scope: &Scope,
    key_id: &str,
    grant: &DecryptGrant,
) -> Result<String, KmsError> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| KmsError::Internal)?;
    let mut existing = None;
    if grant.name.is_some() {
        scoped_grants(
            &tx,
            cipher,
            scope,
            key_id,
            &grant.principal_id,
            |id, candidate| {
                if candidate == *grant {
                    existing = Some(id);
                    return true;
                }
                false
            },
        )?;
    }
    if let Some(id) = existing {
        return Ok(id);
    }
    let count: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM kms_grants WHERE account=?1 AND region=?2 AND key_id=?3",
            params![scope.account_id, scope.region, key_id],
            |row| row.get(0),
        )
        .map_err(|_| KmsError::Internal)?;
    if count >= MAX_GRANTS_PER_KEY {
        return Err(KmsError::GrantLimit);
    }
    let grant_id = Uuid::new_v4().simple().to_string();
    let bytes = serde_json::to_vec(grant).map_err(|_| KmsError::Internal)?;
    let sealed = cipher
        .seal(
            &row_context(scope, key_id, &grant_id, &grant.principal_id),
            &bytes,
        )
        .map_err(|_| KmsError::Internal)?;
    tx.execute("INSERT INTO kms_grants(account,region,key_id,grant_id,principal_id,record) VALUES (?1,?2,?3,?4,?5,?6)",
        params![scope.account_id, scope.region, key_id, grant_id, grant.principal_id, sealed],
    ).map_err(|_| KmsError::Internal)?;
    tx.commit().map_err(|_| KmsError::Internal)?;
    Ok(grant_id)
}

pub(crate) fn revoke(
    conn: &Connection,
    scope: &Scope,
    key_id: &str,
    grant_id: &str,
) -> Result<(), KmsError> {
    match conn
        .execute(
            "DELETE FROM kms_grants WHERE account=?1 AND region=?2 AND key_id=?3 AND grant_id=?4",
            params![scope.account_id, scope.region, key_id, grant_id],
        )
        .map_err(|_| KmsError::Internal)?
    {
        0 => Err(KmsError::GrantNotFound),
        _ => Ok(()),
    }
}

pub(crate) fn allows_decrypt(
    conn: &Connection,
    cipher: &StateCipher,
    scope: &Scope,
    key_id: &str,
    principal_id: &str,
    context: &BTreeMap<String, String>,
    replication_grant_id: Option<&str>,
) -> Result<bool, KmsError> {
    let mut allowed = false;
    scoped_grants(conn, cipher, scope, key_id, principal_id, |id, grant| {
        let matches_scope = match replication_grant_id {
            Some(expected) => grant.replication && id == expected,
            None => !grant.replication,
        };
        allowed = matches_scope
            && grant
                .constraint
                .as_ref()
                .is_none_or(|constraint| constraint.matches(context));
        allowed
    })?;
    Ok(allowed)
}
