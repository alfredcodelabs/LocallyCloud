//! Per-entity encrypted state, committed before publishing the corresponding memory change.
use super::*;
use rusqlite::params;
use serde::de::DeserializeOwned;

pub(super) struct Persistence {
    db: Arc<StateDb>,
    cipher: StateCipher,
}
impl Persistence {
    pub fn new(db: Arc<StateDb>, cipher: StateCipher) -> Result<Self, WafError> {
        db.connection().map_err(|_| WafError::internal())?.execute_batch(
            "CREATE TABLE IF NOT EXISTS wafv2_entities(account TEXT NOT NULL,region TEXT NOT NULL,kind TEXT NOT NULL,id TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,region,kind,id));"
        ).map_err(|_| WafError::internal())?;
        Ok(Self { db, cipher })
    }

    pub fn save<T: Serialize>(
        &self,
        kind: &str,
        key: &(String, String, String),
        value: &T,
    ) -> Result<(), WafError> {
        let bytes = serde_json::to_vec(value).map_err(|_| WafError::internal())?;
        let payload = self
            .cipher
            .seal(&["wafv2", &key.0, &key.1, kind, &key.2], &bytes)
            .map_err(|_| WafError::internal())?;
        self.db.connection().map_err(|_| WafError::internal())?.execute(
            "INSERT INTO wafv2_entities(account,region,kind,id,payload) VALUES(?1,?2,?3,?4,?5) ON CONFLICT(account,region,kind,id) DO UPDATE SET payload=excluded.payload",
            params![key.0,key.1,kind,key.2,payload],
        ).map_err(|_| WafError::internal())?;
        Ok(())
    }

    pub fn remove(&self, kind: &str, key: &(String, String, String)) -> Result<(), WafError> {
        self.db
            .connection()
            .map_err(|_| WafError::internal())?
            .execute(
                "DELETE FROM wafv2_entities WHERE account=?1 AND region=?2 AND kind=?3 AND id=?4",
                params![key.0, key.1, kind, key.2],
            )
            .map_err(|_| WafError::internal())?;
        Ok(())
    }

    pub fn restore(&self) -> Result<State, WafError> {
        let connection = self.db.connection().map_err(|_| WafError::internal())?;
        let mut query = connection
            .prepare("SELECT account,region,kind,id,payload FROM wafv2_entities")
            .map_err(|_| WafError::internal())?;
        let mut rows = query.query([]).map_err(|_| WafError::internal())?;
        let mut state = State::default();
        while let Some(row) = rows.next().map_err(|_| WafError::internal())? {
            let account: String = row.get(0).map_err(|_| WafError::internal())?;
            let region: String = row.get(1).map_err(|_| WafError::internal())?;
            let kind: String = row.get(2).map_err(|_| WafError::internal())?;
            let id: String = row.get(3).map_err(|_| WafError::internal())?;
            let payload: Vec<u8> = row.get(4).map_err(|_| WafError::internal())?;
            let bytes = self
                .cipher
                .open(&["wafv2", &account, &region, &kind, &id], &payload)
                .map_err(|_| WafError::internal())?;
            let key = (account, region, id);
            match kind.as_str() {
                "ipset" => {
                    let set: IpSet = decode(&bytes)?;
                    if set.id != key.2 {
                        return Err(WafError::internal());
                    }
                    state.ipsets.insert(key, set);
                }
                "webacl" => {
                    let acl: WebAcl = decode(&bytes)?;
                    if acl.id != key.2 {
                        return Err(WafError::internal());
                    }
                    state.webacls.insert(key, acl);
                }
                "association" => {
                    state.associations.insert(key, decode(&bytes)?);
                }
                _ => return Err(WafError::internal()),
            }
        }
        for ((account, region, _), arn) in &state.associations {
            if !state.webacls.iter().any(|((a, r, _), acl)| {
                a == account && r == region && Scope::Regional.owns(&acl.arn) && &acl.arn == arn
            }) {
                return Err(WafError::internal());
            }
        }
        for ((account, region, _), acl) in &state.webacls {
            let scope = if Scope::CloudFront.owns(&acl.arn) {
                Scope::CloudFront
            } else {
                Scope::Regional
            };
            for rule in &acl.rules {
                if let Statement::IpSet(arn) = &rule.statement {
                    if !state.ipsets.iter().any(|((a, r, _), set)| {
                        a == account && r == region && scope.owns(&set.arn) && &set.arn == arn
                    }) {
                        return Err(WafError::internal());
                    }
                }
            }
        }
        Ok(state)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WafError> {
    serde_json::from_slice(bytes).map_err(|_| WafError::internal())
}
