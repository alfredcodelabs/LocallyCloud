use super::*;
use locallycloud_state::StateDb;
use rusqlite::params;

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum Entry {
    Cluster(Cluster),
    Panel(Panel),
    Control(Control),
    Rule(Rule),
}
impl Entry {
    fn identity(&self) -> (&str, &str) {
        match self {
            Self::Cluster(value) => (&value.arn, &value.account),
            Self::Panel(value) => (&value.arn, &value.account),
            Self::Control(value) => (&value.arn, &value.account),
            Self::Rule(value) => (&value.arn, &value.account),
        }
    }
    pub(super) fn publish(self, state: &mut State) {
        match self {
            Self::Cluster(value) => {
                state.clusters.insert(value.arn.clone(), value);
            }
            Self::Panel(value) => {
                state.panels.insert(value.arn.clone(), value);
            }
            Self::Control(value) => {
                state.controls.insert(value.arn.clone(), value);
            }
            Self::Rule(value) => {
                state.rules.insert(value.arn.clone(), value);
            }
        }
    }
}

pub(super) fn restore(database: &StateDb) -> Result<State, String> {
    let connection = database.connection().map_err(|error| error.to_string())?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS arc_resources(arn TEXT PRIMARY KEY, payload BLOB NOT NULL)",
        )
        .map_err(|error| error.to_string())?;
    let mut statement = connection
        .prepare("SELECT arn,payload FROM arc_resources ORDER BY arn")
        .map_err(|error| error.to_string())?;
    let mut rows = statement.query([]).map_err(|error| error.to_string())?;
    let mut state = State::default();
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let arn: String = row.get(0).map_err(|error| error.to_string())?;
        let payload: Vec<u8> = row.get(1).map_err(|error| error.to_string())?;
        let entry: Entry = serde_json::from_slice(&payload).map_err(|error| error.to_string())?;
        let (identity, account) = entry.identity();
        if identity != arn || arn.split(':').nth(4) != Some(account) {
            return Err("ARC stored resource identity mismatch".into());
        }
        entry.publish(&mut state);
    }
    Ok(state)
}

pub(super) fn save(database: &StateDb, entries: &[Entry]) -> Result<(), Error> {
    let mut connection = database.connection().map_err(|_| Error::internal())?;
    let transaction = connection.transaction().map_err(|_| Error::internal())?;
    for entry in entries {
        let payload = serde_json::to_vec(entry).map_err(|_| Error::internal())?;
        transaction.execute("INSERT INTO arc_resources(arn,payload) VALUES(?1,?2) ON CONFLICT(arn) DO UPDATE SET payload=excluded.payload", params![entry.identity().0, payload]).map_err(|_| Error::internal())?;
    }
    transaction.commit().map_err(|_| Error::internal())
}
