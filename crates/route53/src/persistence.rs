use super::*;
use locallycloud_state::StateDb;
use rusqlite::params;

pub(super) fn restore(database: &StateDb) -> Result<BTreeMap<String, Account>, String> {
    let connection = database.connection().map_err(|error| error.to_string())?;
    connection.execute_batch("CREATE TABLE IF NOT EXISTS route53_health_checks(account TEXT NOT NULL,id TEXT NOT NULL,payload BLOB NOT NULL,PRIMARY KEY(account,id)); CREATE TABLE IF NOT EXISTS route53_health_counters(account TEXT PRIMARY KEY,next_id TEXT NOT NULL)").map_err(|error| error.to_string())?;
    let mut accounts = BTreeMap::<String, Account>::new();
    let mut statement = connection
        .prepare("SELECT account,next_id FROM route53_health_counters ORDER BY account")
        .map_err(|error| error.to_string())?;
    let mut rows = statement.query([]).map_err(|error| error.to_string())?;
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let account: String = row.get(0).map_err(|error| error.to_string())?;
        let next: String = row.get(1).map_err(|error| error.to_string())?;
        accounts.entry(account).or_default().next_health_check =
            next.parse().map_err(|_| "Invalid Route53 health counter")?;
    }
    let mut statement = connection
        .prepare("SELECT account,id,payload FROM route53_health_checks ORDER BY account,id")
        .map_err(|error| error.to_string())?;
    let mut rows = statement.query([]).map_err(|error| error.to_string())?;
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
        let account: String = row.get(0).map_err(|error| error.to_string())?;
        let id: String = row.get(1).map_err(|error| error.to_string())?;
        let payload: Vec<u8> = row.get(2).map_err(|error| error.to_string())?;
        let check: HealthCheck =
            serde_json::from_slice(&payload).map_err(|error| error.to_string())?;
        if check.id != id
            || check.routing_control_arn.split(':').nth(4) != Some(account.as_str())
            || !accounts.contains_key(&account)
        {
            return Err("Route53 health check identity mismatch".into());
        }
        accounts
            .entry(account)
            .or_default()
            .health_checks
            .insert(id, check);
    }
    Ok(accounts)
}

pub(super) fn create(
    database: &StateDb,
    account: &str,
    next: u64,
    check: &HealthCheck,
) -> Result<(), Error> {
    let mut connection = database.connection().map_err(|_| Error::internal())?;
    let transaction = connection.transaction().map_err(|_| Error::internal())?;
    let payload = serde_json::to_vec(check).map_err(|_| Error::internal())?;
    transaction
        .execute(
            "INSERT INTO route53_health_checks(account,id,payload) VALUES(?1,?2,?3)",
            params![account, check.id, payload],
        )
        .map_err(|_| Error::internal())?;
    transaction.execute("INSERT INTO route53_health_counters(account,next_id) VALUES(?1,?2) ON CONFLICT(account) DO UPDATE SET next_id=excluded.next_id",params![account,next.to_string()]).map_err(|_| Error::internal())?;
    transaction.commit().map_err(|_| Error::internal())
}

pub(super) fn delete(database: &StateDb, account: &str, id: &str) -> Result<(), Error> {
    let connection = database.connection().map_err(|_| Error::internal())?;
    connection
        .execute(
            "DELETE FROM route53_health_checks WHERE account=?1 AND id=?2",
            params![account, id],
        )
        .map_err(|_| Error::internal())?;
    Ok(())
}

pub(super) fn update(database: &StateDb, account: &str, check: &HealthCheck) -> Result<(), Error> {
    let connection = database.connection().map_err(|_| Error::internal())?;
    let payload = serde_json::to_vec(check).map_err(|_| Error::internal())?;
    let updated = connection
        .execute(
            "UPDATE route53_health_checks SET payload=?3 WHERE account=?1 AND id=?2",
            params![account, check.id, payload],
        )
        .map_err(|_| Error::internal())?;
    if updated != 1 {
        return Err(Error::internal());
    }
    Ok(())
}
