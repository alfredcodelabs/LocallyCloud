use super::*;
use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, OptionalExtension};

pub(super) struct Persistence {
    pub(super) database: Arc<StateDb>,
    cipher: StateCipher,
}

impl Persistence {
    pub(super) fn new(database: Arc<StateDb>, cipher: StateCipher) -> Self {
        Self { database, cipher }
    }
}

pub(super) fn restore(store: &Persistence) -> Result<BTreeMap<String, Account>, String> {
    let connection = store
        .database
        .connection()
        .map_err(|error| error.to_string())?;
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
    restore_hosted_zones(&connection, &store.cipher, &mut accounts)
        .map_err(|error| error.to_string())?;
    Ok(accounts)
}

fn restore_hosted_zones(
    connection: &rusqlite::Connection,
    cipher: &StateCipher,
    accounts: &mut BTreeMap<String, Account>,
) -> Result<(), Box<dyn std::error::Error>> {
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS route53_hosted_zone_counters(
            account TEXT PRIMARY KEY, zone_sequence TEXT NOT NULL, change_sequence TEXT NOT NULL);
         CREATE TABLE IF NOT EXISTS route53_hosted_zones(
            account TEXT NOT NULL, id TEXT NOT NULL, payload BLOB NOT NULL, tags BLOB NOT NULL,
            PRIMARY KEY(account,id));
         CREATE TABLE IF NOT EXISTS route53_record_sets(
            account TEXT NOT NULL, zone_id TEXT NOT NULL, record_key TEXT NOT NULL,
            payload BLOB NOT NULL, PRIMARY KEY(account,zone_id,record_key),
            FOREIGN KEY(account,zone_id) REFERENCES route53_hosted_zones(account,id) ON DELETE CASCADE);
         CREATE TABLE IF NOT EXISTS route53_zone_changes(
            account TEXT NOT NULL, id TEXT NOT NULL, payload BLOB NOT NULL,
            PRIMARY KEY(account,id));",
    )?;
    let mut statement = connection.prepare(
        "SELECT account,zone_sequence,change_sequence FROM route53_hosted_zone_counters",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let account = accounts.entry(row.get(0)?).or_default();
        account.next_zone = row.get::<_, String>(1)?.parse()?;
        account.next_change = row.get::<_, String>(2)?.parse()?;
    }
    let mut statement =
        connection.prepare("SELECT account,id,payload,tags FROM route53_hosted_zones")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let owner: String = row.get(0)?;
        let id: String = row.get(1)?;
        let account = accounts
            .get_mut(&owner)
            .ok_or_else(|| std::io::Error::other("Missing Route 53 hosted zone counter"))?;
        let metadata = cipher.open(
            &["route53", &owner, "zone", &id],
            &row.get::<_, Vec<u8>>(2)?,
        )?;
        let (name, caller_reference, comment) = serde_json::from_slice(&metadata)?;
        let tags = cipher.open(
            &["route53", &owner, "zone-tags", &id],
            &row.get::<_, Vec<u8>>(3)?,
        )?;
        let zone = Zone {
            id,
            name,
            caller_reference,
            comment,
            tags: serde_json::from_slice(&tags)?,
            records: BTreeMap::new(),
        };
        if account
            .caller_refs
            .insert(zone.caller_reference.clone(), zone.id.clone())
            .is_some()
        {
            return Err(
                std::io::Error::other("Duplicate Route 53 hosted zone caller reference").into(),
            );
        }
        account.zones.insert(zone.id.clone(), zone);
    }
    let mut statement =
        connection.prepare("SELECT account,zone_id,record_key,payload FROM route53_record_sets")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let owner: String = row.get(0)?;
        let id: String = row.get(1)?;
        let zone = accounts
            .get_mut(&owner)
            .and_then(|account| account.zones.get_mut(&id))
            .ok_or_else(|| std::io::Error::other("Missing Route 53 record set owner"))?;
        let identity: String = row.get(2)?;
        let key: RecordKey = serde_json::from_str(&identity)?;
        let payload = cipher.open(
            &["route53", &owner, "record-set", &id, &identity],
            &row.get::<_, Vec<u8>>(3)?,
        )?;
        let record: Record = serde_json::from_slice(&payload)?;
        if record.key != key {
            return Err(std::io::Error::other("Route 53 record set identity mismatch").into());
        }
        zone.records.insert(key, record);
    }
    Ok(())
}

pub(super) enum HostedZoneWrite<'a> {
    Create(&'a Zone),
    Delete(&'a str),
    Records {
        zone_id: &'a str,
        seen: &'a BTreeSet<RecordKey>,
        candidate: &'a BTreeMap<RecordKey, Record>,
    },
}

pub(super) fn commit_hosted_zone(
    store: &Persistence,
    account: &str,
    zone_sequence: u64,
    change: &Change,
    write: HostedZoneWrite<'_>,
) -> Result<(), Error> {
    let mut connection = store.database.connection().map_err(|_| Error::internal())?;
    let tx = connection.transaction().map_err(|_| Error::internal())?;
    match write {
        HostedZoneWrite::Create(zone) => {
            let metadata = seal(
                &store.cipher,
                &["route53", account, "zone", &zone.id],
                &(&zone.name, &zone.caller_reference, &zone.comment),
            )?;
            let tags = seal(
                &store.cipher,
                &["route53", account, "zone-tags", &zone.id],
                &zone.tags,
            )?;
            tx.execute(
                "INSERT INTO route53_hosted_zones(account,id,payload,tags) VALUES(?1,?2,?3,?4)",
                params![account, zone.id, metadata, tags],
            )
            .map_err(|_| Error::internal())?;
            for (key, record) in &zone.records {
                save_record(&tx, &store.cipher, account, &zone.id, key, Some(record))?;
            }
        }
        HostedZoneWrite::Delete(id) => {
            let deleted = tx
                .execute(
                    "DELETE FROM route53_hosted_zones WHERE account=?1 AND id=?2",
                    params![account, id],
                )
                .map_err(|_| Error::internal())?;
            if deleted != 1 {
                return Err(Error::internal());
            }
        }
        HostedZoneWrite::Records {
            zone_id,
            seen,
            candidate,
        } => {
            for key in seen {
                save_record(
                    &tx,
                    &store.cipher,
                    account,
                    zone_id,
                    key,
                    candidate.get(key),
                )?;
            }
        }
    }
    tx.execute("INSERT INTO route53_hosted_zone_counters(account,zone_sequence,change_sequence) VALUES(?1,?2,?3)
                ON CONFLICT(account) DO UPDATE SET zone_sequence=excluded.zone_sequence, change_sequence=excluded.change_sequence",
               params![account, zone_sequence.to_string(), change.sequence.to_string()]).map_err(|_| Error::internal())?;
    let payload = seal(
        &store.cipher,
        &["route53", account, "change", &change.id],
        &change.submitted_at,
    )?;
    tx.execute(
        "INSERT INTO route53_zone_changes(account,id,payload) VALUES(?1,?2,?3)",
        params![account, change.id, payload],
    )
    .map_err(|_| Error::internal())?;
    tx.commit().map_err(|_| Error::internal())
}

fn save_record(
    transaction: &rusqlite::Transaction<'_>,
    cipher: &StateCipher,
    account: &str,
    zone: &str,
    key: &RecordKey,
    record: Option<&Record>,
) -> Result<(), Error> {
    let key = serde_json::to_string(key).map_err(|_| Error::internal())?;
    if let Some(record) = record {
        let payload = seal(
            cipher,
            &["route53", account, "record-set", zone, &key],
            record,
        )?;
        transaction.execute(
            "INSERT INTO route53_record_sets(account,zone_id,record_key,payload) VALUES(?1,?2,?3,?4)
             ON CONFLICT(account,zone_id,record_key) DO UPDATE SET payload=excluded.payload",
            params![account, zone, key, payload],
        ).map_err(|_| Error::internal())?;
    } else {
        let deleted = transaction
            .execute(
                "DELETE FROM route53_record_sets WHERE account=?1 AND zone_id=?2 AND record_key=?3",
                params![account, zone, key],
            )
            .map_err(|_| Error::internal())?;
        if deleted != 1 {
            return Err(Error::internal());
        }
    }
    Ok(())
}

pub(super) fn zone_change(
    store: &Persistence,
    account: &str,
    id: &str,
) -> Result<Option<String>, Error> {
    let connection = store.database.connection().map_err(|_| Error::internal())?;
    let payload = connection
        .query_row(
            "SELECT payload FROM route53_zone_changes WHERE account=?1 AND id=?2",
            params![account, id],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map_err(|_| Error::internal())?;
    payload
        .map(|payload| {
            let decoded = store
                .cipher
                .open(&["route53", account, "change", id], &payload)
                .map_err(|_| Error::internal())?;
            serde_json::from_slice(&decoded).map_err(|_| Error::internal())
        })
        .transpose()
}

pub(super) fn update_zone_tags(
    store: &Persistence,
    account: &str,
    id: &str,
    tags: &BTreeMap<String, String>,
) -> Result<(), Error> {
    let connection = store.database.connection().map_err(|_| Error::internal())?;
    let tags = seal(&store.cipher, &["route53", account, "zone-tags", id], tags)?;
    let updated = connection
        .execute(
            "UPDATE route53_hosted_zones SET tags=?3 WHERE account=?1 AND id=?2",
            params![account, id, tags],
        )
        .map_err(|_| Error::internal())?;
    if updated != 1 {
        return Err(Error::internal());
    }
    Ok(())
}

fn seal(
    cipher: &StateCipher,
    context: &[&str],
    value: &impl serde::Serialize,
) -> Result<Vec<u8>, Error> {
    let plaintext = serde_json::to_vec(value).map_err(|_| Error::internal())?;
    cipher
        .seal(context, &plaintext)
        .map_err(|_| Error::internal())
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
