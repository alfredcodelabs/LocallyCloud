use std::num::NonZeroU16;

use base64::{engine::general_purpose::STANDARD, Engine};
use http::StatusCode;
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{Error, Store, Target, SERVICE};
use crate::deployment::{digest, gen3_upload_url, mint_token, UPLOAD_WINDOW_SECONDS};

const MAX_UPLOADS_PER_SCOPE: u32 = 32;
const SHA256_BYTES: usize = 32;

pub(super) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS amplifygen3_uploads (
    account TEXT NOT NULL, region TEXT NOT NULL, id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE, token BLOB NOT NULL, checksum TEXT NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL, size INTEGER NOT NULL DEFAULT 0,
    archive BLOB,
    PRIMARY KEY (account, region, id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS amplifygen3_upload_expiry ON amplifygen3_uploads(account, region, expires);";

pub(in crate::gen3) struct Checksum(String);

impl Checksum {
    pub(super) fn parse(value: &str) -> Result<Self, Error> {
        let valid = STANDARD
            .decode(value)
            .is_ok_and(|bytes| bytes.len() == SHA256_BYTES && STANDARD.encode(bytes) == value);
        if !valid {
            return Err(Error::validation(
                "ZipUpload.Digest must be a base64 SHA-256 digest",
            ));
        }
        Ok(Self(value.into()))
    }
}

fn context<'a>(scope: &'static str, t: &'a Target, id: &'a str) -> [&'a str; 5] {
    [SERVICE, scope, &t.account, &t.region, id]
}

fn response(id: &str, checksum: &str, port: NonZeroU16, token: &str, expires: f64) -> Value {
    json!({
        "SourceUploadId": id, "UploadExpiresAt": expires,
        "ZipUpload": {
            "Digest": checksum, "UploadUrl": gen3_upload_url(port, token), "UrlExpiresAt": expires,
        }
    })
}

pub(super) fn reserve(
    store: &Store,
    db: &Transaction<'_>,
    target: &Target,
    checksum: Checksum,
    port: NonZeroU16,
) -> Result<Value, Error> {
    let now = crate::timestamp();
    db.execute(
        "DELETE FROM amplifygen3_uploads WHERE account=?1 AND region=?2 AND expires<=?3",
        params![target.account, target.region, now],
    )?;
    let count: u32 = db.query_row(
        "SELECT count(*) FROM amplifygen3_uploads WHERE account=?1 AND region=?2",
        params![target.account, target.region],
        |row| row.get(0),
    )?;
    if count >= MAX_UPLOADS_PER_SCOPE {
        return Err(Error::Busy);
    }
    let id = uuid::Uuid::new_v4().hyphenated().to_string();
    let token = Zeroizing::new(mint_token());
    let sealed = store.seal(&context("source-token", target, &id), token.as_bytes())?;
    let expires = now + UPLOAD_WINDOW_SECONDS;
    db.execute(
        "INSERT INTO amplifygen3_uploads(account,region,id,token_hash,token,checksum,created,expires)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![target.account, target.region, id, digest(token.as_bytes()), sealed, checksum.0, now, expires],
    )?;
    Ok(response(&id, &checksum.0, port, &token, expires))
}

pub(super) fn get(
    store: &Store,
    db: &Transaction<'_>,
    target: &Target,
    id: &str,
    port: NonZeroU16,
) -> Result<Value, Error> {
    let (checksum, token, created, expires, size): (String, Vec<u8>, f64, f64, u32) = db
        .query_row(
            "SELECT checksum,token,created,expires,size FROM amplifygen3_uploads
         WHERE account=?1 AND region=?2 AND id=?3 AND expires>?4",
            params![target.account, target.region, id, crate::timestamp()],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(Error::NotFound)?;
    let token = store.open_payload(&context("source-token", target, id), &token)?;
    let token = std::str::from_utf8(&token).map_err(|_| Error::Internal)?;
    let mut result = response(id, &checksum, port, token, expires);
    result["CreatedAt"] = json!(created);
    result["SizeInBytes"] = json!(size);
    Ok(result)
}

pub(super) fn delete(db: &Transaction<'_>, target: &Target, id: &str) -> Result<Value, Error> {
    if db.execute(
        "DELETE FROM amplifygen3_uploads WHERE account=?1 AND region=?2 AND id=?3",
        params![target.account, target.region, id],
    )? == 0
    {
        return Err(Error::NotFound);
    }
    Ok(Value::Null)
}

type PendingUpload = (String, String, String, String);

fn pending(db: &Transaction<'_>, hash: &str) -> Result<Option<PendingUpload>, Error> {
    db.query_row(
        "SELECT account,region,id,checksum FROM amplifygen3_uploads
         WHERE token_hash=?1 AND expires>?2 AND archive IS NULL",
        params![hash, crate::timestamp()],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        },
    )
    .optional()
    .map_err(Error::from)
}

pub(super) fn accepts(db: &Transaction<'_>, hash: &str) -> Result<bool, Error> {
    Ok(pending(db, hash)?.is_some())
}

pub(super) fn put(
    store: &Store,
    db: &Transaction<'_>,
    hash: &str,
    bytes: &[u8],
) -> Result<StatusCode, Error> {
    let row = pending(db, hash)?;
    let Some((account, region, id, checksum)) = row else {
        return Ok(StatusCode::FORBIDDEN);
    };
    if STANDARD.encode(Sha256::digest(bytes)) != checksum {
        return Ok(StatusCode::BAD_REQUEST);
    }
    let target = Target {
        account,
        region,
        app: String::new(),
        environment: String::new(),
    };
    let sealed = store.seal(&context("source-archive", &target, &id), bytes)?;
    db.execute(
        "UPDATE amplifygen3_uploads SET archive=?1,size=?2 WHERE token_hash=?3",
        params![
            sealed,
            u32::try_from(bytes.len()).map_err(|_| Error::Internal)?,
            hash
        ],
    )?;
    Ok(StatusCode::OK)
}

pub(super) fn archive(
    store: &Store,
    db: &Transaction<'_>,
    t: &Target,
    id: &str,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let bytes: Option<Vec<u8>> = db.query_row(
        "SELECT archive FROM amplifygen3_uploads WHERE account=?1 AND region=?2 AND id=?3 AND expires>?4",
        params![t.account, t.region, id, crate::timestamp()],
        |row| row.get(0),
    ).optional()?.ok_or_else(|| Error::validation("Unknown or expired SourceUploadId"))?;
    let bytes =
        bytes.ok_or_else(|| Error::validation("SourceUploadId has no uploaded artifact"))?;
    store.open_payload(&context("source-archive", t, id), &bytes)
}

pub(super) fn is_available(db: &Transaction<'_>, t: &Target, id: &str) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM amplifygen3_uploads
         WHERE account=?1 AND region=?2 AND id=?3 AND archive IS NOT NULL AND expires>?4)",
        params![t.account, t.region, id, crate::timestamp()],
        |row| row.get(0),
    )?)
}
