//! Per-file reservations for the manual Amplify Hosting workflow.
use std::{collections::BTreeMap, num::NonZeroU16};

use http::StatusCode;
use md5::{Digest, Md5};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};

use crate::{
    archive::{self, MAX_FILES, MAX_RELEASE},
    deployment::{digest, mint_token, upload_url, Files, UploadKind},
    store::Store,
    Error, Target,
};

const MAX_FILE_NAME: usize = 255;
const MD5_HEX_LENGTH: usize = 32;

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS amplify_file_uploads (
        job_hash TEXT NOT NULL REFERENCES amplify_jobs(token_hash) ON DELETE CASCADE,
        path TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, checksum TEXT NOT NULL,
        size INTEGER NOT NULL DEFAULT 0 CHECK(size>=0), payload BLOB,
        PRIMARY KEY (job_hash,path)
    ) WITHOUT ROWID;";

pub(crate) fn file_map(value: Option<&Value>) -> Result<BTreeMap<String, String>, Error> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let files = value
        .as_object()
        .ok_or_else(|| Error::BadRequest("fileMap must be an object".into()))?;
    if files.len() > MAX_FILES {
        return Err(Error::Limit(format!(
            "fileMap has more than {MAX_FILES} entries"
        )));
    }
    files
        .iter()
        .map(|(name, value)| {
            if name.chars().count() > MAX_FILE_NAME || !archive::valid_path(name) {
                return Err(Error::BadRequest(
                    "fileMap contains an invalid file path".into(),
                ));
            }
            let checksum = value
                .as_str()
                .filter(|value| {
                    value.len() == MD5_HEX_LENGTH && value.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .ok_or_else(|| {
                    Error::BadRequest("fileMap checksums must be hexadecimal MD5 digests".into())
                })?;
            Ok((name.clone(), checksum.to_ascii_lowercase()))
        })
        .collect()
}

pub(crate) fn reserve(
    db: &Transaction<'_>,
    job_hash: &str,
    files: BTreeMap<String, String>,
    port: NonZeroU16,
) -> Result<Value, Error> {
    let mut insert = db.prepare(
        "INSERT INTO amplify_file_uploads(job_hash,path,token_hash,checksum) VALUES(?1,?2,?3,?4)",
    )?;
    let mut urls = BTreeMap::new();
    for (path, checksum) in files {
        let token = mint_token();
        insert.execute(params![job_hash, path, digest(token.as_bytes()), checksum])?;
        urls.insert(path, upload_url(port, UploadKind::File, &token));
    }
    Ok(json!(urls))
}

pub(crate) fn put(
    store: &Store,
    db: &Transaction<'_>,
    hash: &str,
    now: f64,
    status: &str,
    body: &[u8],
) -> Result<StatusCode, Error> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT f.job_hash,f.checksum FROM amplify_file_uploads f
            JOIN amplify_jobs j ON j.token_hash=f.job_hash
            WHERE f.token_hash=?1 AND f.payload IS NULL AND j.expires>?2 AND j.status=?3",
            params![hash, now, status],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((job, expected)) = row else {
        return Ok(StatusCode::FORBIDDEN);
    };
    if format!("{:x}", Md5::digest(body)) != expected {
        return Ok(StatusCode::BAD_REQUEST);
    }
    let used: i64 = db.query_row(
        "SELECT coalesce(sum(size),0) FROM amplify_file_uploads WHERE job_hash=?1",
        [&job],
        |row| row.get(0),
    )?;
    let used = usize::try_from(used).map_err(|_| Error::Internal)?;
    if body.len() > MAX_RELEASE.saturating_sub(used) {
        return Ok(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let size = i64::try_from(body.len()).map_err(|_| Error::Internal)?;
    let payload = store.seal(&["upload", hash], body)?;
    db.execute(
        "UPDATE amplify_file_uploads SET payload=?2,size=?3 WHERE token_hash=?1",
        params![hash, payload, size],
    )?;
    Ok(StatusCode::OK)
}

pub(crate) fn read(
    store: &Store,
    db: &Transaction<'_>,
    job_hash: &str,
) -> Result<Option<Files>, Error> {
    let mut statement =
        db.prepare("SELECT path,token_hash,payload FROM amplify_file_uploads WHERE job_hash=?1")?;
    let mut rows = statement.query([job_hash])?;
    let mut reserved = false;
    let mut files = Files::new();
    while let Some(row) = rows.next()? {
        reserved = true;
        if let Some(payload) = row.get::<_, Option<Vec<u8>>>(2)? {
            let token: String = row.get(1)?;
            files.insert(
                row.get(0)?,
                store.open_payload(&["upload", &token], &payload)?,
            );
        }
    }
    Ok(reserved.then_some(files))
}

pub(crate) fn uploaded_count(db: &Transaction<'_>, job_hash: &str) -> Result<usize, Error> {
    let count: i64 = db.query_row(
        "SELECT count(payload) FROM amplify_file_uploads WHERE job_hash=?1",
        [job_hash],
        |row| row.get(0),
    )?;
    usize::try_from(count).map_err(|_| Error::Internal)
}

pub(crate) fn clear(db: &Transaction<'_>, job_hash: &str) -> Result<(), Error> {
    db.execute(
        "DELETE FROM amplify_file_uploads WHERE job_hash=?1",
        [job_hash],
    )?;
    Ok(())
}

pub(crate) fn clear_expired(db: &Transaction<'_>, target: &Target, now: f64) -> Result<(), Error> {
    db.execute(
        "DELETE FROM amplify_file_uploads WHERE job_hash IN
         (SELECT token_hash FROM amplify_jobs WHERE account=?1 AND region=?2 AND app=?3 AND branch=?4 AND expires<=?5)",
        params![target.account, target.region, target.app, target.branch, now],
    )?;
    Ok(())
}
