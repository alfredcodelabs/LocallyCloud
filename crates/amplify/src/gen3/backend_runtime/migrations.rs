//! Invokes the official gateway's management operations inside the backend guest.

use axum::body::{to_bytes, Body};
use http::{header, Method, Request, StatusCode};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

use super::{
    Arc, BackendFailure, BackendRuntime, Duration, Semaphore, Uuid, Weak, GATEWAY_PORT, LOCAL_HOST,
};
use crate::gen3::guest_http;

const MAX_FILES: usize = 200;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_SQL_BYTES: usize = 4 * MAX_FILE_BYTES;
const MAX_RESPONSE_BYTES: usize = MAX_FILE_BYTES;
const MIGRATION_TIMEOUT: Duration = Duration::from_secs(120);
const TIMESTAMP_DIGITS: usize = 14;
const FILE_EXTENSION: &str = ".sql";
const LIST_PATH: &str = "/mgmt/migrations";
const APPLY_PATH: &str = "/mgmt/apply";

#[derive(Clone, Copy, Debug)]
pub(in crate::gen3) enum MigrationFailure {
    Backend(BackendFailure),
    InvalidInput,
    Busy,
    Timeout,
    Gateway,
    MissingApplied,
    ChecksumMismatch,
    OutOfOrder,
    Sql,
}

impl From<BackendFailure> for MigrationFailure {
    fn from(error: BackendFailure) -> Self {
        Self::Backend(error)
    }
}

impl MigrationFailure {
    pub(in crate::gen3) fn message(self) -> &'static str {
        match self {
            Self::Backend(error) => error.message(),
            Self::InvalidInput => "The backend migration files are invalid or exceed local limits",
            Self::Busy => "Another deployment is migrating this backend",
            Self::Timeout => "The backend migration gateway timed out",
            Self::Gateway => "Could not complete the request to the backend migration gateway",
            Self::MissingApplied => "A previously applied backend migration file is missing",
            Self::ChecksumMismatch => "A previously applied backend migration file has changed",
            Self::OutOfOrder => {
                "A new backend migration sorts before a previously applied migration"
            }
            Self::Sql => "The backend rejected a migration",
        }
    }
}

#[derive(Debug, Default)]
pub(in crate::gen3) struct MigrationProgress {
    pub(in crate::gen3) applied: Vec<String>,
    pub(in crate::gen3) skipped: Vec<String>,
}

#[derive(Debug)]
pub(in crate::gen3) struct MigrationError {
    pub(in crate::gen3) cause: MigrationFailure,
    pub(in crate::gen3) progress: MigrationProgress,
    pub(in crate::gen3) failed_file: Option<String>,
}

impl From<MigrationFailure> for MigrationError {
    fn from(cause: MigrationFailure) -> Self {
        Self {
            cause,
            progress: MigrationProgress::default(),
            failed_file: None,
        }
    }
}

pub(in crate::gen3) fn valid_migration_filename(name: &str) -> bool {
    let Some((timestamp, description)) = name
        .strip_suffix(FILE_EXTENSION)
        .and_then(|stem| stem.split_once('_'))
    else {
        return false;
    };
    name.len() <= MAX_FILENAME_BYTES
        && timestamp.len() == TIMESTAMP_DIGITS
        && timestamp.bytes().all(|digit| digit.is_ascii_digit())
        && !description.is_empty()
        && !description
            .chars()
            .any(|character| character.is_control() || matches!(character, '/' | '\\'))
}

#[derive(serde::Deserialize)]
struct HistoryRow {
    name: String,
    checksum: Option<String>,
}

#[derive(serde::Serialize)]
struct Apply<'a> {
    migration_id: &'a str,
    sql: &'a str,
}

impl BackendRuntime {
    pub(in crate::gen3) async fn apply_migrations(
        self: &Arc<Self>,
        id: Uuid,
        mut files: Vec<(String, String)>,
    ) -> Result<MigrationProgress, MigrationError> {
        validate(&mut files)?;
        let runtime = self.clone();
        let pending = self.admit().map_err(MigrationFailure::from)?;
        let migration = self
            .migration_gate(id)
            .map_err(MigrationFailure::from)?
            .try_acquire_owned()
            .map_err(|_| MigrationFailure::Busy)?;
        // A client disconnect cannot interrupt a file or release the branch gate.
        tokio::spawn(async move {
            let _pending = pending;
            let _migration = migration;
            let mut progress = MigrationProgress::default();
            let mut failed_file = None;
            let result = tokio::time::timeout(
                MIGRATION_TIMEOUT,
                runtime.migrate(id, files, &mut progress, &mut failed_file),
            )
            .await
            .unwrap_or(Err(MigrationFailure::Timeout));
            match result {
                Ok(()) => Ok(progress),
                Err(cause) => Err(MigrationError {
                    cause,
                    progress,
                    failed_file,
                }),
            }
        })
        .await
        .map_err(|_| MigrationError::from(MigrationFailure::Gateway))?
    }

    pub(super) fn migration_gate(&self, id: Uuid) -> Result<Arc<Semaphore>, BackendFailure> {
        let mut gates = self
            .migration_gates
            .lock()
            .map_err(|_| BackendFailure::Storage)?;
        gates.retain(|_, gate| gate.strong_count() > 0);
        if let Some(gate) = gates.get(&id).and_then(Weak::upgrade) {
            return Ok(gate);
        }
        let gate = Arc::new(Semaphore::new(1));
        gates.insert(id, Arc::downgrade(&gate));
        Ok(gate)
    }

    pub(super) fn migration_in_progress(&self, id: Uuid) -> bool {
        let Ok(gates) = self.migration_gates.lock() else {
            return true;
        };
        gates
            .get(&id)
            .and_then(Weak::upgrade)
            .is_some_and(|gate| gate.available_permits() == 0)
    }

    async fn migrate(
        self: &Arc<Self>,
        id: Uuid,
        files: Vec<(String, String)>,
        progress: &mut MigrationProgress,
        failed_file: &mut Option<String>,
    ) -> Result<(), MigrationFailure> {
        let history = self
            .management_request(id, Method::GET, LIST_PATH, Vec::new())
            .await?;
        let history = match history.status() {
            StatusCode::NOT_FOUND => Vec::new(),
            StatusCode::OK => {
                let body = to_bytes(history.into_body(), MAX_RESPONSE_BYTES)
                    .await
                    .map_err(|_| MigrationFailure::Gateway)?;
                serde_json::from_slice(&body).map_err(|_| MigrationFailure::Gateway)?
            }
            _ => return Err(MigrationFailure::Gateway),
        };
        let pending = plan(files, history, &mut progress.skipped)?;
        for (name, sql) in pending {
            *failed_file = Some(name.clone());
            let migration_id = name
                .strip_suffix(FILE_EXTENSION)
                .ok_or(MigrationFailure::InvalidInput)?;
            let body = serde_json::to_vec(&Apply {
                migration_id,
                sql: &sql,
            })
            .map_err(|_| MigrationFailure::InvalidInput)?;
            let response = self
                .management_request(id, Method::POST, APPLY_PATH, body)
                .await?;
            match response.status() {
                status if status.is_success() => {}
                StatusCode::GATEWAY_TIMEOUT | StatusCode::REQUEST_TIMEOUT => {
                    return Err(MigrationFailure::Timeout);
                }
                StatusCode::BAD_REQUEST
                | StatusCode::CONFLICT
                | StatusCode::UNPROCESSABLE_ENTITY => {
                    return Err(MigrationFailure::Sql);
                }
                _ => return Err(MigrationFailure::Gateway),
            }
            let body = to_bytes(response.into_body(), MAX_RESPONSE_BYTES)
                .await
                .map_err(|_| MigrationFailure::Gateway)?;
            serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(&body)
                .map_err(|_| MigrationFailure::Gateway)?;
            progress.applied.push(name);
            *failed_file = None;
        }
        Ok(())
    }

    async fn management_request(
        self: &Arc<Self>,
        id: Uuid,
        method: Method,
        path: &'static str,
        body: Vec<u8>,
    ) -> Result<http::Response<Body>, MigrationFailure> {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, format!("{LOCAL_HOST}:{GATEWAY_PORT}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(|_| MigrationFailure::Gateway)?;
        let socket = self.connect(id, self.admit()?).await?;
        let (reply, response) = oneshot::channel();
        tokio::spawn(guest_http::serve(async move { Ok(socket) }, request, reply));
        match response.await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(StatusCode::GATEWAY_TIMEOUT)) => Err(MigrationFailure::Timeout),
            _ => Err(MigrationFailure::Gateway),
        }
    }
}

fn validate(files: &mut [(String, String)]) -> Result<(), MigrationFailure> {
    if files.len() > MAX_FILES {
        return Err(MigrationFailure::InvalidInput);
    }
    let mut bytes = 0;
    for (name, sql) in files.iter() {
        if !valid_migration_filename(name) || sql.len() > MAX_FILE_BYTES || sql.contains('\0') {
            return Err(MigrationFailure::InvalidInput);
        }
        bytes += sql.len();
    }
    if bytes > MAX_SQL_BYTES {
        return Err(MigrationFailure::InvalidInput);
    }
    files.sort_unstable_by(|(left, _), (right, _)| left.cmp(right));
    if files
        .windows(2)
        .any(|pair| matches!(pair, [(left, _), (right, _)] if left == right))
    {
        return Err(MigrationFailure::InvalidInput);
    }
    Ok(())
}

fn plan(
    mut files: Vec<(String, String)>,
    history: Vec<HistoryRow>,
    skipped: &mut Vec<String>,
) -> Result<Vec<(String, String)>, MigrationFailure> {
    let mut latest = None;
    for row in history {
        let name = row.name + FILE_EXTENSION;
        if !valid_migration_filename(&name) {
            continue;
        }
        let index = files
            .binary_search_by(|(filename, _)| filename.cmp(&name))
            .map_err(|_| MigrationFailure::MissingApplied)?;
        let (_, sql) = files.remove(index);
        let expected = format!("{:x}", Sha256::digest(sql.as_bytes()));
        if row.checksum.as_deref() != Some(expected.as_str()) {
            return Err(MigrationFailure::ChecksumMismatch);
        }
        if latest.as_ref().is_none_or(|latest| name > *latest) {
            latest = Some(name.clone());
        }
        skipped.push(name);
    }
    skipped.sort_unstable();
    if let (Some((first, _)), Some(latest)) = (files.first(), latest) {
        if *first < latest {
            return Err(MigrationFailure::OutOfOrder);
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "20261213093000_create.sql";
    const SECOND: &str = "20261213094000_seed.sql";
    const SQL: &str = "SELECT 1;\n";

    fn file(name: &str, sql: &str) -> (String, String) {
        (name.into(), sql.into())
    }

    fn applied(name: &str) -> HistoryRow {
        HistoryRow {
            name: name.trim_end_matches(FILE_EXTENSION).into(),
            checksum: Some(format!("{:x}", Sha256::digest(SQL.as_bytes()))),
        }
    }

    #[test]
    fn validates_names_duplicates_and_order_before_planning() {
        assert!(valid_migration_filename(FIRST));
        assert!(!valid_migration_filename("20261213093000_.sql"));
        assert!(!valid_migration_filename("20261213093000_nested/name.sql"));
        assert!(!valid_migration_filename("20261213093000_nested\\name.sql"));
        let mut duplicate = [file(FIRST, SQL), file(FIRST, SQL)];
        assert!(matches!(
            validate(&mut duplicate),
            Err(MigrationFailure::InvalidInput)
        ));
        let mut files = [file(SECOND, SQL), file(FIRST, SQL)];
        validate(&mut files).unwrap();
        assert_eq!(files, [file(FIRST, SQL), file(SECOND, SQL)]);
    }

    #[test]
    fn only_plans_new_files_and_ignores_non_hosted_ledger_entries() {
        let unrelated = HistoryRow {
            name: "mig-inline-operation".into(),
            checksum: None,
        };
        let files = vec![file(FIRST, SQL), file(SECOND, SQL)];
        let mut skipped = Vec::new();
        let pending = plan(files, vec![applied(FIRST), unrelated], &mut skipped).unwrap();
        assert_eq!(pending, vec![file(SECOND, SQL)]);
        assert_eq!(skipped, vec![FIRST.to_owned()]);
    }

    #[test]
    fn refuses_to_remove_rewrite_or_reorder_committed_files() {
        assert!(matches!(
            plan(Vec::new(), vec![applied(FIRST)], &mut Vec::new()),
            Err(MigrationFailure::MissingApplied)
        ));
        assert!(matches!(
            plan(
                vec![file(FIRST, "SELECT 2;")],
                vec![applied(FIRST)],
                &mut Vec::new()
            ),
            Err(MigrationFailure::ChecksumMismatch)
        ));
        assert!(matches!(
            plan(
                vec![file(FIRST, SQL), file(SECOND, SQL)],
                vec![applied(SECOND)],
                &mut Vec::new()
            ),
            Err(MigrationFailure::OutOfOrder)
        ));
    }
}
