use std::sync::Arc;

use serde_json::{json, Value};

use crate::{
    deployment::Files,
    gen3::{
        backend::DeploymentBackend,
        backend_runtime::{valid_migration_filename, BackendRuntime, MigrationProgress},
    },
    timestamp,
};

use super::{FAILED, SUCCEEDED};

const ARCHIVE_PREFIX: &str = "migrations/";

pub(super) type FilesToApply = Vec<(String, String)>;

pub(super) fn filename(path: &str) -> Option<&str> {
    let name = path.strip_prefix(ARCHIVE_PREFIX)?;
    (!name.contains('/') && name.ends_with(".sql")).then_some(name)
}

pub(super) fn split(files: Files) -> (Files, Result<FilesToApply, &'static str>) {
    // The official prebuilt uploader always uses this root path, regardless of the app setting.
    let (migrations, site): (Files, Files) = files
        .into_iter()
        .partition(|(name, _)| name.starts_with(ARCHIVE_PREFIX));
    let pending = migrations
        .into_iter()
        .filter_map(|(path, bytes)| Some((filename(&path)?.to_owned(), bytes)))
        .map(|(name, bytes)| {
            if !valid_migration_filename(&name) {
                return Err("Invalid deployment migration filename");
            }
            let sql = String::from_utf8(bytes).map_err(|_| "Deployment migration must be UTF-8")?;
            if sql.contains('\0') {
                return Err("Deployment migration contains a null byte");
            }
            Ok((name, sql))
        })
        .collect();
    (site, pending)
}

pub(super) struct Step {
    started_at: f64,
    ended_at: f64,
    pub failure: Option<String>,
    progress: MigrationProgress,
}

impl Step {
    pub(super) async fn apply(
        backend: &DeploymentBackend,
        runtime: Option<&Arc<BackendRuntime>>,
        inputs: Result<FilesToApply, &'static str>,
    ) -> Self {
        let started_at = timestamp();
        let (progress, failure) = match inputs {
            Err(reason) => (MigrationProgress::default(), Some(reason.into())),
            Ok(files) => match backend.apply_migrations(runtime, files).await {
                Ok(progress) => (progress, None),
                Err(error) => {
                    let reason = error.cause.message();
                    let message = match error.failed_file {
                        Some(name) => format!("{reason}: {name}"),
                        None => reason.to_owned(),
                    };
                    (error.progress, Some(message))
                }
            },
        };
        Self {
            started_at,
            ended_at: timestamp(),
            failure,
            progress,
        }
    }

    pub(super) fn details(&self) -> Value {
        let status = if self.failure.is_some() {
            FAILED
        } else {
            SUCCEEDED
        };
        let mut details =
            json!({"Status": status, "StartedAt": self.started_at, "EndedAt": self.ended_at});
        if self.failure.is_none() || !self.progress.applied.is_empty() {
            details["AppliedMigrationNames"] = json!(self.progress.applied);
        }
        if self.failure.is_none() || !self.progress.skipped.is_empty() {
            details["SkippedMigrationNames"] = json!(self.progress.skipped);
        }
        details
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ordered_root_migrations_and_keeps_them_out_of_hosting() {
        let files = [
            ("migrations/20261215010000_after.sql", "select 2"),
            ("migrations/20261215000000_before.sql", "select 1"),
            ("migrations/notes.txt", "docs"),
            ("migrations/nested/20261215010000_ignore.sql", "skip"),
            ("static/migrations/example.txt", "asset"),
            ("index.html", "website"),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_owned(), body.as_bytes().to_vec()))
        .collect();
        let (assets, migrations) = split(files);
        assert_eq!(
            assets.keys().map(String::as_str).collect::<Vec<_>>(),
            ["index.html", "static/migrations/example.txt"]
        );
        assert_eq!(
            migrations.unwrap(),
            [
                ("20261215000000_before.sql".into(), "select 1".into()),
                ("20261215010000_after.sql".into(), "select 2".into())
            ]
        );
    }

    #[test]
    fn invalid_sql_metadata_fails_without_publishing_archive_files() {
        for (name, contents) in [
            ("invalid.sql", b"\0".to_vec()),
            ("20261215000000_invalid.sql", b"\xff".to_vec()),
            ("20261215000000_null.sql", b"select \0".to_vec()),
        ] {
            let (assets, migrations) =
                split(Files::from([(format!("{ARCHIVE_PREFIX}{name}"), contents)]));
            assert!(assets.is_empty());
            assert!(migrations.is_err());
        }
    }

    #[test]
    fn detects_only_direct_sql_files_in_the_reserved_archive_directory() {
        assert_eq!(filename("migrations/invalid.sql"), Some("invalid.sql"));
        for path in [
            "static/migrations/example.sql",
            "migrations/nested/example.sql",
            "migrations/docs.txt",
        ] {
            assert!(filename(path).is_none());
        }
    }
}
