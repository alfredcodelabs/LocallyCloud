//! Shared SQLite connection settings for durable local service state.

mod cipher;
pub mod resource_lifetimes;
pub use cipher::{StateCipher, StateCipherError};

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use thiserror::Error;

const MIN_SQLITE_VERSION: i32 = 3_054_001;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("state filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("state SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("SQLite 3.54.1 or newer is required; linked version is {0}")]
    SqliteTooOld(String),
    #[error("state database path is a symlink")]
    Symlink,
    #[error("state database path has no parent directory")]
    MissingParent,
    #[error("state directory is accessible by other users: {0}")]
    InsecureDirectory(PathBuf),
    #[error("{0} must be an absolute path")]
    InvalidPath(&'static str),
    #[error("set HOME or XDG_DATA_HOME for persistent state")]
    MissingDataHome,
}

#[derive(Clone, Debug)]
pub struct StateDb {
    path: PathBuf,
}

/// Exclusive ownership of a state file or service directory.
#[derive(Debug)]
pub struct StateLease(File);

impl Drop for StateLease {
    fn drop(&mut self) {
        // A concurrent fork can retain a descriptor until exec, even with CLOEXEC.
        let _ = self.0.unlock();
    }
}

impl StateDb {
    pub fn data_dir() -> Result<PathBuf, StateError> {
        Self::data_dir_from_lookup(&|key| std::env::var_os(key))
    }

    pub fn data_dir_from_lookup(
        get: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<PathBuf, StateError> {
        let base = match get("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
            Some(value) => {
                let path = PathBuf::from(value);
                if !path.is_absolute() {
                    return Err(StateError::InvalidPath("XDG_DATA_HOME"));
                }
                path
            }
            None => {
                let home = get("HOME")
                    .filter(|value| !value.is_empty())
                    .ok_or(StateError::MissingDataHome)?;
                let home = PathBuf::from(home);
                if !home.is_absolute() {
                    return Err(StateError::InvalidPath("HOME"));
                }
                home.join(".local/share")
            }
        };
        Ok(base.join("locallycloud"))
    }

    pub fn default_path() -> Result<PathBuf, StateError> {
        Self::default_path_from_lookup(&|key| std::env::var_os(key))
    }

    pub fn default_path_from_lookup(
        get: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<PathBuf, StateError> {
        if let Some(value) = get("LOCALLYCLOUD_STATE_DB").filter(|value| !value.is_empty()) {
            let path = PathBuf::from(value);
            if !path.is_absolute() {
                return Err(StateError::InvalidPath("LOCALLYCLOUD_STATE_DB"));
            }
            return Ok(path);
        }
        Ok(Self::data_dir_from_lookup(get)?.join("state.sqlite3"))
    }

    pub fn work_dir(kind: &str) -> PathBuf {
        std::env::temp_dir().join(format!("locallycloud-{kind}-{}", unsafe {
            libc::geteuid()
        }))
    }

    pub fn private_dir(path: &Path) -> Result<(), StateError> {
        if !path.is_absolute() {
            return Err(StateError::InvalidPath("private directory"));
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(StateError::InsecureDirectory(path.to_path_buf()));
        }
        Ok(())
    }

    pub fn open(path: PathBuf) -> Result<Self, StateError> {
        if rusqlite::version_number() < MIN_SQLITE_VERSION {
            return Err(StateError::SqliteTooOld(rusqlite::version().to_owned()));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or(StateError::MissingParent)?;
        Self::private_dir(parent)?;
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return Err(StateError::Symlink);
        }
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)?;
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        let state = Self { path };
        let connection = state.connection()?;
        connection.pragma_update(None, "journal_mode", "WAL")?;
        Ok(state)
    }

    pub fn connection(&self) -> Result<Connection, StateError> {
        let connection =
            Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        connection.pragma_update(None, "synchronous", "FULL")?;
        connection.pragma_update(None, "foreign_keys", "ON")?;
        Ok(connection)
    }

    /// Hold this guard for a server or offline migration's lifetime. SQLite locks alone
    /// cannot protect independently cached service snapshots from another process.
    pub fn lock_runtime(&self) -> Result<StateLease, StateError> {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".runtime.lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.try_lock().map_err(|error| {
            std::io::Error::other(format!(
                "cannot acquire exclusive state lock; stop the other instance: {error}"
            ))
        })?;
        Ok(StateLease(file))
    }

    /// Keep the lease until every task accessing the service directory has finished.
    /// Locking the directory inode also covers aliases without a removable lockfile.
    pub fn lock_directory(path: &Path) -> Result<StateLease, StateError> {
        Self::private_dir(path)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let metadata = directory.metadata()?;
        // SAFETY: geteuid has no arguments or preconditions.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 || metadata.uid() != uid
        {
            return Err(StateError::InsecureDirectory(path.to_path_buf()));
        }
        directory.try_lock().map_err(|error| {
            std::io::Error::other(format!(
                "cannot acquire exclusive data directory lock; stop the other instance or configure a different data directory: {error}"
            ))
        })?;
        Ok(StateLease(directory))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn state_paths_resolve_from_one_explicit_lookup() {
        let lookup = |key: &str| match key {
            "LOCALLYCLOUD_STATE_DB" => Some(OsString::from("/isolated/custom.sqlite3")),
            "XDG_DATA_HOME" => Some(OsString::from("/isolated/xdg")),
            "HOME" => Some(OsString::from("/isolated/home")),
            _ => None,
        };
        assert_eq!(
            StateDb::default_path_from_lookup(&lookup).unwrap(),
            PathBuf::from("/isolated/custom.sqlite3")
        );
        assert_eq!(
            StateDb::data_dir_from_lookup(&lookup).unwrap(),
            PathBuf::from("/isolated/xdg/locallycloud")
        );
        let home_only = |key: &str| (key == "HOME").then(|| OsString::from("/isolated/home"));
        assert_eq!(
            StateDb::default_path_from_lookup(&home_only).unwrap(),
            PathBuf::from("/isolated/home/.local/share/locallycloud/state.sqlite3")
        );
        assert!(matches!(
            StateDb::default_path_from_lookup(&|_| None),
            Err(StateError::MissingDataHome)
        ));
        assert!(matches!(
            StateDb::default_path_from_lookup(
                &|key| (key == "LOCALLYCLOUD_STATE_DB").then(|| OsString::from("relative.sqlite3"))
            ),
            Err(StateError::InvalidPath("LOCALLYCLOUD_STATE_DB"))
        ));
    }

    use super::*;

    #[test]
    fn directory_lease_is_exclusive_across_aliases_and_released_on_drop() {
        let root = std::env::temp_dir().join(format!(
            "state-dir-lease-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = StateDb::lock_directory(&root).unwrap();
        // A duplicated descriptor extends the kernel lock lifetime just like a fork.
        let inherited = first.0.try_clone().unwrap();
        assert!(StateDb::lock_directory(&root).is_err());
        assert!(StateDb::lock_directory(&root.join(".")).is_err());
        let other = root.join("independent");
        let separate = StateDb::lock_directory(&other).unwrap();
        drop(first);
        let reopened = StateDb::lock_directory(&root).unwrap();
        drop(inherited);
        assert!(StateDb::lock_directory(&root).is_err());
        drop(reopened);
        drop(separate);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn directory_lease_rejects_symlinks_and_shared_permissions() {
        let root = std::env::temp_dir().join(format!(
            "state-dir-paths-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        StateDb::private_dir(&root).unwrap();
        let target = root.join("target");
        StateDb::private_dir(&target).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(StateDb::lock_directory(&link).is_err());
        fs::set_permissions(&target, Permissions::from_mode(0o755)).unwrap();
        assert!(StateDb::lock_directory(&target).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_lock_excludes_another_owner_and_releases_on_drop() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-state-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = StateDb::open(root.join("state.sqlite3")).unwrap();
        let guard = state.lock_runtime().unwrap();
        let inherited = guard.0.try_clone().unwrap();
        let other = StateDb::open(state.path().to_owned()).unwrap();
        assert!(other.lock_runtime().is_err());
        drop(guard);
        let reopened = other.lock_runtime().unwrap();
        drop(inherited);
        assert!(state.lock_runtime().is_err());
        drop(reopened);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn private_dir_rejects_public_directory_and_symlink() {
        let root =
            std::env::temp_dir().join(format!("locallycloud-private-dir-{}", std::process::id()));
        StateDb::private_dir(&root).expect("create private directory");
        let public = root.join("public");
        fs::create_dir(&public).expect("create public directory");
        fs::set_permissions(&public, Permissions::from_mode(0o755)).expect("make directory public");
        assert!(matches!(
            StateDb::private_dir(&public),
            Err(StateError::InsecureDirectory(_))
        ));
        let link = root.join("link");
        std::os::unix::fs::symlink(&public, &link).expect("create symlink");
        assert!(StateDb::private_dir(&link).is_err());
        fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn committed_state_survives_restart_with_private_permissions() {
        let root = std::env::temp_dir().join(format!(
            "locallycloud-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = root.join("state.sqlite3");
        {
            let state = StateDb::open(path.clone()).expect("state opens");
            let connection = state.connection().expect("connection opens");
            connection
                .execute_batch(
                    "CREATE TABLE checkpoint(value INTEGER); INSERT INTO checkpoint VALUES (42);",
                )
                .expect("commit");
            let mode: String = connection
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .expect("journal mode");
            assert_eq!(mode.to_ascii_lowercase(), "wal");
            let synchronous: i64 = connection
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .expect("synchronous");
            assert_eq!(synchronous, 2);
        }
        assert_eq!(
            fs::metadata(&root).expect("directory").permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).expect("database").permissions().mode() & 0o777,
            0o600
        );
        let reopened = StateDb::open(path).expect("reopen");
        let value: i64 = reopened
            .connection()
            .expect("connection")
            .query_row("SELECT value FROM checkpoint", [], |row| row.get(0))
            .expect("committed value");
        assert_eq!(value, 42);
        drop(reopened);
        fs::remove_dir_all(root).expect("cleanup");
    }
}

#[derive(Debug, thiserror::Error)]
pub enum MasterKeyError {
    #[error("LOCALLYCLOUD_KMS_MASTER_KEY is required")]
    Missing,
    #[error("LOCALLYCLOUD_KMS_MASTER_KEY must be base64 for exactly 32 bytes")]
    Invalid,
}

/// The same externally supplied master protects each service's distinct key material.
pub fn external_master_key() -> Result<zeroize::Zeroizing<Vec<u8>>, MasterKeyError> {
    use base64::Engine;
    let encoded = zeroize::Zeroizing::new(
        std::env::var("LOCALLYCLOUD_KMS_MASTER_KEY").map_err(|_| MasterKeyError::Missing)?,
    );
    let decoded = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .map_err(|_| MasterKeyError::Invalid)?,
    );
    if decoded.len() != 32 {
        return Err(MasterKeyError::Invalid);
    }
    Ok(decoded)
}
