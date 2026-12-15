//! RDS paths resolved at startup; PostgreSQL tools are checked lazily on first use.
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RdsConfig {
    #[serde(deserialize_with = "path_override")]
    pub data_dir: Option<PathBuf>,
    #[serde(deserialize_with = "path_override")]
    pub pg_bin_dir: Option<PathBuf>,
    pub runtime: RdsRuntimeConfig,
}

fn path_override<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PathBuf>, D::Error> {
    PathBuf::deserialize(deserializer).map(Some)
}

pub struct ResolvedRdsConfig {
    pub data_dir: PathBuf,
    pub pg_bin_dir: Option<PathBuf>,
    pub runtime: RdsRuntimeConfig,
}

/// Local runtime deadlines; these are emulator settings, not AWS quotas.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RdsRuntimeConfig {
    pub tool_check_timeout_secs: u64,
    pub command_timeout_secs: u64,
    pub connect_timeout_secs: u64,
    pub startup_timeout_secs: u64,
    pub shutdown_timeout_secs: u64,
    pub poll_interval_ms: u64,
}
impl Default for RdsRuntimeConfig {
    fn default() -> Self {
        Self {
            tool_check_timeout_secs: 5,
            command_timeout_secs: 60,
            connect_timeout_secs: 5,
            startup_timeout_secs: 30,
            shutdown_timeout_secs: 30,
            poll_interval_ms: 25,
        }
    }
}
impl RdsRuntimeConfig {
    fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        for (field, target, maximum) in [
            (
                "TOOL_CHECK_TIMEOUT_SECS",
                &mut self.tool_check_timeout_secs,
                300,
            ),
            ("COMMAND_TIMEOUT_SECS", &mut self.command_timeout_secs, 3600),
            ("CONNECT_TIMEOUT_SECS", &mut self.connect_timeout_secs, 300),
            ("STARTUP_TIMEOUT_SECS", &mut self.startup_timeout_secs, 3600),
            (
                "SHUTDOWN_TIMEOUT_SECS",
                &mut self.shutdown_timeout_secs,
                3600,
            ),
            ("POLL_INTERVAL_MS", &mut self.poll_interval_ms, 10000),
        ] {
            let name = format!("LOCALLYCLOUD_RDS_{field}");
            if let Some(value) = get(&name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
            if !(1..=maximum).contains(target) {
                return Err(format!(
                    "rds.runtime.{} must be between 1 and {maximum}",
                    field.to_ascii_lowercase()
                ));
            }
        }
        Ok(self)
    }
    pub(crate) fn tool_check_timeout(self) -> Duration {
        Duration::from_secs(self.tool_check_timeout_secs)
    }
    pub(crate) fn command_timeout(self) -> Duration {
        Duration::from_secs(self.command_timeout_secs)
    }
    pub(crate) fn connect_timeout(self) -> Duration {
        Duration::from_secs(self.connect_timeout_secs)
    }
    pub(crate) fn startup_timeout(self) -> Duration {
        Duration::from_secs(self.startup_timeout_secs)
    }
    pub(crate) fn shutdown_timeout(self) -> Duration {
        Duration::from_secs(self.shutdown_timeout_secs)
    }
    pub(crate) fn poll_interval(self) -> Duration {
        Duration::from_millis(self.poll_interval_ms)
    }
}

impl RdsConfig {
    pub fn resolve_with(
        self,
        get: &dyn Fn(&str) -> Option<OsString>,
        current: &Path,
    ) -> Result<ResolvedRdsConfig, String> {
        let data_dir = get("LOCALLYCLOUD_RDS_DATA_DIR")
            .map(PathBuf::from)
            .or(self.data_dir)
            .map(Ok)
            .unwrap_or_else(|| {
                if get("LOCALLYCLOUD_STATE_DB").is_some_and(|path| !path.is_empty()) {
                    return locallycloud_state::StateDb::default_path_from_lookup(get)
                        .map(|mut path| {
                            path.as_mut_os_string().push(".rds");
                            path
                        })
                        .map_err(|_| {
                            "Could not resolve RDS data directory from the state database"
                                .to_owned()
                        });
                }
                locallycloud_state::StateDb::data_dir_from_lookup(get)
                    .map(|path| path.join("rds"))
                    .map_err(|_| "Could not resolve RDS data directory".to_owned())
            })?;
        if !data_dir.is_absolute() {
            return Err("RDS data_dir must be an absolute path".into());
        }
        let pg_bin_dir = get("LOCALLYCLOUD_PG_BIN_DIR")
            .map(PathBuf::from)
            .or(self.pg_bin_dir);
        let pg_bin_dir = match pg_bin_dir {
            Some(path) if path.as_os_str().is_empty() => {
                return Err("RDS pg_bin_dir must not be empty".into());
            }
            Some(path) if path.is_relative() => Some(current.join(path)),
            path => path,
        };
        Ok(ResolvedRdsConfig {
            data_dir,
            pg_bin_dir,
            runtime: self.runtime.resolve_with(get)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_overrides_are_bounded_and_environment_wins() {
        let config: RdsConfig = serde_json::from_str(r#"{"data_dir":"/private/rds","runtime":{"command_timeout_secs":90,"poll_interval_ms":40}}"#).unwrap();
        let resolved = config
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_RDS_COMMAND_TIMEOUT_SECS").then(|| "120".into()),
                Path::new("/startup"),
            )
            .unwrap();
        assert_eq!(resolved.runtime.command_timeout_secs, 120);
        assert_eq!(resolved.runtime.poll_interval_ms, 40);
        for value in ["0", "3601", "invalid", ""] {
            assert!(RdsConfig {
                data_dir: Some("/private/rds".into()),
                ..Default::default()
            }
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_RDS_COMMAND_TIMEOUT_SECS").then(|| value.into()),
                Path::new("/startup")
            )
            .is_err());
        }
        for document in [r#"{"runtime":null}"#, r#"{"runtime":{"unknown":1}}"#] {
            assert!(serde_json::from_str::<RdsConfig>(document).is_err());
        }
    }

    #[test]
    fn environment_wins_and_resolved_paths_do_not_follow_later_input_changes() {
        let file: RdsConfig =
            serde_json::from_str(r#"{"data_dir":"/file/db","pg_bin_dir":"file/tools"}"#).unwrap();
        let inputs = std::cell::RefCell::new(std::collections::HashMap::from([
            ("LOCALLYCLOUD_RDS_DATA_DIR", "/env/db"),
            ("LOCALLYCLOUD_PG_BIN_DIR", "env/tools"),
        ]));
        let resolved = file
            .resolve_with(
                &|key| inputs.borrow().get(key).map(OsString::from),
                Path::new("/start"),
            )
            .unwrap();
        inputs
            .borrow_mut()
            .insert("LOCALLYCLOUD_PG_BIN_DIR", "/different/tools");
        assert_eq!(resolved.data_dir, PathBuf::from("/env/db"));
        assert_eq!(resolved.pg_bin_dir, Some(PathBuf::from("/start/env/tools")));
        let default = RdsConfig::default()
            .resolve_with(
                &|key| (key == "HOME").then(|| "/home/test".into()),
                Path::new("/start"),
            )
            .unwrap();
        assert_eq!(
            default.data_dir,
            PathBuf::from("/home/test/.local/share/locallycloud/rds")
        );
        assert!(default.pg_bin_dir.is_none());
    }

    #[test]
    fn state_db_selects_rds_directory_unless_explicitly_overridden() {
        let lookup = |key: &str| match key {
            "LOCALLYCLOUD_STATE_DB" => Some("/state/custom.sqlite3".into()),
            "XDG_DATA_HOME" => Some("/data".into()),
            _ => None,
        };
        let config = RdsConfig::default()
            .resolve_with(&lookup, Path::new("/start"))
            .unwrap();
        assert_eq!(config.data_dir, Path::new("/state/custom.sqlite3.rds"));
        let explicit = RdsConfig {
            data_dir: Some("/existing/rds".into()),
            ..Default::default()
        }
        .resolve_with(&lookup, Path::new("/start"))
        .unwrap();
        assert_eq!(explicit.data_dir, Path::new("/existing/rds"));
    }

    #[test]
    fn invalid_explicit_paths_do_not_fall_back() {
        for json in [
            r#"{"data_dir":null}"#,
            r#"{"pg_bin_dir":null}"#,
            r#"{"data_dir":""}"#,
            r#"{"pg_bin_dir":""}"#,
            r#"{"data_dir":"relative"}"#,
        ] {
            let parsed = serde_json::from_str::<RdsConfig>(json);
            assert!(
                parsed
                    .and_then(|config| config
                        .resolve_with(&|_| None, Path::new("/start"))
                        .map_err(serde::de::Error::custom))
                    .is_err(),
                "{json}"
            );
        }
    }
}
