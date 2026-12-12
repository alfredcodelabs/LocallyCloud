//! RDS paths resolved at startup; PostgreSQL tools are checked lazily on first use.
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RdsConfig {
    #[serde(deserialize_with = "path_override")]
    pub data_dir: Option<PathBuf>,
    #[serde(deserialize_with = "path_override")]
    pub pg_bin_dir: Option<PathBuf>,
}

fn path_override<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<PathBuf>, D::Error> {
    PathBuf::deserialize(deserializer).map(Some)
}

pub struct ResolvedRdsConfig {
    pub data_dir: PathBuf,
    pub pg_bin_dir: Option<PathBuf>,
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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
