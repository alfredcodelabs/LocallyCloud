//! Local operational settings. AWS quotas and defensive payload limits remain fixed.
use serde::Deserialize;
use std::ffi::OsString;

const DEFAULT_MAX_BUFFERED_RECORDS: u64 = 1_000;
// Also bounds the page requested from a single Kinesis shard.
const MAX_BUFFERED_RECORDS_LIMIT: u64 = 10_000;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirehoseConfig {
    pub metadata_jq_path: std::path::PathBuf,
    pub source_poll_interval_ms: u64,
    pub s3_dispatch_timeout_secs: u64,
    pub coalesce_delay_ms: u64,
    pub error_log_timeout_secs: u64,
    pub metadata_query_timeout_secs: u64,
    pub metadata_max_concurrency: u64,
    pub max_retry_delay_secs: u64,
    pub max_buffered_records: u64,
}

impl Default for FirehoseConfig {
    fn default() -> Self {
        Self {
            metadata_jq_path: "/usr/bin/jq".into(),
            source_poll_interval_ms: 1000,
            s3_dispatch_timeout_secs: 10,
            coalesce_delay_ms: 2000,
            error_log_timeout_secs: 2,
            metadata_query_timeout_secs: 3,
            metadata_max_concurrency: 2,
            max_retry_delay_secs: 30,
            max_buffered_records: DEFAULT_MAX_BUFFERED_RECORDS,
        }
    }
}

impl FirehoseConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, maximum) in [
            (
                "source_poll_interval_ms",
                self.source_poll_interval_ms,
                60000,
            ),
            (
                "s3_dispatch_timeout_secs",
                self.s3_dispatch_timeout_secs,
                300,
            ),
            ("coalesce_delay_ms", self.coalesce_delay_ms, 60000),
            ("error_log_timeout_secs", self.error_log_timeout_secs, 300),
            (
                "metadata_query_timeout_secs",
                self.metadata_query_timeout_secs,
                300,
            ),
            (
                "metadata_max_concurrency",
                self.metadata_max_concurrency,
                64,
            ),
            ("max_retry_delay_secs", self.max_retry_delay_secs, 3600),
            (
                "max_buffered_records",
                self.max_buffered_records,
                MAX_BUFFERED_RECORDS_LIMIT,
            ),
        ] {
            if !(1..=maximum).contains(&value) {
                return Err(format!("firehose.{name} must be between 1 and {maximum}"));
            }
        }
        if !self.metadata_jq_path.is_absolute() {
            return Err("firehose.metadata_jq_path must be absolute".into());
        }
        Ok(())
    }
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        for (name, target) in [
            (
                "LOCALLYCLOUD_FIREHOSE_SOURCE_POLL_INTERVAL_MS",
                &mut self.source_poll_interval_ms,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_S3_DISPATCH_TIMEOUT_SECS",
                &mut self.s3_dispatch_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_COALESCE_DELAY_MS",
                &mut self.coalesce_delay_ms,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_ERROR_LOG_TIMEOUT_SECS",
                &mut self.error_log_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_METADATA_QUERY_TIMEOUT_SECS",
                &mut self.metadata_query_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_METADATA_MAX_CONCURRENCY",
                &mut self.metadata_max_concurrency,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_MAX_RETRY_DELAY_SECS",
                &mut self.max_retry_delay_secs,
            ),
            (
                "LOCALLYCLOUD_FIREHOSE_MAX_BUFFERED_RECORDS",
                &mut self.max_buffered_records,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
        }
        if let Some(path) = get("LOCALLYCLOUD_FIREHOSE_METADATA_JQ_PATH") {
            self.metadata_jq_path = path.into();
        }
        self.validate()?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_bounds_and_environment_precedence() {
        let config = FirehoseConfig {
            coalesce_delay_ms: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let resolved = config
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_FIREHOSE_COALESCE_DELAY_MS").then(|| "60000".into())
            })
            .unwrap();
        assert_eq!(resolved.coalesce_delay_ms, 60000);
        assert!(FirehoseConfig {
            coalesce_delay_ms: 60001,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(FirehoseConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_FIREHOSE_COALESCE_DELAY_MS").then(|| "invalid".into())
            )
            .is_err());
        let config = FirehoseConfig {
            error_log_timeout_secs: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let resolved = config
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_FIREHOSE_ERROR_LOG_TIMEOUT_SECS").then(|| "300".into())
            })
            .unwrap();
        assert_eq!(resolved.error_log_timeout_secs, 300);
        assert!(FirehoseConfig {
            error_log_timeout_secs: 301,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(FirehoseConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_FIREHOSE_ERROR_LOG_TIMEOUT_SECS")
                    .then(|| "invalid".into())
            )
            .is_err());
        let config = FirehoseConfig {
            metadata_query_timeout_secs: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let resolved = config
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_FIREHOSE_METADATA_QUERY_TIMEOUT_SECS").then(|| "300".into())
            })
            .unwrap();
        assert_eq!(resolved.metadata_query_timeout_secs, 300);
        assert!(FirehoseConfig {
            metadata_query_timeout_secs: 301,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(FirehoseConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_FIREHOSE_METADATA_QUERY_TIMEOUT_SECS")
                    .then(|| "invalid".into())
            )
            .is_err());
        let config = FirehoseConfig {
            metadata_max_concurrency: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let resolved = config
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_FIREHOSE_METADATA_MAX_CONCURRENCY").then(|| "64".into())
            })
            .unwrap();
        assert_eq!(resolved.metadata_max_concurrency, 64);
        assert!(FirehoseConfig {
            metadata_max_concurrency: 65,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(FirehoseConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_FIREHOSE_METADATA_MAX_CONCURRENCY")
                    .then(|| "invalid".into())
            )
            .is_err());
    }
}
