//! SQS endpoint presentation is resolved once and injected as QueueUrlStyle.
use std::ffi::OsString;
use std::time::Duration;

use serde::Deserialize;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqsEndpointStrategy {
    #[default]
    Path,
    Aws,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqsConfig {
    pub endpoint_strategy: SqsEndpointStrategy,
    pub runtime: SqsRuntimeConfig,
}

/// Local KMS/redrive budgets; AWS deduplication and purge windows remain fixed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SqsRuntimeConfig {
    pub kms_timeout_secs: u64,
    pub move_retry_initial_ms: u64,
    pub move_retry_max_ms: u64,
}
impl Default for SqsRuntimeConfig {
    fn default() -> Self {
        Self {
            kms_timeout_secs: 2,
            move_retry_initial_ms: 100,
            move_retry_max_ms: 2000,
        }
    }
}
impl SqsRuntimeConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, maximum) in [
            ("kms_timeout_secs", self.kms_timeout_secs, 300),
            ("move_retry_initial_ms", self.move_retry_initial_ms, 60000),
            ("move_retry_max_ms", self.move_retry_max_ms, 60000),
        ] {
            if !(1..=maximum).contains(&value) {
                return Err(format!(
                    "sqs.runtime.{name} must be between 1 and {maximum}"
                ));
            }
        }
        if self.move_retry_initial_ms > self.move_retry_max_ms {
            return Err(
                "sqs.runtime.move_retry_initial_ms must not exceed move_retry_max_ms".into(),
            );
        }
        Ok(())
    }
    fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        for (name, target) in [
            (
                "LOCALLYCLOUD_SQS_KMS_TIMEOUT_SECS",
                &mut self.kms_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_SQS_MOVE_RETRY_INITIAL_MS",
                &mut self.move_retry_initial_ms,
            ),
            (
                "LOCALLYCLOUD_SQS_MOVE_RETRY_MAX_MS",
                &mut self.move_retry_max_ms,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
        }
        self.validate()?;
        Ok(self)
    }
    pub(crate) fn kms_timeout(self) -> Duration {
        Duration::from_secs(self.kms_timeout_secs)
    }
    pub(crate) fn move_retry_initial(self) -> Duration {
        Duration::from_millis(self.move_retry_initial_ms)
    }
    pub(crate) fn move_retry_max(self) -> Duration {
        Duration::from_millis(self.move_retry_max_ms)
    }
}

impl SqsConfig {
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_SQS_ENDPOINT_STRATEGY") {
            self.endpoint_strategy = match value.to_str().map(str::to_ascii_lowercase).as_deref() {
                Some("path") => SqsEndpointStrategy::Path,
                Some("aws") => SqsEndpointStrategy::Aws,
                _ => return Err("LOCALLYCLOUD_SQS_ENDPOINT_STRATEGY must be path or aws".into()),
            };
        }
        self.runtime = self.runtime.resolve_with(get)?;
        Ok(self)
    }
}

#[cfg(test)]
mod runtime_tests {
    use super::*;
    #[test]
    fn runtime_settings_validate_before_use_and_environment_overrides_file() {
        let file:SqsConfig=serde_json::from_str(r#"{"runtime":{"kms_timeout_secs":7,"move_retry_initial_ms":200,"move_retry_max_ms":500}}"#).unwrap();
        let resolved = file
            .resolve_with(&|key| (key == "LOCALLYCLOUD_SQS_KMS_TIMEOUT_SECS").then(|| "1".into()))
            .unwrap();
        assert_eq!(resolved.runtime.kms_timeout(), Duration::from_secs(1));
        assert_eq!(
            resolved.runtime.move_retry_initial(),
            Duration::from_millis(200)
        );
        assert_eq!(
            resolved.runtime.move_retry_max(),
            Duration::from_millis(500)
        );
        for text in [
            r#"{"runtime":{"kms_timeout_secs":0}}"#,
            r#"{"runtime":{"move_retry_initial_ms":501,"move_retry_max_ms":500}}"#,
            r#"{"runtime":{"move_retry_max_ms":60001}}"#,
        ] {
            assert!(serde_json::from_str::<SqsConfig>(text)
                .unwrap()
                .resolve_with(&|_| None)
                .is_err());
        }
        assert!(SqsConfig::default()
            .resolve_with(&|key| (key == "LOCALLYCLOUD_SQS_KMS_TIMEOUT_SECS").then(|| "bad".into()))
            .is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn file_default_and_environment_precedence_preserve_native_strategy() {
        let defaults: SqsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.endpoint_strategy, SqsEndpointStrategy::Path);
        let file: SqsConfig = serde_json::from_str(r#"{"endpoint_strategy":"aws"}"#).unwrap();
        assert_eq!(
            file.resolve_with(&|_| None).unwrap().endpoint_strategy,
            SqsEndpointStrategy::Aws
        );
        assert_eq!(
            file.resolve_with(
                &|key| (key == "LOCALLYCLOUD_SQS_ENDPOINT_STRATEGY").then(|| "PATH".into())
            )
            .unwrap()
            .endpoint_strategy,
            SqsEndpointStrategy::Path
        );
        assert_eq!(
            defaults
                .resolve_with(
                    &|key| (key == "LOCALLYCLOUD_SQS_ENDPOINT_STRATEGY").then(|| "AWS".into())
                )
                .unwrap()
                .endpoint_strategy,
            SqsEndpointStrategy::Aws
        );
    }

    #[test]
    fn invalid_values_do_not_fall_back_or_echo_inputs() {
        for json in [
            r#"{"endpoint_strategy":null}"#,
            r#"{"endpoint_strategy":"other"}"#,
            r#"{"typo":true}"#,
        ] {
            assert!(serde_json::from_str::<SqsConfig>(json).is_err());
        }
        for value in [
            OsString::new(),
            OsString::from("private-value"),
            OsString::from_vec(vec![0xff]),
        ] {
            let error = SqsConfig::default()
                .resolve_with(&|_| Some(value.clone()))
                .unwrap_err();
            assert!(!error.contains("private-value"));
        }
    }
}
