//! Operational KMS deadline, resolved once before service registration.
use serde::Deserialize;
use std::ffi::OsString;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsManagerConfig {
    pub kms_timeout_ms: u64,
}
impl Default for SecretsManagerConfig {
    fn default() -> Self {
        Self {
            kms_timeout_ms: 2000,
        }
    }
}
impl SecretsManagerConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=300000).contains(&self.kms_timeout_ms) {
            return Err("secretsmanager.kms_timeout_ms must be between 1 and 300000".into());
        }
        Ok(())
    }
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_SECRETSMANAGER_KMS_TIMEOUT_MS") {
            self.kms_timeout_ms = value
                .to_str()
                .and_then(|v| v.parse().ok())
                .ok_or("LOCALLYCLOUD_SECRETSMANAGER_KMS_TIMEOUT_MS must be an integer")?;
        }
        self.validate()?;
        Ok(self)
    }
    pub(crate) fn kms_timeout(self) -> Duration {
        Duration::from_millis(self.kms_timeout_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_bounds_and_environment_precedence() {
        let invalid = SecretsManagerConfig { kms_timeout_ms: 0 };
        assert!(invalid.validate().is_err());
        let selected = invalid
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_SECRETSMANAGER_KMS_TIMEOUT_MS").then(|| "300000".into())
            })
            .unwrap();
        assert_eq!(selected.kms_timeout_ms, 300000);
        assert!(SecretsManagerConfig {
            kms_timeout_ms: 300001,
        }
        .validate()
        .is_err());
        assert!(SecretsManagerConfig::default()
            .resolve_with(&|key| (key == "LOCALLYCLOUD_SECRETSMANAGER_KMS_TIMEOUT_MS")
                .then(|| "invalid".into()))
            .is_err());
    }
}
