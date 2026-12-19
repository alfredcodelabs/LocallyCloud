//! Local Registry V2 upload inactivity deadline; ECR token lifetime remains an AWS rule.
use std::ffi::OsString;
use std::time::Duration;

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EcrConfig {
    pub upload_idle_timeout_secs: u64,
}
impl Default for EcrConfig {
    fn default() -> Self {
        Self {
            upload_idle_timeout_secs: 3600,
        }
    }
}
impl EcrConfig {
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_ECR_UPLOAD_IDLE_TIMEOUT_SECS") {
            self.upload_idle_timeout_secs = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("LOCALLYCLOUD_ECR_UPLOAD_IDLE_TIMEOUT_SECS must be an integer")?;
        }
        self.validate()?;
        Ok(self)
    }
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=86400).contains(&self.upload_idle_timeout_secs) {
            return Err("ecr.upload_idle_timeout_secs must be between 1 and 86400".into());
        }
        Ok(())
    }
    pub(crate) fn upload_idle_timeout(&self) -> Duration {
        Duration::from_secs(self.upload_idle_timeout_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_upload_deadlines_override_file_and_reject_invalid_values() {
        let file: EcrConfig = serde_json::from_str(r#"{"upload_idle_timeout_secs":12}"#).unwrap();
        let resolved = file.resolve_with(&|_| Some("7".into())).unwrap();
        assert_eq!(resolved.upload_idle_timeout(), Duration::from_secs(7));
        for value in ["0", "86401", "invalid", ""] {
            assert!(EcrConfig::default()
                .resolve_with(&|_| Some(value.into()))
                .is_err());
        }
        assert!(serde_json::from_str::<EcrConfig>(r#"{"upload_idle_timeout_secs":null}"#).is_err());
    }
}
