//! Opt-in controls for bounded local integration fault injection; never secrets.
use serde::Deserialize;
use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InternalFaultMode {
    Unavailable,
    Delay,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KmsConfig {
    #[serde(deserialize_with = "fault_mode")]
    pub internal_fault: Option<InternalFaultMode>,
    pub internal_fault_after_calls: u64,
    pub internal_fault_delay_ms: u64,
}
fn fault_mode<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<InternalFaultMode>, D::Error> {
    InternalFaultMode::deserialize(deserializer).map(Some)
}

impl Default for KmsConfig {
    fn default() -> Self {
        Self {
            internal_fault: None,
            internal_fault_after_calls: 0,
            internal_fault_delay_ms: 5000,
        }
    }
}
impl KmsConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=300000).contains(&self.internal_fault_delay_ms) {
            return Err("kms.internal_fault_delay_ms must be between 1 and 300000".into());
        }
        Ok(())
    }
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_KMS_INTERNAL_FAULT") {
            self.internal_fault = Some(match value.to_str() {
                Some("unavailable") => InternalFaultMode::Unavailable,
                Some("delay") => InternalFaultMode::Delay,
                _ => {
                    return Err(
                        "LOCALLYCLOUD_KMS_INTERNAL_FAULT must be unavailable or delay".into(),
                    )
                }
            });
        }
        for (name, target) in [
            (
                "LOCALLYCLOUD_KMS_INTERNAL_FAULT_AFTER_CALLS",
                &mut self.internal_fault_after_calls,
            ),
            (
                "LOCALLYCLOUD_KMS_INTERNAL_FAULT_DELAY_MS",
                &mut self.internal_fault_delay_ms,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|v| v.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
        }
        self.validate()?;
        Ok(self)
    }
    pub fn validate_bind(&self, address: std::net::SocketAddr) -> Result<(), String> {
        if self.internal_fault.is_some() && !address.ip().is_loopback() {
            return Err("kms.internal_fault requires a loopback listener".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn explicit_fault_settings_are_validated_and_confined_to_loopback() {
        assert!(serde_json::from_str::<KmsConfig>(r#"{"internal_fault":null}"#).is_err());
        let config = KmsConfig {
            internal_fault: Some(InternalFaultMode::Delay),
            internal_fault_delay_ms: 0,
            ..Default::default()
        };
        assert!(config.validate().is_err());
        let config = config
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_KMS_INTERNAL_FAULT_DELAY_MS").then(|| "20".into())
            })
            .unwrap();
        assert_eq!(config.internal_fault_delay_ms, 20);
        assert!(config.validate_bind("127.0.0.1:0".parse().unwrap()).is_ok());
        assert!(config.validate_bind("[::1]:0".parse().unwrap()).is_ok());
        assert!(config.validate_bind("0.0.0.0:0".parse().unwrap()).is_err());
        assert!(KmsConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_KMS_INTERNAL_FAULT").then(|| "invalid".into())
            )
            .is_err());
        assert!(KmsConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_KMS_INTERNAL_FAULT_AFTER_CALLS")
                    .then(|| "invalid".into())
            )
            .is_err());
        assert!(KmsConfig {
            internal_fault_delay_ms: 300001,
            ..Default::default()
        }
        .validate()
        .is_err());
    }
}
