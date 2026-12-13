//! Local orchestration capacity; AWS error contracts and quotas remain in the service.
use serde::Deserialize;

pub(crate) const DEFAULT_RESPONSE_ENDPOINT: &str = "http://127.0.0.1:4566";

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudFormationConfig {
    pub operation_capacity: usize,
    pub custom_resource_poll_interval_ms: u64,
}
impl Default for CloudFormationConfig {
    fn default() -> Self {
        Self {
            operation_capacity: 4,
            custom_resource_poll_interval_ms: 100,
        }
    }
}
impl CloudFormationConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=64).contains(&self.operation_capacity) {
            return Err("cloudformation.operation_capacity must be between 1 and 64".into());
        }
        const MAX_POLL_INTERVAL_MS: u64 = 1000;
        if !(1..=MAX_POLL_INTERVAL_MS).contains(&self.custom_resource_poll_interval_ms) {
            return Err(format!("cloudformation.custom_resource_poll_interval_ms must be between 1 and {MAX_POLL_INTERVAL_MS}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_and_invalid_configuration() {
        let defaults: CloudFormationConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(defaults.operation_capacity, 4);
        for json in [r#"{"operation_capacity":null}"#, r#"{"typo":2}"#] {
            assert!(serde_json::from_str::<CloudFormationConfig>(json).is_err());
        }
        for capacity in [0, 65, usize::MAX] {
            assert!(CloudFormationConfig {
                operation_capacity: capacity,
                ..Default::default()
            }
            .validate()
            .is_err());
        }
    }
}
