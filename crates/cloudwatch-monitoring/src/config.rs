//! Local worker budgets; AWS metric and alarm limits remain fixed.
use serde::Deserialize;
use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MonitoringConfig {
    pub metric_channel_capacity: u64,
    pub alarm_poll_interval_ms: u64,
    pub action_timeout_ms: u64,
}
impl Default for MonitoringConfig {
    fn default() -> Self {
        Self {
            metric_channel_capacity: 64,
            alarm_poll_interval_ms: 1000,
            action_timeout_ms: 5000,
        }
    }
}
impl MonitoringConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (name, value, maximum) in [
            (
                "metric_channel_capacity",
                self.metric_channel_capacity,
                4096,
            ),
            ("alarm_poll_interval_ms", self.alarm_poll_interval_ms, 60000),
            ("action_timeout_ms", self.action_timeout_ms, 300000),
        ] {
            if !(1..=maximum).contains(&value) {
                return Err(format!("monitoring.{name} must be between 1 and {maximum}"));
            }
        }
        Ok(())
    }
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        for (name, target) in [
            (
                "LOCALLYCLOUD_MONITORING_METRIC_CHANNEL_CAPACITY",
                &mut self.metric_channel_capacity,
            ),
            (
                "LOCALLYCLOUD_MONITORING_ALARM_POLL_INTERVAL_MS",
                &mut self.alarm_poll_interval_ms,
            ),
            (
                "LOCALLYCLOUD_MONITORING_ACTION_TIMEOUT_MS",
                &mut self.action_timeout_ms,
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
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_bounds_and_environment_precedence() {
        let invalid = MonitoringConfig {
            metric_channel_capacity: 0,
            ..Default::default()
        };
        assert!(invalid.validate().is_err());
        let selected = invalid
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_MONITORING_METRIC_CHANNEL_CAPACITY").then(|| "4096".into())
            })
            .unwrap();
        assert_eq!(selected.metric_channel_capacity, 4096);
        assert!(MonitoringConfig {
            metric_channel_capacity: 4097,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(MonitoringConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_MONITORING_METRIC_CHANNEL_CAPACITY")
                    .then(|| "invalid".into())
            )
            .is_err());
        let invalid = MonitoringConfig {
            alarm_poll_interval_ms: 0,
            ..Default::default()
        };
        assert!(invalid.validate().is_err());
        let selected = invalid
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_MONITORING_ALARM_POLL_INTERVAL_MS").then(|| "60000".into())
            })
            .unwrap();
        assert_eq!(selected.alarm_poll_interval_ms, 60000);
        assert!(MonitoringConfig {
            alarm_poll_interval_ms: 60001,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(MonitoringConfig::default()
            .resolve_with(
                &|key| (key == "LOCALLYCLOUD_MONITORING_ALARM_POLL_INTERVAL_MS")
                    .then(|| "invalid".into())
            )
            .is_err());
        let invalid = MonitoringConfig {
            action_timeout_ms: 0,
            ..Default::default()
        };
        assert!(invalid.validate().is_err());
        let selected = invalid
            .resolve_with(&|key| {
                (key == "LOCALLYCLOUD_MONITORING_ACTION_TIMEOUT_MS").then(|| "300000".into())
            })
            .unwrap();
        assert_eq!(selected.action_timeout_ms, 300000);
        assert!(MonitoringConfig {
            action_timeout_ms: 300001,
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(MonitoringConfig::default()
            .resolve_with(&|key| (key == "LOCALLYCLOUD_MONITORING_ACTION_TIMEOUT_MS")
                .then(|| "invalid".into()))
            .is_err());
    }
}
