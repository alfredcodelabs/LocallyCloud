//! Local audit queue capacity, resolved during startup.
use serde::Deserialize;
use std::ffi::OsString;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudTrailConfig {
    pub queue_capacity: usize,
}

impl Default for CloudTrailConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 1024,
        }
    }
}

impl CloudTrailConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=16384).contains(&self.queue_capacity) {
            return Err("cloudtrail.queue_capacity must be between 1 and 16384".into());
        }
        Ok(())
    }

    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_CLOUDTRAIL_QUEUE_CAPACITY") {
            self.queue_capacity = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or("LOCALLYCLOUD_CLOUDTRAIL_QUEUE_CAPACITY must be an integer")?;
        }
        self.validate()?;
        Ok(self)
    }
}
