use std::ffi::OsString;
use std::time::Duration;

const REQUEST_BYTES: usize = 4 * 1024 * 1024;
const RESPONSE_BYTES: usize = 1024 * 1024;
const FORMATTED_RECORDS_BYTES: usize = 10 * 1024 * 1024;

use crate::StartupError;

/// Identity admission policy. Only local namespacing is currently supported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMode {
    LocalIdentity,
    SecretsValidation,
}

/// Finite local safety limits. These are implementation limits, not AWS quotas.
#[derive(Debug, Clone)]
pub struct RdsDataLimits {
    pub request_bytes: usize,
    pub response_bytes: usize,
    pub formatted_records_bytes: usize,
    pub max_parameters: usize,
    pub max_batch_sets: usize,
    pub max_rows: usize,
    pub max_transactions: usize,
    pub max_field_bytes: usize,
    pub max_blocking_operations: usize,
}

impl Default for RdsDataLimits {
    fn default() -> Self {
        Self {
            request_bytes: REQUEST_BYTES,
            response_bytes: RESPONSE_BYTES,
            formatted_records_bytes: FORMATTED_RECORDS_BYTES,
            max_parameters: 1_000,
            max_batch_sets: 1_000,
            max_rows: 100_000,
            max_transactions: 16,
            max_field_bytes: 1024 * 1024,
            max_blocking_operations: 16,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RdsDataConfig {
    pub runtime: RdsDataRuntimeConfig,
    pub identity_mode: IdentityMode,
    pub limits: RdsDataLimits,
    pub transaction_idle_timeout: Duration,
    pub transaction_absolute_timeout: Duration,
}

impl Default for RdsDataConfig {
    fn default() -> Self {
        Self {
            runtime: RdsDataRuntimeConfig::default(),
            identity_mode: IdentityMode::LocalIdentity,
            limits: RdsDataLimits::default(),
            transaction_idle_timeout: Duration::from_secs(3 * 60),
            transaction_absolute_timeout: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl RdsDataConfig {
    pub(crate) fn validate(&self) -> Result<(), StartupError> {
        self.runtime
            .validate()
            .map_err(StartupError::InvalidConfig)?;
        if self.identity_mode != IdentityMode::LocalIdentity {
            return Err(StartupError::InvalidConfig(
                "SecretsValidation mode is unavailable because Core has no approved capability"
                    .into(),
            ));
        }
        let limits = &self.limits;
        if limits.request_bytes != REQUEST_BYTES
            || limits.response_bytes != RESPONSE_BYTES
            || limits.formatted_records_bytes != FORMATTED_RECORDS_BYTES
        {
            return Err(StartupError::InvalidConfig(
                "AWS-facing request and response limits are fixed".into(),
            ));
        }
        if [
            limits.max_parameters,
            limits.max_batch_sets,
            limits.max_rows,
            limits.max_transactions,
            limits.max_field_bytes,
            limits.max_blocking_operations,
        ]
        .contains(&0)
            || limits.max_parameters > 10_000
            || limits.max_batch_sets > 10_000
            || limits.max_rows > 1_000_000
            || limits.max_transactions > limits.max_blocking_operations
            || limits.max_field_bytes > 10 * 1024 * 1024
            || limits.max_blocking_operations > 256
            || self.transaction_idle_timeout.is_zero()
            || self.transaction_absolute_timeout.is_zero()
            || self.transaction_idle_timeout >= self.transaction_absolute_timeout
        {
            return Err(StartupError::InvalidConfig(
                "all local safety limits must be finite and non-zero".into(),
            ));
        }
        Ok(())
    }
}

/// Local cleanup cadence. The transaction expiration rules are checked separately.
#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RdsDataRuntimeConfig {
    pub reaper_interval_ms: u64,
}

impl Default for RdsDataRuntimeConfig {
    fn default() -> Self {
        Self {
            reaper_interval_ms: 1000,
        }
    }
}

impl RdsDataRuntimeConfig {
    fn validate(self) -> Result<(), String> {
        if !(1..=60_000).contains(&self.reaper_interval_ms) {
            return Err("rds_data.reaper_interval_ms must be between 1 and 60000".into());
        }
        Ok(())
    }

    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        if let Some(value) = get("LOCALLYCLOUD_RDS_DATA_REAPER_INTERVAL_MS") {
            self.reaper_interval_ms = value
                .to_str()
                .and_then(|v| v.parse().ok())
                .ok_or("LOCALLYCLOUD_RDS_DATA_REAPER_INTERVAL_MS must be an integer")?;
        }
        self.validate()?;
        Ok(self)
    }

    pub(crate) fn reaper_interval(self) -> Duration {
        Duration::from_millis(self.reaper_interval_ms)
    }
}
