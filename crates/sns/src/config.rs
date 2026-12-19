//! Local operational settings. AWS quotas and defensive payload limits remain fixed.
use serde::Deserialize;
use std::ffi::OsString;

pub(crate) const DEFAULT_PUBLIC_ENDPOINT: &str = "http://localhost:4566";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SnsConfig {
    pub http_local_origins: Vec<String>,
    pub http_client_cache_capacity: usize,
    pub http_timeout_secs: u64,
    pub outbox_retry_initial_secs: u64,
    pub outbox_retry_max_secs: u64,
    /// Sender of `email`/`email-json` notifications; with Resend it must use a verified domain.
    pub email_sender: String,
    /// Confirm `email`/`email-json` subscriptions on creation instead of mailing a link.
    pub auto_confirm_email_subscriptions: bool,
}

/// AWS sends SNS email from this address.
pub const AWS_EMAIL_SENDER: &str = "no-reply@sns.amazonaws.com";
/// RFC 5321 path limit; a defensive ceiling for the configured sender.
const MAX_EMAIL_ADDRESS_LEN: usize = 320;

/// A bare `local@domain` address: one `@`, printable ASCII, no spaces or angle brackets.
pub(crate) fn is_email_address(value: &str) -> bool {
    value.len() <= MAX_EMAIL_ADDRESS_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b','))
        && value.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && domain.contains('.')
                && !domain.contains('@')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
}

impl Default for SnsConfig {
    fn default() -> Self {
        Self {
            http_local_origins: Vec::new(),
            http_client_cache_capacity: 16,
            http_timeout_secs: 5,
            outbox_retry_initial_secs: 1,
            outbox_retry_max_secs: 30,
            email_sender: AWS_EMAIL_SENDER.into(),
            auto_confirm_email_subscriptions: false,
        }
    }
}

impl SnsConfig {
    pub fn validate(&self) -> Result<(), String> {
        locallycloud_core::egress::validate_local_origins(&self.http_local_origins)
            .map_err(|error| format!("sns.http_local_origins: {error}"))?;
        if !(1..=256).contains(&self.http_client_cache_capacity) {
            return Err("sns.http_client_cache_capacity must be between 1 and 256".into());
        }

        for (name, value, maximum) in [
            ("http_timeout_secs", self.http_timeout_secs, 300),
            (
                "outbox_retry_initial_secs",
                self.outbox_retry_initial_secs,
                300,
            ),
            ("outbox_retry_max_secs", self.outbox_retry_max_secs, 3600),
        ] {
            if !(1..=maximum).contains(&value) {
                return Err(format!("sns.{name} must be between 1 and {maximum}"));
            }
        }
        if !is_email_address(&self.email_sender) {
            return Err("sns.email_sender must be a single email address".into());
        }
        if self.outbox_retry_initial_secs > self.outbox_retry_max_secs {
            return Err(
                "sns.outbox_retry_initial_secs must not exceed outbox_retry_max_secs".into(),
            );
        }
        Ok(())
    }
    pub fn resolve_with(mut self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, String> {
        for (name, target) in [
            (
                "LOCALLYCLOUD_SNS_HTTP_TIMEOUT_SECS",
                &mut self.http_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_SNS_OUTBOX_RETRY_INITIAL_SECS",
                &mut self.outbox_retry_initial_secs,
            ),
            (
                "LOCALLYCLOUD_SNS_OUTBOX_RETRY_MAX_SECS",
                &mut self.outbox_retry_max_secs,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| format!("{name} must be an integer"))?;
            }
        }
        if let Some(value) = get("LOCALLYCLOUD_SNS_HTTP_LOCAL_ORIGINS") {
            self.http_local_origins = value
                .to_str()
                .and_then(|value| serde_json::from_str(value).ok())
                .ok_or("LOCALLYCLOUD_SNS_HTTP_LOCAL_ORIGINS must be a JSON array of origins")?;
        }
        if let Some(value) = get("LOCALLYCLOUD_SNS_HTTP_CLIENT_CACHE_CAPACITY") {
            self.http_client_cache_capacity =
                value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or("LOCALLYCLOUD_SNS_HTTP_CLIENT_CACHE_CAPACITY must be an integer")?;
        }
        if let Some(value) = get("LOCALLYCLOUD_SNS_EMAIL_SENDER") {
            self.email_sender = value
                .into_string()
                .map_err(|_| "LOCALLYCLOUD_SNS_EMAIL_SENDER must be UTF-8")?;
        }
        if let Some(value) = get("LOCALLYCLOUD_SNS_AUTO_CONFIRM_EMAIL_SUBSCRIPTIONS") {
            self.auto_confirm_email_subscriptions =
                match value.to_str() {
                    Some("true") => true,
                    Some("false") => false,
                    _ => return Err(
                        "LOCALLYCLOUD_SNS_AUTO_CONFIRM_EMAIL_SUBSCRIPTIONS must be true or false"
                            .into(),
                    ),
                };
        }
        self.validate()?;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_settings_default_to_aws_and_resolve_from_environment() {
        let defaults = SnsConfig::default().resolve_with(&|_| None).unwrap();
        assert_eq!(defaults.email_sender, AWS_EMAIL_SENDER);
        assert!(!defaults.auto_confirm_email_subscriptions);
        let lookup = |name: &str| match name {
            "LOCALLYCLOUD_SNS_EMAIL_SENDER" => Some("alerts@example.test".into()),
            "LOCALLYCLOUD_SNS_AUTO_CONFIRM_EMAIL_SUBSCRIPTIONS" => Some("true".into()),
            _ => None,
        };
        let resolved = SnsConfig::default().resolve_with(&lookup).unwrap();
        assert_eq!(resolved.email_sender, "alerts@example.test");
        assert!(resolved.auto_confirm_email_subscriptions);
        for (name, value) in [
            ("LOCALLYCLOUD_SNS_EMAIL_SENDER", "Ops <ops@example.test>"),
            ("LOCALLYCLOUD_SNS_EMAIL_SENDER", "no-domain"),
            ("LOCALLYCLOUD_SNS_AUTO_CONFIRM_EMAIL_SUBSCRIPTIONS", "yes"),
        ] {
            let error = SnsConfig::default()
                .resolve_with(&|key| (key == name).then(|| value.into()))
                .unwrap_err();
            assert!(!error.contains(value), "{error}");
        }
    }
}
