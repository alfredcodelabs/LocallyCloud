//! Time helpers. Timestamps are ISO-8601 UTC.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const NANOSECONDS_PER_SECOND: f64 = 1_000_000_000.0;

pub fn epoch_seconds(timestamp: &str) -> Result<f64, time::error::Parse> {
    let timestamp = OffsetDateTime::parse(timestamp, &Rfc3339)?;
    Ok(timestamp.unix_timestamp_nanos() as f64 / NANOSECONDS_PER_SECOND)
}

/// Current UTC time as an ISO-8601 string.
pub fn now_iso() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".into())
}

/// Current time as Unix epoch seconds (with fractional millis), as returned by the SFn API.
pub fn now_epoch() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
