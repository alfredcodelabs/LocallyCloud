//! IAM values shared with services that manage roles on a caller's behalf.

/// `MaxSessionDuration` of a role that does not set one, in seconds.
pub const DEFAULT_ROLE_MAX_SESSION_SECONDS: u32 = 3600;

/// Service principal that assumes Amazon Data Firehose delivery roles.
pub const FIREHOSE_SERVICE_PRINCIPAL: &str = "firehose.amazonaws.com";
