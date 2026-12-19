//! Typed email delivery from native services through SES's delivery provider.
//!
//! SES registers the sender; producers such as SNS hand it service-owned messages. The
//! provider (`capture` or `resend`), encryption at rest, capacity limits and retries are
//! SES's; producers only describe the message.

use async_trait::async_trait;

/// One plain-text message a native service sends from its own configured address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEmail {
    pub account_id: String,
    pub region: String,
    /// The sending service, for logs and metadata (for example `sns`).
    pub source_service: String,
    /// Mailbox, optionally with a display name: `Name <address>`.
    pub from: String,
    pub to: String,
    pub subject: String,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailError {
    /// The message itself is invalid (address, subject or size).
    InvalidMessage,
    /// The provider queue is at its configured pending-message limit.
    Capacity,
    /// The sender could not accept the message now (storage or shutdown).
    Unavailable,
}

#[async_trait]
pub trait InternalEmailSender: Send + Sync {
    /// Accept the message for delivery and return its SES message id.
    async fn send(&self, email: ServiceEmail) -> Result<String, EmailError>;
}
