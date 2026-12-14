//! locallycloud AWS S3 service.
//!
//! Implements S3 as a `Native` REST-XML service registered in the Core `ServiceRegistry`.
//! Operations are selected by HTTP method, request shape (service/bucket/object), and
//! query-string sub-resource markers — never an `X-Amz-Target` header.

pub mod addr;
pub mod config;
mod credentials;
pub use config::S3Config;
pub use credentials::S3CredentialSources;
mod bucket_keys;
mod dirty;
mod encryption;
mod endpoint;
pub mod error;
pub mod integrity;
mod lifecycle_policy;
mod mrap;
pub mod notifications;
pub mod ops;
mod persistence;
pub mod presign;
pub mod query;
mod replication;
pub mod select;
pub mod service;
pub mod store;
pub mod xml;

/// Validate the native replication configuration before provisioning.
pub fn validate_replication_configuration(body: &[u8]) -> Result<(), error::S3Error> {
    replication::Configuration::parse(body).map(|_| ())
}

pub use service::{
    register, register_with_state, register_with_state_and_endpoint,
    register_with_state_endpoint_and_config, register_with_state_endpoint_config_and_sources,
};
