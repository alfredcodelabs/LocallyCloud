//! locallycloud AWS DynamoDB service.
//!
//! Implements DynamoDB as a `Native` JSON 1.0 service registered in the Core
//! `ServiceRegistry`. Operations are selected from the `X-Amz-Target` header.

mod capacity;
pub mod config;
pub use config::{DynamoDbConfig, DynamoDbEngineChoice};
pub mod encryption;
mod engine;
pub mod error;
pub mod expression;
pub mod global_tables;
mod leading_keys;
pub mod migration;
mod native_encryption;
pub mod ops;
pub mod partiql;
mod recovery;
pub(crate) mod resource_policy;
pub mod service;
pub mod store;
pub mod streams;
pub mod value;

pub use engine::{register_with_engine, DynamoEngine};
pub use service::{
    register, register_with_config, register_with_state, register_with_state_and_config,
};
