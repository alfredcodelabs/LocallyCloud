//! locallycloud AWS IAM and STS services.
//!
//! Implements IAM and STS as two `Native` Query-protocol services registered in the Core
//! `ServiceRegistry`. IAM and STS responses and errors are XML only (never JSON).

mod account_password_policy;
pub mod arn;
pub mod config;
pub mod enforcement;
pub mod error;
pub mod iam;
pub mod ids;
pub mod model;
mod persistence;
pub mod policy;
pub mod query;
mod resource_policy;
pub mod service;
mod service_control;
mod service_linked;
mod session_attributes;
pub mod store;
pub mod sts;
mod tag_pagination;
mod transaction;
mod workload_identity;

pub use config::{IamConfig, IamConfigError, IamCredentials};
pub use persistence::authenticate_state_key;

pub use service::{
    register, register_with_account_and_config, register_with_account_and_inputs,
    register_with_state_and_config, register_with_state_and_inputs, register_with_store_and_mode,
};
