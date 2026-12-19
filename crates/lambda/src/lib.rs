//! locallycloud AWS Lambda service.
//!
//! Implements the Lambda control plane as a `Native` REST-JSON service registered in the
//! Core `ServiceRegistry`. The data plane (invocation) and the remaining control-plane
//! operations are added incrementally on top of this skeleton.

pub mod code_store;
pub mod concurrency;
pub mod config;
pub mod control_plane;
pub mod error;
pub mod esm;
mod event_invoke;
pub mod exec_env;
pub mod executor;
pub mod function_url;
pub mod image;
mod image_rootfs;
mod layer_policy;
mod logging;
mod metrics;
pub mod model;
mod persistence;
pub mod rootfs;
pub mod runtime_api;
pub mod runtime_api_server;
pub mod runtime_pack;
pub mod service;
pub mod trace_header;
mod vpc_dns;
mod xray_daemon;

pub use service::{register, register_with_execution, LambdaHandler};
