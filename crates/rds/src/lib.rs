//! PostgreSQL-backed RDS Query control plane.

mod config;
pub mod runtime;
mod service;
mod version;

pub use config::{RdsConfig, RdsRuntimeConfig, ResolvedRdsConfig};
pub use service::{register, RdsClusterEndpoint, RdsHandler};
