mod config;
pub use config::SsmConfig;

mod error;
mod model;
mod protocol;
mod service;
mod store;

use std::sync::Arc;

use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};

use crate::service::SsmHandler;

/// Register the partial Parameter Store milestone as a concrete native JSON 1.1 handler.
pub fn register(registry: &Arc<ServiceRegistry>) {
    let handler = Arc::new(SsmHandler::new(Arc::downgrade(registry)));
    registry.register_native_with_parameter_inventory(
        ServiceName::new("ssm"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(protocol::TARGET_PREFIX)),
        handler.clone(),
        handler,
    );
}

/// Register Parameter Store with durable shared control-plane state.
pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
) -> Result<(), String> {
    register_with_state_and_config(registry, state, SsmConfig::default())
}

pub fn register_with_state_and_config(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    config: SsmConfig,
) -> Result<(), String> {
    register_with_public_parameters(registry, state, config, |_| None)
}

/// Register a read-only source of public String parameters alongside Parameter Store.
pub fn register_with_public_parameters(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
    config: SsmConfig,
    public_parameter: fn(&str) -> Option<&'static str>,
) -> Result<(), String> {
    config.validate()?;
    let handler = Arc::new(
        SsmHandler::with_state(Arc::downgrade(registry), state)
            .map_err(|_| "SSM state initialization failed".to_owned())?
            .with_config(config)
            .with_public_parameters(public_parameter),
    );
    registry.register_native_with_parameter_inventory(
        ServiceName::new("ssm"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(protocol::TARGET_PREFIX)),
        handler.clone(),
        handler,
    );
    Ok(())
}
