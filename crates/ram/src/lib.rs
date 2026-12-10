//! AWS Resource Access Manager for verified organization-owned subnets and SSM parameters.
mod error;
mod model;
mod protocol;
mod service;
mod store;

use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use locallycloud_state::StateDb;
use service::RamHandler;
use std::sync::Arc;

pub fn register(registry: &Arc<ServiceRegistry>) -> Result<(), String> {
    install(
        registry,
        store::RamStore::new().map_err(|_| "RAM state initialization failed")?,
    );
    Ok(())
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<StateDb>,
) -> Result<(), String> {
    install(
        registry,
        store::RamStore::with_state(state)
            .map_err(|_| "RAM state initialization failed; verify the original state master key")?,
    );
    Ok(())
}

fn install(registry: &Arc<ServiceRegistry>, store: store::RamStore) {
    let handler = Arc::new(RamHandler::new(Arc::downgrade(registry), Arc::new(store)));
    registry.register_native_with_resource_sharing_api(
        ServiceName::new("ram"),
        ServiceMetadata::new(AwsProtocol::RestJson, None),
        handler.clone(),
        handler,
    );
}
