//! Native global Organizations membership used by verified resource sharing.
//! https://docs.aws.amazon.com/organizations/latest/APIReference/API_CreateOrganization.html
mod error;
mod model;
mod protocol;
mod service;
mod store;
#[cfg(test)]
mod tests;

use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
pub use service::OrganizationsHandler;
use std::sync::Arc;

pub fn register(registry: &Arc<ServiceRegistry>) -> Result<Arc<OrganizationsHandler>, String> {
    let store = store::Store::new().map_err(|_| "Organizations initialization failed")?;
    Ok(install(registry, store))
}

pub fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    state: Arc<locallycloud_state::StateDb>,
) -> Result<Arc<OrganizationsHandler>, String> {
    let store =
        store::Store::with_state(state).map_err(|_| "Organizations state initialization failed")?;
    Ok(install(registry, store))
}

fn install(registry: &Arc<ServiceRegistry>, store: store::Store) -> Arc<OrganizationsHandler> {
    let handler = Arc::new(OrganizationsHandler::new(registry, store));
    registry.register_native_with_organizations_api(
        ServiceName::new("organizations"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(protocol::TARGET_PREFIX)),
        handler.clone(),
        handler.clone(),
    );
    handler
}
