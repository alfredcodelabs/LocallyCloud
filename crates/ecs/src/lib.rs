//! ECS control plane with injectable task and container instance runtimes.
mod service;

use locallycloud_core::handler::NativeHandler;
use locallycloud_core::integration::ecs::ContainerInstanceRuntime;
use locallycloud_core::registry::{AwsProtocol, ServiceMetadata, ServiceName, ServiceRegistry};
use std::sync::Arc;

pub const TARGET_PREFIX: &str = "AmazonEC2ContainerServiceV20141113";

pub use service::{
    TaskLaunch, TaskLogConfiguration, TaskNetworkBinding, TaskNetworkInfo, TaskRuntime,
    TaskRuntimeStatus, TaskStartError,
};

pub fn register(registry: &Arc<ServiceRegistry>) {
    register_with_runtime(registry, None);
}

pub fn register_with_runtime(
    registry: &Arc<ServiceRegistry>,
    runtime: Option<Arc<dyn TaskRuntime>>,
) {
    let handler: Arc<dyn NativeHandler> = Arc::new(service::EcsHandler::with_registry(
        runtime,
        Arc::downgrade(registry),
    ));
    registry.register_native(
        ServiceName::new("ecs"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(TARGET_PREFIX)),
        handler,
    );
}

/// Restored desired services resume only after their network and ALB dependencies are ready.
pub struct RecoveryHandle {
    handler: std::sync::Weak<service::EcsHandler>,
}
impl RecoveryHandle {
    pub fn resume(&self) -> Result<(), String> {
        let handler = self.handler.upgrade().ok_or("ECS handler is unavailable")?;
        handler.start_reconciler();
        Ok(())
    }
}
/// Restore durable ECS configuration without reviving stale host tasks or sockets.
pub async fn register_with_state(
    registry: &Arc<ServiceRegistry>,
    runtime: Option<Arc<dyn TaskRuntime>>,
    state: Arc<locallycloud_state::StateDb>,
) -> Result<RecoveryHandle, Box<dyn std::error::Error + Send + Sync>> {
    register_restored(registry, runtime, state, None).await
}

pub async fn register_with_state_and_container_instances(
    registry: &Arc<ServiceRegistry>,
    runtime: Option<Arc<dyn TaskRuntime>>,
    state: Arc<locallycloud_state::StateDb>,
    container_instances: Arc<dyn ContainerInstanceRuntime>,
) -> Result<RecoveryHandle, Box<dyn std::error::Error + Send + Sync>> {
    register_restored(registry, runtime, state, Some(container_instances)).await
}

async fn register_restored(
    registry: &Arc<ServiceRegistry>,
    runtime: Option<Arc<dyn TaskRuntime>>,
    state: Arc<locallycloud_state::StateDb>,
    container_instances: Option<Arc<dyn ContainerInstanceRuntime>>,
) -> Result<RecoveryHandle, Box<dyn std::error::Error + Send + Sync>> {
    let mut handler =
        service::EcsHandler::with_state(runtime, Arc::downgrade(registry), state).await?;
    handler.container_runtime = container_instances;
    let handler = Arc::new(handler);
    let recovery = RecoveryHandle {
        handler: Arc::downgrade(&handler),
    };
    registry.register_native(
        ServiceName::new("ecs"),
        ServiceMetadata::new(AwsProtocol::Json11, Some(TARGET_PREFIX)),
        handler,
    );
    Ok(recovery)
}
