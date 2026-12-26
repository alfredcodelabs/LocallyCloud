//! On-demand activation of Lambda's data plane.
use super::*;
use crate::config::ResolvedLambdaExecutionConfig;
use crate::executor::PrivateConnectionRuntime;
use locallycloud_compute::youki::YoukiRuntime;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::{Mutex as AsyncMutex, OnceCell};

const REAP_INTERVAL: Duration = Duration::from_secs(60);
pub(super) const COMPUTE_RETRY_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Default)]
pub(super) enum Execution {
    #[default]
    Disabled,
    Ready(Arc<Executor>),
    Deferred(Arc<DeferredExecution>),
}

impl Execution {
    pub(super) fn configured(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub(super) fn unavailable(&self) -> bool {
        match self {
            Self::Disabled => true,
            Self::Ready(_) => false,
            Self::Deferred(runtime) => runtime.failed.load(Ordering::Relaxed),
        }
    }

    pub(super) fn initialized(&self) -> Option<&Arc<Executor>> {
        match self {
            Self::Disabled => None,
            Self::Ready(executor) => Some(executor),
            Self::Deferred(runtime) => runtime.running.get().map(|running| &running.executor),
        }
    }

    pub(super) async fn resolve(&self) -> Option<&Arc<Executor>> {
        match self {
            Self::Disabled => None,
            Self::Ready(executor) => Some(executor),
            Self::Deferred(runtime) => runtime.resolve().await,
        }
    }

    pub(super) fn attach_ec2(&self, ec2: Arc<Ec2Handler>) {
        match self {
            Self::Disabled => {}
            Self::Ready(executor) => executor.attach_ec2(ec2),
            Self::Deferred(runtime) => *runtime.ec2.lock().unwrap() = Some(ec2),
        }
    }

    pub(super) fn attach_private_connections(&self, connector: Arc<dyn PrivateConnectionRuntime>) {
        match self {
            Self::Disabled => {}
            Self::Ready(executor) => executor.attach_private_connections(connector),
            Self::Deferred(runtime) => {
                *runtime.private_connections.lock().unwrap() = Some(connector)
            }
        }
    }

    pub(super) async fn shutdown(&self) {
        match self {
            Self::Disabled => {}
            Self::Ready(executor) => executor.shutdown().await,
            Self::Deferred(runtime) => runtime.shutdown().await,
        }
    }
}

enum StartFailure {
    Probe,
    MissingRuntime,
    WorkDirectory,
    RuntimeApi,
}

impl StartFailure {
    fn cause_code(&self) -> &'static str {
        match self {
            Self::Probe => "compute_probe_failed",
            Self::MissingRuntime => "compute_runtime_unavailable",
            Self::WorkDirectory => "work_directory_unavailable",
            Self::RuntimeApi => "runtime_api_listener_failed",
        }
    }
}

struct Running {
    executor: Arc<Executor>,
    jobs: AsyncMutex<Option<[JoinHandle<()>; 2]>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(jobs) = self.jobs.get_mut().take() {
            for job in jobs {
                job.abort();
            }
        }
    }
}

pub(super) struct DeferredExecution {
    settings: ResolvedLambdaExecutionConfig,
    endpoint: String,
    registry: Weak<ServiceRegistry>,
    store: Arc<FunctionStore>,
    layers: Arc<LayerStore>,
    concurrency: Arc<ConcurrencyLimiter>,
    ec2: Arc<Mutex<Option<Arc<Ec2Handler>>>>,
    private_connections: Arc<Mutex<Option<Arc<dyn PrivateConnectionRuntime>>>>,
    running: OnceCell<Running>,
    lifecycle: AsyncMutex<()>,
    closed: AtomicBool,
    failed: AtomicBool,
}

impl DeferredExecution {
    pub(super) fn new(
        handler: &LambdaHandler,
        endpoint: String,
        settings: ResolvedLambdaExecutionConfig,
    ) -> Self {
        Self {
            settings,
            endpoint,
            registry: handler.registry.clone(),
            store: handler.store.clone(),
            layers: handler.layers.clone(),
            concurrency: handler.concurrency.clone(),
            ec2: Arc::default(),
            private_connections: Arc::default(),
            running: OnceCell::new(),
            lifecycle: AsyncMutex::new(()),
            closed: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        }
    }

    pub(super) async fn resume(&self) {
        match crate::executor::has_pending_recovery(&self.settings.work_dir.join("rootfs")).await {
            Ok(true) => {
                self.resolve().await;
            }
            Ok(false) => {}
            Err(_) => tracing::warn!(
                service = "lambda",
                cause_code = "rootfs_recovery_scan_failed"
            ),
        }
    }

    async fn resolve(&self) -> Option<&Arc<Executor>> {
        self.resolve_with(YoukiRuntime::discover).await
    }

    async fn resolve_with(
        &self,
        discover: impl FnOnce() -> Option<YoukiRuntime> + Send + 'static,
    ) -> Option<&Arc<Executor>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        if let Some(running) = self.running.get() {
            return Some(&running.executor);
        }
        let _lifecycle = self.lifecycle.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        match self
            .running
            .get_or_try_init(|| self.initialize(discover))
            .await
        {
            Ok(running) => {
                self.failed.store(false, Ordering::Relaxed);
                Some(&running.executor)
            }
            Err(error) => {
                if !self.failed.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        service = "lambda",
                        cause_code = error.cause_code(),
                        "Lambda executor unavailable"
                    );
                }
                None
            }
        }
    }

    async fn initialize(
        &self,
        discover: impl FnOnce() -> Option<YoukiRuntime> + Send + 'static,
    ) -> Result<Running, StartFailure> {
        let runtime = tokio::task::spawn_blocking(discover)
            .await
            .map_err(|_| StartFailure::Probe)?
            .ok_or(StartFailure::MissingRuntime)?;
        let work = self.settings.work_dir.clone();
        tokio::task::spawn_blocking(move || locallycloud_compute::private_dir::ensure(&work))
            .await
            .map_err(|_| StartFailure::WorkDirectory)?
            .map_err(|_| StartFailure::WorkDirectory)?;
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|_| StartFailure::RuntimeApi)?;
        let base = listener
            .local_addr()
            .map_err(|_| StartFailure::RuntimeApi)?
            .to_string();
        let broker = Arc::new(crate::runtime_api::InvocationBroker::new());
        broker.require_registered_environments();

        let executor = Arc::new(
            Executor::new(
                broker.clone(),
                Arc::new(crate::code_store::CodeStore::new(
                    self.settings.work_dir.join("code"),
                )),
                self.settings.work_dir.join("rootfs"),
                Arc::new(runtime),
                base,
                &self.endpoint,
                "test",
                "test",
            )
            .with_layer_store(self.layers.clone())
            .with_network(self.ec2.clone(), self.private_connections.clone())
            .with_max_warm_total(self.settings.max_warm_total)
            .with_warm_pool_limits(
                self.settings.max_warm_per_key,
                self.settings.warm_idle_timeout_secs,
            )
            .with_memory_budget(self.settings.memory_budget_mb)
            .with_service_registry(self.registry.clone())
            .with_destination_router(Arc::new(RegistryDestinationRouter::new(
                self.registry.clone(),
            )))
            .with_official_runtime_packs(self.settings.runtime_packs_dir.clone()),
        );
        executor.bind_arc();
        executor.attach_function_store(&self.store);
        executor.attach_concurrency(self.concurrency.clone());
        self.concurrency.attach_metrics(executor.metrics_recorder());

        let api = tokio::spawn(async move {
            if axum::serve(listener, crate::runtime_api_server::router(broker))
                .await
                .is_err()
            {
                tracing::warn!(service = "lambda", cause_code = "runtime_api_server_failed");
            }
        });
        let weak = Arc::downgrade(&executor);
        let reaper = tokio::spawn(async move {
            let mut interval = tokio::time::interval(REAP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(executor) = weak.upgrade() else {
                    break;
                };
                executor.reap_expired_warm().await;
            }
        });
        Ok(Running {
            executor,
            jobs: AsyncMutex::new(Some([api, reaper])),
        })
    }

    async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _lifecycle = self.lifecycle.lock().await;
        if let Some(running) = self.running.get() {
            running.executor.shutdown().await;
            let jobs = running.jobs.lock().await.take();
            if let Some(jobs) = jobs {
                for job in jobs {
                    job.abort();
                    let _ = job.await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn failed_discovery_retries_and_shares_executor_then_shuts_down() {
        let temp = tempfile::tempdir().unwrap();
        let settings = crate::config::LambdaExecutionConfig::default()
            .resolve_with(&|_| None, temp.path())
            .unwrap();
        let work = temp.path().join("lambda");
        let setup = DeferredExecution::new(
            &LambdaHandler::new(),
            "http://127.0.0.1".into(),
            ResolvedLambdaExecutionConfig {
                work_dir: work.clone(),
                runtime_packs_dir: work.join("runtime-packs"),
                ..settings
            },
        );
        setup.resume().await;
        assert!(!work.exists());
        assert!(setup.running.get().is_none());
        assert!(setup.resolve_with(|| None).await.is_none());
        assert!(setup.failed.load(Ordering::Relaxed));
        assert!(!work.exists());

        let probes = Arc::new(AtomicUsize::new(0));
        let discover = || {
            let probes = probes.clone();
            move || {
                probes.fetch_add(1, Ordering::Relaxed);
                Some(YoukiRuntime::new("/fixture/crun"))
            }
        };
        let (first, second) = tokio::join!(
            setup.resolve_with(discover()),
            setup.resolve_with(discover())
        );
        assert!(Arc::ptr_eq(first.unwrap(), second.unwrap()));
        assert_eq!(probes.load(Ordering::Relaxed), 1);
        assert!(!setup.failed.load(Ordering::Relaxed));

        setup.shutdown().await;
        assert!(setup.running.get().unwrap().jobs.lock().await.is_none());
        assert!(setup.resolve_with(discover()).await.is_none());
        assert_eq!(probes.load(Ordering::Relaxed), 1);
    }
}
