//! Local workload accounting. Collection never waits for storage or a network call.
mod aws_quote;
pub mod catalog;
mod report;
mod store;
mod wire;

use locallycloud_core::{
    audit::DispatchOutcome,
    metering::{AlbTraffic, BillableUnits, LambdaUsage, UsageObserver, ALB_LCU_USAGE, HOUR_MS},
    registry::ServiceRegistry,
};
use locallycloud_state::{StateCipher, StateDb};
pub use report::sum_known;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
pub use store::Store;
use store::{Batch, Dimension, Key, Usage};
use time::{Date, OffsetDateTime};
use tokio::sync::Semaphore;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const MAX_PENDING: usize = 4096;
const FLUSH_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
fn today() -> Date {
    OffsetDateTime::now_utc().date()
}

pub struct Ledger {
    store: Arc<Store>,
    pending: Mutex<Batch>,
    writer: Arc<Semaphore>,
    omitted: AtomicU64,
}
pub fn register(registry: &Arc<ServiceRegistry>, db: Arc<StateDb>) -> Result<Arc<Ledger>> {
    let ledger = Ledger::new(Store::open(db, StateCipher::from_env()?)?);
    registry
        .usage
        .set(Arc::new(Collector(ledger.clone())))
        .map_err(|_| "usage observer already installed")?;
    wire::register(registry, &ledger)?;
    Ok(ledger)
}
struct Collector(Arc<Ledger>);
impl Ledger {
    fn new(store: Store) -> Arc<Self> {
        Arc::new(Self {
            store: Arc::new(store),
            pending: Mutex::new(Batch::new()),
            writer: Arc::new(Semaphore::new(1)),
            omitted: AtomicU64::new(0),
        })
    }
    async fn blocking<T: Send + 'static>(
        &self,
        action: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || action(&store)).await?
    }
    pub async fn flush(self: &Arc<Self>) -> Result<()> {
        let permit = self.writer.clone().acquire_owned().await?;
        let batch = std::mem::take(
            &mut *self
                .pending
                .lock()
                .map_err(|_| "usage buffer unavailable")?,
        );
        if batch.is_empty() {
            return Ok(());
        }
        let ledger = self.clone();
        self.blocking(move |store| {
            let _permit = permit;
            match store.commit(&batch) {
                Ok(omitted) => {
                    ledger.omitted.fetch_add(omitted, Ordering::Relaxed);
                    Ok(())
                }
                Err(error) => {
                    ledger.omitted.fetch_add(
                        batch.values().map(|u| u.requests.max(1)).sum(),
                        Ordering::Relaxed,
                    );
                    Err(error)
                }
            }
        })
        .await
    }
}
impl Collector {
    fn push(&self, key: Key, usage: Usage) {
        let ledger = &self.0;
        let Ok(mut pending) = ledger.pending.lock() else {
            return;
        };
        if pending.len() >= MAX_PENDING && !pending.contains_key(&key) {
            ledger
                .omitted
                .fetch_add(usage.requests.max(1), Ordering::Relaxed);
            return;
        }
        let schedule = pending.is_empty();
        pending.entry(key).or_default().add(usage);
        drop(pending);
        if schedule {
            let ledger = ledger.clone();
            tokio::spawn(async move {
                tokio::time::sleep(FLUSH_DELAY).await;
                if ledger.flush().await.is_err() {
                    tracing::warn!(
                        service = "finops",
                        cause_code = "usage_write_failed",
                        "Usage batch could not be persisted"
                    );
                }
            });
        }
    }
}
fn local_source(account: &str, region: &str) -> Option<String> {
    let source = locallycloud_core::metering::usage_source()?;
    let arn = locallycloud_core::integration::arn::Arn::parse(&source).ok()?;
    let local = (arn.account_id == account && arn.region == region)
        || (arn.service == "s3" && arn.account_id.is_empty() && arn.region.is_empty());
    (local && !arn.resource.is_empty()).then_some(source)
}

impl UsageObserver for Collector {
    fn alb_traffic(&self, traffic: AlbTraffic<'_>) {
        let counters = traffic.counters;
        let Ok(hour) = i64::try_from(traffic.epoch_hour) else {
            return;
        };
        let Some(seconds) = hour.checked_mul((HOUR_MS / 1000) as i64) else {
            return;
        };
        let Ok(at) = OffsetDateTime::from_unix_timestamp(seconds) else {
            return;
        };
        self.push(
            Key {
                account: traffic.account.into(),
                region: traffic.region.into(),
                day: at.date(),
                dimension: Dimension {
                    service: "elasticloadbalancing".into(),
                    operation: ALB_LCU_USAGE.into(),
                    resource: Some(traffic.load_balancer_arn.into()),
                    source_arn: None,
                    alb_epoch_hour: Some(traffic.epoch_hour),
                },
            },
            Usage {
                requests: counters.requests,
                bytes_in: counters.received_bytes,
                billable_units: counters.received_bytes.saturating_add(counters.sent_bytes),
                measured_requests: counters.requests,
                new_connections: counters.new_connections,
                connection_ms: counters.connection_ms,
                billed_rule_evaluations: counters.billed_rule_evaluations,
                ..Usage::default()
            },
        );
    }

    fn record(
        &self,
        o: &DispatchOutcome,
        operation: &str,
        resource: Option<&str>,
        bytes_in: u64,
        billable_units: Option<BillableUnits>,
    ) {
        // Executions (including asynchronous ones) are reported by the runtime once complete.
        if matches!(o.service.as_str(), "ce" | "bcm-pricing-calculator")
            || (o.service == "lambda" && o.operation == "Invoke")
        {
            return;
        }
        let dimension = Dimension {
            service: o.service.clone(),
            source_arn: local_source(&o.account_id, &o.region),
            alb_epoch_hour: None,
            operation: operation.to_owned(),
            resource: resource
                .filter(|id| id.len() <= 512 && !id.chars().any(char::is_control))
                .map(str::to_owned),
        };
        let elapsed = o
            .completed_at
            .duration_since(o.started_at)
            .unwrap_or_default();
        self.push(
            Key {
                account: o.account_id.clone(),
                region: o.region.clone(),
                day: OffsetDateTime::from(o.started_at).date(),
                dimension,
            },
            Usage {
                requests: 1,
                bytes_in: bytes_in.min(i64::MAX as u64),
                errors: u64::from(o.http_status >= 400 || o.error_code.is_some()),
                latency_ms: elapsed.as_millis() as u64,
                memory_mb_ms: 0,
                billable_units: billable_units.map_or(0, |units| units.0),
                measured_requests: u64::from(billable_units.is_some()),
                ..Usage::default()
            },
        );
    }
    fn lambda(&self, i: LambdaUsage<'_>) {
        let dimension = Dimension {
            service: "lambda".into(),
            operation: if i.arm { "InvokeArm" } else { "Invoke" }.into(),
            resource: Some(i.function.to_owned()),
            source_arn: local_source(i.account, i.region),
            alb_epoch_hour: None,
        };
        self.push(
            Key {
                account: i.account.into(),
                region: i.region.into(),
                day: today(),
                dimension,
            },
            Usage {
                requests: 1,
                errors: u64::from(i.failed),
                latency_ms: i.billed_ms,
                memory_mb_ms: i.billed_ms.saturating_mul(u64::from(i.memory_mb)),
                ..Usage::default()
            },
        );
    }
}

#[cfg(test)]
mod tests;
