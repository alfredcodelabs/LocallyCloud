//! Resume cleanup from the durable lifecycle intent of a previous server.
use super::*;
use std::ops::Bound::{Excluded, Unbounded};
use std::time::Duration;
use tokio::time::{timeout_at, Instant};

const RECOVERY_BUDGET: Duration = Duration::from_secs(20);
const INSTANCE_RECOVERY_BUDGET: Duration = Duration::from_secs(8);

#[derive(Default)]
pub(super) struct InstanceRecovery {
    pub(super) pending: Mutex<BTreeMap<String, (String, String)>>,
    worker: Arc<tokio::sync::Mutex<()>>,
}

impl InstanceRecovery {
    fn is_pending(&self, id: &str) -> Result<bool, Ec2Error> {
        self.pending
            .lock()
            .map(|pending| pending.contains_key(id))
            .map_err(|_| Ec2Handler::sharing_unavailable())
    }

    pub(super) fn require_complete(&self, id: &str) -> Result<(), Ec2Error> {
        if self.is_pending(id)? {
            return Err(pending_error());
        }
        Ok(())
    }
}

fn pending_error() -> Ec2Error {
    Ec2Error::new(
        "IncorrectInstanceState",
        "Instance runtime recovery is pending; restart LocallyCloud to retry",
    )
}

impl Ec2Handler {
    /// Start one bounded pass when SQLite contains unfinished native boots.
    pub fn start_orphan_recovery(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        if self.recovery.pending.lock().ok()?.is_empty() {
            return None;
        }
        let permit = self.recovery.worker.clone().try_lock_owned().ok()?;
        let runtime = self.runtime.clone()?;
        let handler = self.clone();
        Some(tokio::spawn(async move {
            let _permit = permit;
            handler.recover_orphans(runtime.as_ref()).await;
            runtime.finish_orphan_recovery();
        }))
    }

    async fn recover_orphans(&self, runtime: &dyn InstanceRuntime) {
        let deadline = Instant::now() + RECOVERY_BUDGET;
        let mut cursor = None::<String>;
        while Instant::now() < deadline {
            let Some((id, scope)) = self.recovery.pending.lock().ok().and_then(|pending| {
                let range = cursor.as_deref().map_or(Unbounded, Excluded);
                pending
                    .range::<str, _>((range, Unbounded))
                    .next()
                    .map(|(id, scope)| (id.clone(), scope.clone()))
            }) else {
                return;
            };
            let instance_deadline = deadline.min(Instant::now() + INSTANCE_RECOVERY_BUDGET);
            if self
                .recover_instance(runtime, &scope, &id, instance_deadline)
                .await
                .is_err()
            {
                tracing::warn!(
                    service = "ec2",
                    cause_code = "orphan_recovery_pending",
                    instance_id = id,
                    "EC2 guest cleanup remains pending"
                );
            }
            cursor = Some(id);
        }
        tracing::warn!(
            service = "ec2",
            cause_code = "orphan_recovery_budget_elapsed",
            "EC2 recovery pass reached its time budget"
        );
    }

    async fn recover_instance(
        &self,
        runtime: &dyn InstanceRuntime,
        scope: &(String, String),
        id: &str,
        deadline: Instant,
    ) -> Result<(), Ec2Error> {
        if !matches!(
            timeout_at(deadline, runtime.recover_instance(id)).await,
            Ok(Ok(()))
        ) {
            return Err(pending_error());
        }
        if self.has_ecs_termination_intent(scope, id)? {
            self.mark_terminated(scope, id, None).await?;
        } else {
            self.commit_control_state(
                scope,
                id,
                InstanceState::Stopping,
                InstanceState::Stopped,
                None,
            )
            .await?;
        }
        self.recovery
            .pending
            .lock()
            .map_err(|_| Self::sharing_unavailable())?
            .remove(id);
        Ok(())
    }
}
