use super::*;
use crate::lifecycle_policy::Rules;
use std::ops::Bound::{Excluded, Unbounded};
use std::sync::OnceLock;
use time::OffsetDateTime;
use tokio::sync::Notify;
use tokio::task::JoinHandle;

// Yield between bounded pages so a large bucket does not monopolize the shared writer.
const LIFECYCLE_PAGE_SIZE: usize = 128;
const LIFECYCLE_CONTENTION_RETRY: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(super) struct Worker {
    owner: OnceLock<Weak<S3Handler>>,
    wake: Arc<Notify>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Worker {
    pub(super) fn attach(&self, owner: &Arc<S3Handler>) {
        if self.owner.set(Arc::downgrade(owner)).is_ok()
            && owner.store.bucket_names().iter().any(|(account, name)| {
                owner.store.get(account, name).is_some_and(|bucket| {
                    bucket
                        .try_read()
                        .is_ok_and(|state| state.lifecycle.is_some())
                })
            })
        {
            self.changed();
        }
    }

    pub(super) fn changed(&self) {
        let Some(owner) = self.owner.get() else {
            return;
        };
        let Ok(mut task) = self.task.lock() else {
            return;
        };
        if task.as_ref().is_none_or(JoinHandle::is_finished) {
            let owner = owner.clone();
            let wake = self.wake.clone();
            *task = Some(tokio::spawn(run(owner, wake)));
        } else {
            self.wake.notify_one();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Ok(task) = self.task.get_mut() {
            if let Some(task) = task.take() {
                task.abort();
            }
        }
    }
}

async fn run(owner: Weak<S3Handler>, wake: Arc<Notify>) {
    loop {
        let Some(handler) = owner.upgrade() else {
            return;
        };
        let result = handler.apply_lifecycle().await;
        drop(handler);
        if result.is_err() {
            log_service_error(
                "s3",
                Some("Lifecycle"),
                "s3-lifecycle",
                "lifecycle_checkpoint_failed",
                500,
            );
        }
        let delay = match result {
            Ok(true) => Some(until_next_day(OffsetDateTime::now_utc())),
            Ok(false) => None,
            Err(_) => Some(until_next_day(OffsetDateTime::now_utc())),
        };
        if let Some(delay) = delay {
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        } else {
            wake.notified().await;
        }
    }
}

fn until_next_day(now: OffsetDateTime) -> Duration {
    let midnight = now.date().with_time(time::Time::MIDNIGHT).assume_utc();
    (midnight + time::Duration::days(1) - now)
        .try_into()
        .unwrap_or_default()
}

#[derive(Default)]
struct Cursor {
    object: Option<String>,
    upload: Option<String>,
    objects_done: bool,
    uploads_done: bool,
}

enum Page {
    Done,
    Active,
    More,
    Busy,
}

impl S3Handler {
    pub(super) async fn apply_lifecycle(&self) -> Result<bool, S3Error> {
        let mut active = false;
        let now = OffsetDateTime::now_utc();
        for (account, name) in self.store.bucket_names() {
            let (Some(bucket), Some(gate)) = (
                self.store.get(&account, &name),
                self.store.transaction_gate(&account, &name),
            ) else {
                continue;
            };
            let configuration = {
                let _gate = gate.read().await;
                bucket
                    .try_read()
                    .ok()
                    .and_then(|state| state.lifecycle.clone())
            };
            let Some(configuration) = configuration else {
                continue;
            };
            let rules = match Rules::parse(&configuration) {
                Ok(rules) => rules,
                Err(_) => {
                    log_service_error(
                        "s3",
                        Some("Lifecycle"),
                        "s3-lifecycle",
                        "stored_lifecycle_configuration_invalid",
                        500,
                    );
                    continue;
                }
            };
            if rules.is_empty() {
                continue;
            }
            let mut cursor = Cursor::default();
            loop {
                match self
                    .lifecycle_page(&account, &name, &configuration, &rules, &mut cursor, now)
                    .await?
                {
                    Page::Done => break,
                    Page::Active => {
                        active = true;
                        break;
                    }
                    Page::More => tokio::task::yield_now().await,
                    Page::Busy => tokio::time::sleep(LIFECYCLE_CONTENTION_RETRY).await,
                }
            }
        }
        Ok(active)
    }

    async fn lifecycle_page(
        &self,
        account: &str,
        name: &str,
        configuration: &str,
        rules: &Rules,
        cursor: &mut Cursor,
        now: OffsetDateTime,
    ) -> Result<Page, S3Error> {
        let _writer = self.mutation_lock.lock().await;
        let Ok(_namespace) = self.namespace_gate.try_read() else {
            return Ok(Page::Busy);
        };
        if self.poisoned.load(Ordering::Acquire) {
            return Err(S3Error::InternalError);
        }
        let (Some(bucket), Some(gate)) = (
            self.store.get(account, name),
            self.store.transaction_gate(account, name),
        ) else {
            return Ok(Page::Done);
        };
        let Ok(_gate) = gate.try_write() else {
            return Ok(Page::Busy);
        };
        let Ok(mut bucket) = bucket.try_write() else {
            return Ok(Page::Busy);
        };
        if bucket.lifecycle.as_deref() != Some(configuration) {
            return Ok(Page::Done);
        }
        let mut changed = false;
        if !cursor.objects_done {
            let mut keys = page_keys(&bucket.versions, cursor.object.as_deref());
            keys.extend(page_keys(&bucket.objects, cursor.object.as_deref()));
            keys.sort_unstable();
            keys.dedup();
            keys.truncate(LIFECYCLE_PAGE_SIZE);
            cursor.objects_done = keys.len() < LIFECYCLE_PAGE_SIZE;
            for key in &keys {
                changed |= rules.apply_object(&self.store, &mut bucket, key, now);
            }
            if let Some(last) = keys.into_iter().last() {
                cursor.object = Some(last);
            }
        }
        if cursor.objects_done && !cursor.uploads_done {
            let ids = page_keys(&bucket.uploads, cursor.upload.as_deref());
            cursor.uploads_done = ids.len() < LIFECYCLE_PAGE_SIZE;
            for id in &ids {
                changed |= rules.apply_upload(&mut bucket, id, now);
            }
            if let Some(last) = ids.into_iter().last() {
                cursor.upload = Some(last);
            }
        }
        drop(bucket);
        if changed {
            self.persist_bucket(account, Some(name), Vec::new())?;
        }
        Ok(if cursor.objects_done && cursor.uploads_done {
            Page::Active
        } else {
            Page::More
        })
    }
}

fn page_keys<V>(map: &std::collections::BTreeMap<String, V>, cursor: Option<&str>) -> Vec<String> {
    map.range::<str, _>((cursor.map_or(Unbounded, Excluded), Unbounded))
        .take(LIFECYCLE_PAGE_SIZE)
        .map(|(key, _)| key.clone())
        .collect()
}
