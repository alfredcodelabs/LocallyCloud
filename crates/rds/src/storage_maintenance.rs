use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, Mutex, Notify};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{instance_directory, persist, Error, Input, Instance, Key, RdsHandler};

const DEFAULT_BACKUP_RETENTION_DAYS: u8 = 1;
const MAX_BACKUP_RETENTION_DAYS: u8 = 35;
const BACKUP_RETENTION: &str = "BackupRetentionPeriod";
const STORAGE_TYPE: &str = "StorageType";
const GP3_BASELINE_IOPS: &str = "3000";
const GP3_BASELINE_THROUGHPUT: &str = "125";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StorageType {
    Gp2,
    #[default]
    Gp3,
}

impl StorageType {
    fn xml_value(self) -> &'static str {
        match self {
            Self::Gp2 => "gp2",
            Self::Gp3 => "gp3",
        }
    }
}

// Legacy records reported zero retention. New instances use the Query API default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct StorageSettings {
    storage_type: StorageType,
    backup_retention_days: u8,
}

impl StorageSettings {
    // https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_CreateDBInstance.html
    pub(super) fn create(input: &Input) -> Result<Self, Error> {
        let (storage_type, backup_retention) = Self::parse(input, StorageType::default())?;
        Ok(Self {
            storage_type: storage_type.unwrap_or_default(),
            backup_retention_days: backup_retention.unwrap_or(DEFAULT_BACKUP_RETENTION_DAYS),
        })
    }

    fn parse(
        input: &Input,
        current: StorageType,
    ) -> Result<(Option<StorageType>, Option<u8>), Error> {
        let storage_type = match input.get(STORAGE_TYPE) {
            None => None,
            Some("gp2") => Some(StorageType::Gp2),
            Some("gp3") => Some(StorageType::Gp3),
            Some("io1" | "io2" | "standard") => return Err(Error::unsupported(STORAGE_TYPE)),
            Some(_) => {
                return Err(Error::new(
                    "StorageTypeNotSupported",
                    "Unsupported DB instance storage type",
                    400,
                ))
            }
        };
        let retention = input
            .get(BACKUP_RETENTION)
            .map(|value| {
                value
                    .parse::<u8>()
                    .ok()
                    .filter(|days| *days <= MAX_BACKUP_RETENTION_DAYS)
                    .ok_or_else(|| {
                        Error::invalid(format!(
                            "{BACKUP_RETENTION} must be 0..{MAX_BACKUP_RETENTION_DAYS} days"
                        ))
                    })
            })
            .transpose()?;
        let effective = storage_type.unwrap_or(current);
        for (field, baseline) in [
            ("Iops", GP3_BASELINE_IOPS),
            ("StorageThroughput", GP3_BASELINE_THROUGHPUT),
        ] {
            if let Some(value) = input.get(field) {
                if effective != StorageType::Gp3 || value != baseline {
                    return Err(Error::unsupported(field));
                }
            }
        }
        Ok((storage_type, retention))
    }

    pub(super) fn write_xml(self, xml: &mut String) {
        let _ = write!(
            xml,
            "<{STORAGE_TYPE}>{}</{STORAGE_TYPE}><{BACKUP_RETENTION}>{}</{BACKUP_RETENTION}>",
            self.storage_type.xml_value(),
            self.backup_retention_days
        );
        if self.storage_type == StorageType::Gp3 {
            let _ = write!(xml, "<Iops>{GP3_BASELINE_IOPS}</Iops><StorageThroughput>{GP3_BASELINE_THROUGHPUT}</StorageThroughput>");
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct PendingModification {
    #[serde(default, alias = "amount", skip_serializing_if = "Option::is_none")]
    pub(super) storage: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    storage_type: Option<StorageType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_retention_days: Option<u8>,
    pub(super) apply_at: u64,
}

impl PendingModification {
    pub(super) fn is_empty(&self) -> bool {
        self.class.is_none()
            && self.storage.is_none()
            && self.storage_type.is_none()
            && self.backup_retention_days.is_none()
    }

    pub(super) fn field(&self) -> &'static str {
        if self.storage.is_some() {
            "AllocatedStorage"
        } else if self.storage_type.is_some() {
            STORAGE_TYPE
        } else if self.backup_retention_days.is_some() {
            BACKUP_RETENTION
        } else {
            "DBInstanceClass"
        }
    }

    pub(super) fn update_settings(
        &mut self,
        input: &Input,
        current: StorageSettings,
    ) -> Result<bool, Error> {
        let (storage_type, retention) =
            StorageSettings::parse(input, self.storage_type.unwrap_or(current.storage_type))?;
        if let Some(storage_type) = storage_type {
            self.storage_type = (storage_type != current.storage_type).then_some(storage_type);
        }
        if let Some(retention) = retention {
            self.backup_retention_days =
                (retention != current.backup_retention_days).then_some(retention);
        }
        Ok(storage_type.is_some() || retention.is_some())
    }

    pub(super) fn write_settings_xml(&self, xml: &mut String) {
        if let Some(storage_type) = self.storage_type {
            let _ = write!(
                xml,
                "<{STORAGE_TYPE}>{}</{STORAGE_TYPE}>",
                storage_type.xml_value()
            );
        }
        if let Some(retention) = self.backup_retention_days {
            let _ = write!(xml, "<{BACKUP_RETENTION}>{retention}</{BACKUP_RETENTION}>");
        }
    }

    pub(super) fn apply(self, instance: &mut Instance) {
        if let Some(storage) = self.storage {
            instance.storage = storage;
        }
        if let Some(class) = self.class {
            instance.class = class;
        }
        if let Some(storage_type) = self.storage_type {
            instance.storage_settings.storage_type = storage_type;
        }
        if let Some(retention) = self.backup_retention_days {
            instance.storage_settings.backup_retention_days = retention;
        }
    }
}

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 60 * SECONDS_PER_MINUTE;
const SECONDS_PER_DAY: u64 = 24 * SECONDS_PER_HOUR;
const SECONDS_PER_WEEK: u64 = 7 * SECONDS_PER_DAY;
const UNIX_EPOCH_WEEKDAY: u64 = 3; // Thursday, counted from Monday.
pub(super) const MINIMUM_WINDOW_MINUTES: u64 = 30;
const PERSIST_RETRY_DELAY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub(super) struct Window {
    start: u64,
    duration: u64,
}

impl Window {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
        let two_digits = |field: &str| {
            (field.len() == 2 && field.bytes().all(|byte| byte.is_ascii_digit()))
                .then(|| field.parse::<u64>().ok())
                .flatten()
        };
        let second_of_week = |endpoint: &str| {
            let (day, time) = endpoint.split_once(':')?;
            let (hour, minute) = time.split_once(':')?;
            let day = DAYS.iter().position(|&value| value == day)? as u64;
            let hour = two_digits(hour)?;
            let minute = two_digits(minute)?;
            (hour < 24 && minute < 60).then_some(
                day * SECONDS_PER_DAY + hour * SECONDS_PER_HOUR + minute * SECONDS_PER_MINUTE,
            )
        };
        let (start, end) = raw.split_once('-')?;
        let start = second_of_week(start)?;
        let duration = (second_of_week(end)? + SECONDS_PER_WEEK - start) % SECONDS_PER_WEEK;
        (duration >= MINIMUM_WINDOW_MINUTES * SECONDS_PER_MINUTE)
            .then_some(Self { start, duration })
    }

    pub(super) fn next(self, now: u64, include_current: bool) -> u64 {
        let position =
            (now % SECONDS_PER_WEEK + UNIX_EPOCH_WEEKDAY * SECONDS_PER_DAY) % SECONDS_PER_WEEK;
        let since_start = (position + SECONDS_PER_WEEK - self.start) % SECONDS_PER_WEEK;
        if include_current && since_start < self.duration {
            return now;
        }
        now + SECONDS_PER_WEEK - since_start
    }
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

struct Worker {
    stop: oneshot::Sender<()>,
    job: JoinHandle<()>,
}

enum State {
    Open {
        worker: Option<Worker>,
        commits: Vec<JoinHandle<()>>,
    },
    Stopped,
}

impl Default for State {
    fn default() -> Self {
        Self::Open {
            worker: None,
            commits: Vec::new(),
        }
    }
}

#[derive(Default)]
pub(super) struct Maintenance {
    pub(super) changed: Arc<Notify>,
    state: std::sync::Mutex<State>,
}

impl Maintenance {
    pub(super) fn start(&self, owner: &RdsHandler) {
        let mut state = self.state.lock().expect("RDS maintenance lock");
        if let State::Open { worker, .. } = &mut *state {
            if worker.is_none() {
                let (stop, stopping) = oneshot::channel();
                let root_lease = owner.root_lease.clone();
                let instances = owner.instances.clone();
                let root = owner.root.clone();
                let changed = self.changed.clone();
                let job = tokio::spawn(async move {
                    let _root_lease = root_lease;
                    maintain(instances, root, changed, stopping).await;
                });
                *worker = Some(Worker { stop, job });
            }
        }
        self.changed.notify_one();
    }

    pub(super) fn spawn_commit(
        &self,
        commit: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> bool {
        let mut state = self.state.lock().expect("RDS maintenance lock");
        let State::Open { commits, .. } = &mut *state else {
            return false;
        };
        commits.retain(|commit| !commit.is_finished());
        commits.push(tokio::spawn(commit));
        true
    }

    pub(super) async fn shutdown(&self) {
        let state = {
            let mut current = self.state.lock().expect("RDS maintenance lock");
            std::mem::replace(&mut *current, State::Stopped)
        };
        if let State::Open { worker, commits } = state {
            if let Some(Worker { stop, job }) = worker {
                let _ = stop.send(());
                let _ = job.await;
            }
            for commit in commits {
                let _ = commit.await;
            }
        }
    }
}

async fn maintain(
    instances: Arc<Mutex<HashMap<Key, Instance>>>,
    root: PathBuf,
    changed: Arc<Notify>,
    mut stopping: oneshot::Receiver<()>,
) {
    let mut failed = HashSet::new();
    let mut retry_at: Option<Instant> = None;
    while matches!(
        stopping.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ) {
        if retry_at.is_some_and(|deadline| deadline <= Instant::now()) {
            failed.clear();
            retry_at = None;
        }
        let (due, delay) = {
            let mut state = instances.lock().await;
            let now = unix_now();
            let next = state
                .iter_mut()
                .filter_map(|(key, instance)| {
                    let apply_at = instance.pending_modification.as_ref()?.apply_at;
                    (instance.status == "available" && !failed.contains(key))
                        .then_some((key, instance, apply_at))
                })
                .min_by_key(|(_, _, apply_at)| *apply_at);
            match next {
                Some((key, instance, apply_at)) if apply_at <= now => {
                    let previous = instance.clone();
                    instance.status = "modifying".into();
                    (Some((key.clone(), previous)), None)
                }
                Some((_, _, apply_at)) => (None, Some(Duration::from_secs(apply_at - now))),
                None => (None, None),
            }
        };
        if let Some((key, previous)) = due {
            let directory = instance_directory(&root, &previous);
            let mut updated = previous.clone();
            if let Some(pending) = updated.pending_modification.take() {
                pending.apply(&mut updated);
            }
            let applied = persist(&directory, &updated).await.is_ok();
            if !applied {
                failed.insert(key.clone());
                retry_at.get_or_insert_with(|| Instant::now() + PERSIST_RETRY_DELAY);
                locallycloud_core::observability::log_service_error(
                    "rds",
                    Some("ModifyDBInstance"),
                    &locallycloud_core::observability::new_request_id(),
                    "deferred_modification_persist_failed",
                    500,
                );
            }
            instances
                .lock()
                .await
                .insert(key, if applied { updated } else { previous });
            continue;
        }
        let delay = match (delay, retry_at) {
            (Some(delay), Some(retry)) => {
                Some(delay.min(retry.saturating_duration_since(Instant::now())))
            }
            (None, Some(retry)) => Some(retry.saturating_duration_since(Instant::now())),
            (delay, None) => delay,
        };
        tokio::select! {
            _ = &mut stopping => return,
            _ = changed.notified() => {}
            _ = async {
                match delay {
                    Some(delay) => tokio::time::sleep(delay).await,
                    None => std::future::pending::<()>().await,
                }
            } => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_handles_utc_epoch_and_week_rollover() {
        let thursday = Window::parse("thu:00:00-thu:00:30").unwrap();
        assert_eq!(thursday.next(0, true), 0);
        assert_eq!(thursday.next(1, false), SECONDS_PER_WEEK);
        assert_eq!(
            thursday.next(30 * SECONDS_PER_MINUTE, true),
            SECONDS_PER_WEEK
        );
        let sunday = Window::parse("sun:23:45-mon:00:15").unwrap();
        let monday = 4 * SECONDS_PER_DAY;
        assert_eq!(sunday.next(monday, true), monday);
        assert_eq!(
            sunday.next(monday, false),
            monday + SECONDS_PER_WEEK - 15 * SECONDS_PER_MINUTE
        );
    }
}
