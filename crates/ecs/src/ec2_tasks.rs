//! Placement and lifecycle accounting for standalone EC2 tasks.
use super::*;
use serde::Serialize;

// Local diagnostic history per EC2 replica service, independent of API quotas.
const MAX_STOPPED_SERVICE_TASKS: usize = 32;
pub(super) const EC2_TASK_KIND: &str = "5ec2-task";
// https://repost.aws/knowledge-center/ecs-schedule-issues-tasks-ec2
const NO_REGISTERED_CAPACITY: &str = "No Container Instances were found in your cluster.";
// The AWS ECS agent gives containers with zero or unspecified CPU two shares.
const MIN_CONTAINER_CPU_UNITS: u32 = 2;

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(super) struct Ec2TaskSize {
    pub cpu_units: u32,
    pub memory_mib: u32,
}

impl Ec2TaskSize {
    pub(super) fn from_definition(
        definition: &Value,
        container: &Value,
        ec2: bool,
    ) -> Result<Self, EcsError> {
        let task_limit = |member: &str| {
            definition[member]
                .as_str()
                .and_then(|value| value.parse::<u32>().ok())
        };
        let container_limit = |member: &str| {
            container[member]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
        };
        let (cpu, memory) = match ec2 {
            true => (
                task_limit("cpu")
                    .or_else(|| container_limit("cpu"))
                    .unwrap_or(0)
                    .max(MIN_CONTAINER_CPU_UNITS),
                task_limit("memory")
                    .or_else(|| container_limit("memory"))
                    .or_else(|| container_limit("memoryReservation")),
            ),
            false => (
                task_limit("cpu").ok_or(EcsError::Internal)?,
                task_limit("memory"),
            ),
        };
        Ok(Self {
            cpu_units: cpu,
            memory_mib: memory.filter(|memory| *memory > 0).ok_or_else(|| {
                EcsError::InvalidParameter("Task requires a positive memory limit".into())
            })?,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Ec2Reservation {
    pub placement: Ec2TaskPlacement,
    pub size: Ec2TaskSize,
    pub token: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_host_port: Option<u16>,
}

#[derive(Clone, Copy)]
pub(super) enum Ec2PlacementNetwork<'a> {
    AwsVpc(&'a str),
    Bridge {
        host_port: Option<u16>,
        target_vpc: Option<&'a str>,
    },
}

pub(super) enum PlacementOutcome {
    Selected(Ec2TaskPlacement),
    Failure(Value),
}

enum PlacementFailure {
    Agent,
    Cpu,
    Memory,
    Network,
    Ports(Option<u16>),
}

impl PlacementFailure {
    fn reason(&self) -> &'static str {
        match self {
            Self::Agent => "AGENT",
            Self::Cpu => "RESOURCE:CPU",
            Self::Memory => "RESOURCE:MEMORY",
            Self::Network => "ATTRIBUTE",
            Self::Ports(_) => "RESOURCE:PORTS",
        }
    }

    fn detail(&self) -> Option<String> {
        match self {
            Self::Ports(Some(port)) => {
                Some(TaskStartError::HostPortUnavailable(Some(*port)).to_string())
            }
            _ => None,
        }
    }
}

impl TaskRecord {
    pub(super) fn holds_ec2_capacity(&self) -> bool {
        self.ec2.is_some() && self.status != "STOPPED"
    }
}

impl EcsHandler {
    pub(super) async fn select_ec2_placement(
        &self,
        scope: &Scope,
        cluster: &str,
        network: Ec2PlacementNetwork<'_>,
        size: Ec2TaskSize,
    ) -> Result<PlacementOutcome, EcsError> {
        let runtime = self
            .container_runtime
            .as_ref()
            .ok_or(EcsError::UnsupportedMember(
                "native EC2 container instances",
            ))?;
        let hosts = {
            let state = self.state.lock().map_err(|_| EcsError::Internal)?;
            state
                .cluster_container_instances(scope, cluster)
                .filter(|record| {
                    record.eligible_for_placement()
                        && self.container_terminated_at(scope, record).is_none()
                })
                .map(|record| {
                    let placement = record.placement(scope);
                    let usage =
                        state.container_instance_usage(scope, &placement.container_instance_arn);
                    let port_reserved = match network {
                        Ec2PlacementNetwork::Bridge {
                            host_port: Some(port),
                            ..
                        } if port != DYNAMIC_HOST_PORT => record.reserves_tcp_port(port, &usage),
                        Ec2PlacementNetwork::AwsVpc(_) | Ec2PlacementNetwork::Bridge { .. } => {
                            false
                        }
                    };
                    (placement, record.remaining_size(&usage), port_reserved)
                })
                .collect::<Vec<_>>()
        };
        if hosts.is_empty() {
            return Err(EcsError::Client(NO_REGISTERED_CAPACITY.into()));
        }
        let mut failure = None;
        let mut disconnected = None;
        for (placement, remaining, port_reserved) in hosts {
            if !runtime
                .is_connected(
                    &scope.account,
                    &scope.region,
                    &placement.instance_id,
                    &placement.boot_id,
                )
                .await
            {
                disconnected.get_or_insert(placement.container_instance_arn);
                continue;
            }
            let unavailable = match network {
                Ec2PlacementNetwork::AwsVpc(subnet) => (!runtime
                    .can_place(&scope.account, &scope.region, &placement, subnet)
                    .await)
                    .then_some(PlacementFailure::Network),
                Ec2PlacementNetwork::Bridge {
                    host_port,
                    target_vpc,
                } => (port_reserved
                    || !runtime
                        .can_place_bridge(
                            &scope.account,
                            &scope.region,
                            &placement,
                            host_port,
                            target_vpc,
                        )
                        .await)
                    .then_some(PlacementFailure::Ports(
                        host_port.filter(|port| *port != DYNAMIC_HOST_PORT),
                    )),
            };
            let reason = match unavailable {
                Some(reason) => reason,
                None if remaining.cpu_units < size.cpu_units => PlacementFailure::Cpu,
                None if remaining.memory_mib < size.memory_mib => PlacementFailure::Memory,
                None => return Ok(PlacementOutcome::Selected(placement)),
            };
            failure.get_or_insert((placement.container_instance_arn, reason));
        }
        let failure = failure.or_else(|| disconnected.map(|arn| (arn, PlacementFailure::Agent)));
        match failure {
            Some((arn, reason)) => {
                let mut failure = json!({"arn":arn, "reason":reason.reason()});
                if let Some(detail) = reason.detail() {
                    failure["detail"] = detail.into();
                }
                Ok(PlacementOutcome::Failure(
                    json!({"tasks":[], "failures":[failure]}),
                ))
            }
            None => Err(EcsError::Internal),
        }
    }

    pub(super) async fn persist_ec2_task(
        &self,
        scope: &Scope,
        arn: &str,
        record: &TaskRecord,
    ) -> Result<(), EcsError> {
        if record.service_name.is_some() {
            return Ok(());
        }
        let mut snapshot = record.clone();
        snapshot.network = None;
        if snapshot.status != "STOPPED" {
            snapshot.status = "STOPPED".into();
            snapshot.stopped_reason = Some(
                "Task execution was interrupted by emulator restart; outcome is unknown".into(),
            );
        }
        self.persist(scope, EC2_TASK_KIND, arn, Some(json!(snapshot)))
            .await
    }

    // Callers serialize refresh with RunTask and StopTask through reconcile_lock.
    pub(super) async fn refresh_ec2_task(
        &self,
        scope: &Scope,
        arn: &str,
        mut record: TaskRecord,
    ) -> Result<TaskRecord, EcsError> {
        if record.status == "PENDING" {
            return Ok(record);
        }
        let (_, task_id) = arn.rsplit_once('/').ok_or(EcsError::Internal)?;
        let runtime = self.runtime.as_ref().ok_or(EcsError::Internal)?;
        let status = match runtime.status(task_id).await {
            TaskRuntimeStatus::Running if record.status == "STOPPING" => {
                match runtime.stop_status(task_id).await {
                    Ok(exit_code) => TaskRuntimeStatus::Stopped { exit_code },
                    Err(_) => TaskRuntimeStatus::CleanupPending,
                }
            }
            status => status,
        };
        match status {
            TaskRuntimeStatus::Running => return Ok(record),
            TaskRuntimeStatus::CleanupPending => {
                record.status = "STOPPING".into();
            }
            TaskRuntimeStatus::Stopped { exit_code } => {
                record.status = "STOPPED".into();
                if exit_code.is_some() {
                    record.exit_code = exit_code;
                }
                record
                    .stopped_reason
                    .get_or_insert_with(|| "Essential container exited".into());
            }
        }
        self.publish_ec2_status(scope, arn, &mut record).await?;
        Ok(record)
    }

    pub(super) async fn publish_ec2_status(
        &self,
        scope: &Scope,
        arn: &str,
        record: &mut TaskRecord,
    ) -> Result<(), EcsError> {
        if record.status == "STOPPED" && self.persist_ec2_task(scope, arn, record).await.is_err() {
            // Keep the terminal result and hold capacity until the durable write can be retried.
            record.status = "STOPPING".into();
        }
        let mut state = self.state.lock().map_err(|_| EcsError::Internal)?;
        state
            .tasks
            .insert((scope.clone(), arn.to_owned()), record.clone());
        if let Some(service) = record
            .service_name
            .as_deref()
            .filter(|_| record.status == "STOPPED")
        {
            let mut history = state
                .tasks
                .iter()
                .filter(|((owner, id), task)| {
                    owner == scope
                        && id != arn
                        && task.ec2.is_some()
                        && task.cluster == record.cluster
                        && task.status == "STOPPED"
                        && task.service_name.as_deref() == Some(service)
                })
                .map(|(key, task)| (task.started_at, key.clone()))
                .collect::<Vec<_>>();
            let excess = history.len().saturating_sub(MAX_STOPPED_SERVICE_TASKS - 1);
            if excess > 0 {
                history.sort_unstable();
                for (_, key) in history.into_iter().take(excess) {
                    state.tasks.remove(&key);
                }
            }
        }
        Ok(())
    }

    pub(super) async fn refresh_ec2_tasks(&self, scope: Option<&Scope>) {
        let tasks = match self.state.lock() {
            Ok(state) => state
                .tasks
                .iter()
                .filter(|((owner, _), record)| {
                    scope.is_none_or(|scope| scope == owner)
                        && record.service_name.is_none()
                        && record.holds_ec2_capacity()
                })
                .map(|(key, record)| (key.clone(), record.clone()))
                .collect::<Vec<_>>(),
            Err(_) => return,
        };
        for ((scope, arn), record) in tasks {
            let _ = self.refresh_ec2_task(&scope, &arn, record).await;
        }
    }
}
