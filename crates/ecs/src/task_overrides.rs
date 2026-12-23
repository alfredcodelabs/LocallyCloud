use super::{EcsError, EnvironmentVariable, TaskLaunch};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_OVERRIDE_CHARACTERS: usize = 8192;
const TASK_FIELDS: &[&str] = &[
    "cpu",
    "ephemeralStorage",
    "executionRoleArn",
    "inferenceAcceleratorOverrides",
    "memory",
    "taskRoleArn",
];
const CONTAINER_FIELDS: &[&str] = &["cpu", "environmentFiles", "memory", "memoryReservation"];

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TaskOverrides {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    container_overrides: Vec<ContainerOverride>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ContainerOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    environment: Vec<EnvironmentVariable>,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

impl TaskOverrides {
    pub fn resolve(self, name: &str) -> Result<Option<ContainerOverride>, EcsError> {
        if serde_json::to_string(&self)
            .map_err(|_| EcsError::Internal)?
            .chars()
            .count()
            > MAX_OVERRIDE_CHARACTERS
        {
            return Err(EcsError::InvalidParameter(format!(
                "Task overrides exceed {MAX_OVERRIDE_CHARACTERS} characters"
            )));
        }
        reject_extra(&self.extra, TASK_FIELDS)?;
        let mut active = self.container_overrides.into_iter().filter(|item| {
            item.name.is_some()
                || item.command.is_some()
                || !item.environment.is_empty()
                || !item.extra.is_empty()
        });
        let Some(item) = active.next() else {
            return Ok(None);
        };
        reject_extra(&item.extra, CONTAINER_FIELDS)?;
        if item.name.as_deref() != Some(name) || active.next().is_some() {
            return Err(EcsError::InvalidParameter(
                "Specify one override for the container in the task definition".into(),
            ));
        }
        if item.command.iter().flatten().any(|arg| arg.contains('\0'))
            || item.environment.iter().any(|entry| {
                entry.name.is_empty()
                    || entry.name.contains(['=', '\0'])
                    || entry.value.contains('\0')
            })
        {
            return Err(EcsError::InvalidParameter(
                "Invalid command or environment override".into(),
            ));
        }
        Ok(Some(item))
    }
}

impl ContainerOverride {
    pub fn apply(&self, task: &mut TaskLaunch) {
        if let Some(command) = &self.command {
            task.command = Some(command.clone());
        }
        task.environment.extend(
            self.environment
                .iter()
                .map(|entry| (entry.name.clone(), entry.value.clone())),
        );
    }
}

fn reject_extra(extra: &BTreeMap<String, Value>, modeled: &[&'static str]) -> Result<(), EcsError> {
    if let Some(field) = modeled.iter().find(|field| extra.contains_key(**field)) {
        return Err(EcsError::UnsupportedMember(field));
    }
    if !extra.is_empty() {
        return Err(EcsError::Serialization(
            "Unknown task override field".into(),
        ));
    }
    Ok(())
}
