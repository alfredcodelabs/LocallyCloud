use super::*;
use std::collections::BTreeSet;

pub(super) const MAX_PAGE_SIZE: i64 = 100;
const SERVICE_PAGE_SIZE: i64 = 10;

pub(super) fn page_size(requested: Option<i64>, default: i64) -> Result<usize, EcsError> {
    let size = requested.unwrap_or(default);
    if !(1..=MAX_PAGE_SIZE).contains(&size) {
        return Err(EcsError::InvalidParameter(format!(
            "maxResults must be between 1 and {MAX_PAGE_SIZE}"
        )));
    }
    Ok(size as usize)
}

fn invalid_cursor() -> EcsError {
    EcsError::InvalidParameter("Invalid nextToken".into())
}

pub(super) fn cursor_name<'a>(token: &'a str, prefix: &str) -> Result<&'a str, EcsError> {
    let name = token.strip_prefix(prefix).ok_or_else(invalid_cursor)?;
    valid_name(name).map_err(|_| invalid_cursor())?;
    Ok(name)
}

pub(super) fn page(key: &str, items: impl Iterator<Item = String>, size: usize) -> Value {
    let mut items = items.take(size + 1).collect::<Vec<_>>();
    let more = items.len() > size;
    items.truncate(size);
    let mut result = json!({});
    if more {
        result["nextToken"] = json!(items.last());
    }
    result[key] = json!(items);
    result
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ListServices {
    cluster: Option<String>,
    launch_type: Option<LaunchTypeFilter>,
    scheduling_strategy: Option<SchedulingStrategy>,
    resource_management_type: Option<ResourceManagementType>,
    max_results: Option<i64>,
    next_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum LaunchTypeFilter {
    Ec2,
    Fargate,
    External,
    ManagedInstances,
}

impl LaunchTypeFilter {
    fn matches(&self, actual: ServiceLaunchType) -> bool {
        matches!(
            (self, actual),
            (Self::Ec2, ServiceLaunchType::Ec2) | (Self::Fargate, ServiceLaunchType::Fargate)
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum SchedulingStrategy {
    Replica,
    Daemon,
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum ResourceManagementType {
    Customer,
    Ecs,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct ListTaskDefinitions {
    family_prefix: Option<String>,
    #[serde(default)]
    sort: Sort,
    #[serde(default)]
    status: DefinitionStatus,
    max_results: Option<i64>,
    next_token: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Sort {
    #[default]
    Asc,
    Desc,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum DefinitionStatus {
    #[default]
    Active,
    Inactive,
    DeleteInProgress,
}

impl EcsHandler {
    pub(super) fn list_services(
        &self,
        input: ListServices,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        let size = page_size(input.max_results, SERVICE_PAGE_SIZE)?;
        let cluster = cluster_name(scope, input.cluster.as_deref().unwrap_or("default"))?;
        let cursor = input
            .next_token
            .as_deref()
            .map(|token| cursor_name(token, &scope.service_arn(&cluster, "")))
            .transpose()?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        active_cluster(&state, scope, &cluster)?;
        let items = state
            .services
            .iter()
            .filter(|((owner, cluster_name, name), service)| {
                owner == scope
                    && cluster_name == &cluster
                    && service.status != "DRAINING"
                    && cursor.is_none_or(|cursor| name.as_str() > cursor)
                    && !matches!(input.scheduling_strategy, Some(SchedulingStrategy::Daemon))
                    && !matches!(
                        input.resource_management_type,
                        Some(ResourceManagementType::Ecs)
                    )
                    && input
                        .launch_type
                        .as_ref()
                        .is_none_or(|kind| kind.matches(service.launch_type))
            })
            .map(|((_, _, name), _)| scope.service_arn(&cluster, name));
        Ok(page("serviceArns", items, size))
    }

    pub(super) fn list_task_definitions(
        &self,
        input: ListTaskDefinitions,
        scope: &Scope,
    ) -> Result<Value, EcsError> {
        let size = page_size(input.max_results, MAX_PAGE_SIZE)?;
        if let Some(family) = &input.family_prefix {
            valid_name(family)?;
        }
        let cursor = input
            .next_token
            .as_deref()
            .map(|token| {
                if !token.starts_with(&scope.task_definition_prefix()) {
                    return Err(invalid_cursor());
                }
                let (family, revision) =
                    task_identifier(scope, token).map_err(|_| invalid_cursor())?;
                let revision = revision.ok_or_else(invalid_cursor)?;
                Ok((family, revision))
            })
            .transpose()?;
        let state = self.state.lock().map_err(|_| EcsError::Internal)?;
        let mut references = BTreeSet::new();
        if matches!(input.status, DefinitionStatus::Inactive) {
            references.extend(state.tasks.iter().filter_map(|((owner, _), task)| {
                (owner == scope && task.status != "STOPPED").then_some(task.definition.as_str())
            }));
            references.extend(
                state
                    .services
                    .iter()
                    .filter_map(|((owner, _, _), service)| {
                        (owner == scope).then_some(service.definition.as_str())
                    }),
            );
        }
        let definitions = state
            .definitions
            .iter()
            .filter(|((owner, family), _)| {
                owner == scope
                    && input
                        .family_prefix
                        .as_ref()
                        .is_none_or(|name| family == name)
            })
            .flat_map(|((_, family), revisions)| {
                revisions
                    .iter()
                    .enumerate()
                    .map(move |(index, value)| (family, index + 1, value))
            })
            .filter_map(|(family, revision, definition)| {
                let arn = definition["taskDefinitionArn"].as_str()?;
                let matches_status = match input.status {
                    DefinitionStatus::Active => definition["status"] == "ACTIVE",
                    DefinitionStatus::Inactive => {
                        definition["status"] == "INACTIVE" && references.contains(arn)
                    }
                    DefinitionStatus::DeleteInProgress => {
                        definition["status"] == "DELETE_IN_PROGRESS"
                    }
                };
                let after_cursor = cursor.as_ref().is_none_or(|(name, index)| {
                    let key = (family, revision);
                    match input.sort {
                        Sort::Asc => key > (name, *index),
                        Sort::Desc => key < (name, *index),
                    }
                });
                (matches_status && after_cursor).then(|| arn.to_owned())
            });
        Ok(match input.sort {
            Sort::Asc => page("taskDefinitionArns", definitions, size),
            Sort::Desc => page("taskDefinitionArns", definitions.rev(), size),
        })
    }
}
