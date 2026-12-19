//! Athena workgroup contracts, scoped and incrementally persisted.
use super::*;
use std::collections::BTreeMap;

pub(super) const PRIMARY: &str = "primary";
const ENGINE_V3: &str = "Athena engine version 3";
const ENGINE_DUCKDB: &str = "DuckDB";
const ENGINE_AUTO: &str = "AUTO";
const MAX_NAME: usize = 128;
const MAX_DESCRIPTION: usize = 1024;
const PAGE_LIMIT: usize = 50;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(super) enum Engine {
    #[default]
    #[serde(rename = "Athena engine version 3")]
    V3,
    DuckDB,
}

impl Engine {
    pub(super) fn parse(value: &str, automatic: bool) -> Result<Self, AthenaError> {
        match value {
            ENGINE_AUTO if automatic => Ok(Self::V3),
            ENGINE_V3 => Ok(Self::V3),
            ENGINE_DUCKDB => Ok(Self::DuckDB),
            _ => Err(invalid("The selected engine version is not valid.")),
        }
    }
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::V3 => ENGINE_V3,
            Self::DuckDB => ENGINE_DUCKDB,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum WorkGroupState {
    Enabled,
    Disabled,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct WorkGroup {
    name: String,
    description: String,
    state: WorkGroupState,
    creation_time: f64,
    selected_engine: String,
    engine: Engine,
    output: Option<ResultConfiguration>,
    enforce: bool,
    managed_results: bool,
}

impl WorkGroup {
    pub(super) fn selected_engine(&self) -> &str {
        &self.selected_engine
    }
    pub(super) fn primary() -> Self {
        Self {
            name: PRIMARY.into(),
            description: String::new(),
            state: WorkGroupState::Enabled,
            creation_time: 0.0,
            selected_engine: ENGINE_AUTO.into(),
            engine: Engine::V3,
            output: None,
            enforce: false,
            managed_results: false,
        }
    }
    fn json(&self) -> Value {
        let mut configuration = json!({
            "EnforceWorkGroupConfiguration": self.enforce,
            "EngineVersion": { "SelectedEngineVersion": self.selected_engine, "EffectiveEngineVersion": self.engine.name() },
            "ManagedQueryResultsConfiguration": { "Enabled": self.managed_results }
        });
        if let Some(output) = &self.output {
            configuration["ResultConfiguration"] = json!(output);
        }
        json!({ "Name": self.name, "Description": self.description, "State": self.state, "CreationTime": self.creation_time, "Configuration": configuration })
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Configuration {
    engine_version: Option<EngineVersion>,
    #[serde(alias = "ResultConfigurationUpdates")]
    result_configuration: Option<Value>,
    enforce_work_group_configuration: Option<bool>,
    #[serde(alias = "ManagedQueryResultsConfigurationUpdates")]
    managed_query_results_configuration: Option<ManagedResults>,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct EngineVersion {
    #[serde(default = "automatic_engine_version")]
    selected_engine_version: String,
    #[serde(rename = "EffectiveEngineVersion")]
    _effective_engine_version: Option<String>,
}
fn automatic_engine_version() -> String {
    ENGINE_AUTO.into()
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct ManagedResults {
    enabled: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Create {
    name: String,
    description: Option<String>,
    configuration: Option<Configuration>,
    tags: Option<Vec<Value>>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Update {
    work_group: String,
    description: Option<String>,
    state: Option<WorkGroupState>,
    configuration_updates: Option<Configuration>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Get {
    work_group: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Delete {
    work_group: String,
    recursive_delete_option: Option<bool>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct List {
    max_results: Option<usize>,
    next_token: Option<String>,
}

fn invalid(message: impl Into<String>) -> AthenaError {
    AthenaError::InvalidRequest(message.into())
}
fn unsupported(field: &str) -> AthenaError {
    AthenaError::Unsupported(format!("{field} is not supported by native Athena"))
}
fn validate_name(name: &str) -> Result<(), AthenaError> {
    if name.is_empty()
        || name.len() > MAX_NAME
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(invalid(
            "WorkGroup must contain 1 to 128 letters, numbers, underscores, periods or hyphens",
        ));
    }
    Ok(())
}
fn configure(
    group: &mut WorkGroup,
    config: Configuration,
    creating: bool,
) -> Result<(), AthenaError> {
    for (name, value) in config.other {
        if !value.is_null()
            && value != Value::Bool(false)
            && value != json!([])
            && value != json!({})
        {
            return Err(unsupported(&name));
        }
    }
    if let Some(version) = config.engine_version {
        group.engine = Engine::parse(&version.selected_engine_version, true)?;
        group.selected_engine = version.selected_engine_version;
        if creating && group.engine == Engine::DuckDB {
            group.managed_results = true;
        }
    }
    if group.engine == Engine::DuckDB
        && ["duckdb", "athena-duckdb", "athenaduckdb"]
            .iter()
            .any(|name| group.name.eq_ignore_ascii_case(name))
    {
        return Err(invalid(
            "The selected workgroup name is reserved for DuckDB",
        ));
    }
    let explicit_managed = config.managed_query_results_configuration.is_some();
    if let Some(config) = config.managed_query_results_configuration {
        group.managed_results = config.enabled;
    }
    if let Some(output) = config.result_configuration {
        let fields = output
            .as_object()
            .ok_or_else(|| invalid("ResultConfiguration must be an object"))?;
        for field in fields.keys() {
            if field != "OutputLocation" && (field != "RemoveOutputLocation" || creating) {
                return Err(unsupported(field));
            }
        }
        if let Some(remove) = fields.get("RemoveOutputLocation") {
            match remove.as_bool() {
                Some(true) => group.output = None,
                Some(false) => {}
                None => return Err(invalid("RemoveOutputLocation must be a boolean")),
            }
        }
        if fields.contains_key("OutputLocation") {
            let output: ResultConfiguration = decode(
                &serde_json::to_vec(&json!({"OutputLocation": fields["OutputLocation"]}))
                    .map_err(|_| AthenaError::Internal)?,
            )?;
            parse_s3_location(&output.output_location).map_err(invalid)?;
            group.output = Some(output);
            if !explicit_managed {
                group.managed_results = false;
            }
        }
    }
    if let Some(enforce) = config.enforce_work_group_configuration {
        group.enforce = enforce;
    }
    if group.managed_results && group.output.is_some() {
        return Err(invalid("ResultConfiguration.OutputLocation cannot be set when managed query results are enabled"));
    }
    Ok(())
}

pub(super) fn resolve(
    state: &crate::state::AnalyticsState,
    scope: &Scope,
    name: &str,
) -> Result<WorkGroup, AthenaError> {
    validate_name(name)?;
    let groups = state.workgroups.lock().map_err(|_| AthenaError::Internal)?;
    match groups
        .get(scope)
        .and_then(|groups| groups.get(name))
        .cloned()
    {
        Some(group) => Ok(group),
        None if name == PRIMARY => Ok(WorkGroup::primary()),
        None => Err(invalid("WorkGroup is not found.")),
    }
}

pub(super) fn select(
    group: &WorkGroup,
    input: &mut StartQueryExecutionRequest,
) -> Result<(Engine, bool), AthenaError> {
    if group.state != WorkGroupState::Enabled {
        return Err(invalid("The workgroup is disabled."));
    }
    let engine = match input.engine_version.as_deref() {
        Some(value) => {
            let engine = Engine::parse(value, false)?;
            if group.enforce && engine != group.engine {
                return Err(invalid(format!("EngineVersion '{value}' is not supported for workgroups that enforce workgroup configuration.")));
            }
            engine
        }
        None => group.engine,
    };
    if input
        .result_configuration
        .as_ref()
        .is_some_and(|config| config.output_location.is_none())
    {
        input.result_configuration = None;
    }
    if group.enforce || input.result_configuration.is_none() {
        input.result_configuration = group
            .output
            .as_ref()
            .map(|config| QueryResultConfiguration {
                output_location: Some(config.output_location.clone()),
            });
    }
    if group.managed_results {
        if input.result_configuration.is_some() {
            return Err(invalid("ResultConfiguration.OutputLocation cannot be set when managed query results are enabled"));
        }
        return Ok((engine, true));
    }
    if input.result_configuration.is_none() {
        return Err(invalid("No output location provided. An output location is required either through the Workgroup result configuration setting or as an API input."));
    }
    Ok((engine, false))
}

pub(super) fn operation(
    state: &crate::state::AnalyticsState,
    scope: &Scope,
    operation: &str,
    input: &[u8],
) -> Result<Value, AthenaError> {
    match operation {
        "CreateWorkGroup" => {
            let input: Create = decode(input)?;
            validate_name(&input.name)?;
            if input.tags.as_ref().is_some_and(|tags| !tags.is_empty()) {
                return Err(unsupported("Tags"));
            }
            let description = input.description.unwrap_or_default();
            if description.chars().count() > MAX_DESCRIPTION {
                return Err(invalid("Description exceeds 1024 characters"));
            }
            let mut group = WorkGroup {
                name: input.name.clone(),
                description,
                creation_time: now_epoch()?,
                ..WorkGroup::primary()
            };
            configure(&mut group, input.configuration.unwrap_or_default(), true)?;
            let mut scopes = state.workgroups.lock().map_err(|_| AthenaError::Internal)?;
            let groups = scopes.entry(scope.clone()).or_default();
            if input.name == PRIMARY || groups.contains_key(&input.name) {
                return Err(invalid("WorkGroup already exists."));
            }
            if let Some(persistence) = &state.persistence {
                persistence
                    .save_workgroup(scope, &input.name, &group)
                    .map_err(|_| AthenaError::Internal)?;
            }
            groups.insert(input.name, group);
            Ok(json!({}))
        }
        "GetWorkGroup" => {
            let input: Get = decode(input)?;
            Ok(json!({ "WorkGroup": resolve(state, scope, &input.work_group)?.json() }))
        }
        "UpdateWorkGroup" => {
            let input: Update = decode(input)?;
            let mut scopes = state.workgroups.lock().map_err(|_| AthenaError::Internal)?;
            let groups = scopes.entry(scope.clone()).or_default();
            let mut group = groups
                .get(&input.work_group)
                .cloned()
                .or_else(|| (input.work_group == PRIMARY).then(WorkGroup::primary))
                .ok_or_else(|| invalid("WorkGroup is not found."))?;
            if let Some(description) = input.description {
                if description.chars().count() > MAX_DESCRIPTION {
                    return Err(invalid("Description exceeds 1024 characters"));
                }
                group.description = description;
            }
            if let Some(state) = input.state {
                group.state = state;
            }
            if let Some(config) = input.configuration_updates {
                configure(&mut group, config, false)?;
            }
            if let Some(persistence) = &state.persistence {
                persistence
                    .save_workgroup(scope, &input.work_group, &group)
                    .map_err(|_| AthenaError::Internal)?;
            }
            groups.insert(input.work_group, group);
            Ok(json!({}))
        }
        "DeleteWorkGroup" => {
            let input: Delete = decode(input)?;
            if input.work_group == PRIMARY {
                return Err(invalid("The primary workgroup cannot be deleted."));
            }
            // The handler checks and removes query contents under its lifecycle gate.
            let mut scopes = state.workgroups.lock().map_err(|_| AthenaError::Internal)?;
            let groups = scopes.entry(scope.clone()).or_default();
            if !groups.contains_key(&input.work_group) {
                return Err(invalid("WorkGroup is not found."));
            }
            if let Some(persistence) = &state.persistence {
                persistence
                    .delete_workgroup(scope, &input.work_group)
                    .map_err(|_| AthenaError::Internal)?;
            }
            groups.remove(&input.work_group);
            Ok(json!({}))
        }
        "ListWorkGroups" => {
            let input: List = decode(input)?;
            let max = input.max_results.unwrap_or(PAGE_LIMIT);
            if !(1..=PAGE_LIMIT).contains(&max) {
                return Err(invalid(format!(
                    "MaxResults must be between 1 and {PAGE_LIMIT}"
                )));
            }
            let after = input.next_token.unwrap_or_default();
            let mut scopes = state.workgroups.lock().map_err(|_| AthenaError::Internal)?;
            let groups = scopes.entry(scope.clone()).or_default();
            groups
                .entry(PRIMARY.into())
                .or_insert_with(WorkGroup::primary);
            if !after.is_empty() && !groups.contains_key(&after) {
                return Err(invalid("NextToken is invalid"));
            }
            let mut page = groups
                .values()
                .filter(|group| group.name > after)
                .take(max + 1)
                .collect::<Vec<_>>();
            let more = page.len() > max;
            page.truncate(max);
            let mut output = json!({ "WorkGroups": page.iter().map(|group| json!({ "Name": group.name, "State": group.state, "Description": group.description, "CreationTime": group.creation_time, "EngineVersion": { "SelectedEngineVersion": group.selected_engine, "EffectiveEngineVersion": group.engine.name() } })).collect::<Vec<_>>() });
            if more {
                if let Some(group) = page.last() {
                    output["NextToken"] = group.name.clone().into();
                }
            }
            Ok(output)
        }
        "ListEngineVersions" => {
            let input: List = decode(input)?;
            let max = input.max_results.unwrap_or(PAGE_LIMIT);
            if !(1..=PAGE_LIMIT).contains(&max) {
                return Err(invalid(format!(
                    "MaxResults must be between 1 and {PAGE_LIMIT}"
                )));
            }
            let offset = input
                .next_token
                .as_deref()
                .map(|token| token.parse::<usize>())
                .transpose()
                .map_err(|_| invalid("NextToken is invalid"))?
                .unwrap_or(0);
            let engines = [ENGINE_V3, ENGINE_DUCKDB];
            if offset > engines.len() {
                return Err(invalid("NextToken is invalid"));
            }
            let end = offset.saturating_add(max).min(engines.len());
            let mut output = json!({ "EngineVersions": engines[offset..end].iter().map(|engine| json!({ "SelectedEngineVersion": engine,"EffectiveEngineVersion":engine })).collect::<Vec<_>>() });
            if end < engines.len() {
                output["NextToken"] = end.to_string().into();
            }
            Ok(output)
        }
        _ => Err(invalid("The requested Athena operation is not supported")),
    }
}

pub(super) fn deletion(body: &[u8]) -> Result<(String, bool), AthenaError> {
    let input: Delete = decode(body)?;
    Ok((
        input.work_group,
        input.recursive_delete_option.unwrap_or(false),
    ))
}

pub(super) fn requires_service_role(
    state: &crate::state::AnalyticsState,
    scope: &Scope,
    operation: &str,
    body: &[u8],
) -> Result<bool, AthenaError> {
    match operation {
        "CreateWorkGroup" => {
            let input: Create = decode(body)?;
            validate_name(&input.name)?;
            if input.tags.as_ref().is_some_and(|tags| !tags.is_empty()) {
                return Err(unsupported("Tags"));
            }
            if input
                .description
                .as_ref()
                .is_some_and(|description| description.chars().count() > MAX_DESCRIPTION)
            {
                return Err(invalid("Description exceeds 1024 characters"));
            }
            let mut group = WorkGroup {
                name: input.name.clone(),
                ..WorkGroup::primary()
            };
            configure(&mut group, input.configuration.unwrap_or_default(), true)?;
            if resolve(state, scope, &input.name).is_ok() {
                return Err(invalid("WorkGroup already exists."));
            }
            Ok(group.engine == Engine::DuckDB)
        }
        "UpdateWorkGroup" => {
            let input: Update = decode(body)?;
            if input
                .description
                .as_ref()
                .is_some_and(|description| description.chars().count() > MAX_DESCRIPTION)
            {
                return Err(invalid("Description exceeds 1024 characters"));
            }
            let mut group = resolve(state, scope, &input.work_group)?;
            let mut changes_engine = false;
            if let Some(config) = input.configuration_updates {
                changes_engine = config.engine_version.is_some();
                configure(&mut group, config, false)?;
            }
            Ok(changes_engine && group.engine == Engine::DuckDB)
        }
        "StartQueryExecution" => {
            let mut input: StartQueryExecutionRequest = decode(body)?;
            validate_start(&input)?;
            let group = resolve(state, scope, input.work_group.as_deref().unwrap_or(PRIMARY))?;
            let (engine, _) = select(&group, &mut input)?;
            parameters::bind(
                &input.query_string,
                input.execution_parameters.as_deref().unwrap_or(&[]),
                engine,
            )?;
            Ok(engine == Engine::DuckDB)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::AnalyticsState;
    fn call(
        state: &AnalyticsState,
        scope: &Scope,
        op: &str,
        body: Value,
    ) -> Result<Value, AthenaError> {
        operation(state, scope, op, &serde_json::to_vec(&body).unwrap())
    }
    #[test]
    fn optional_engine_fields_default_and_effective_version_is_read_only() {
        // EngineVersion API defaults SelectedEngineVersion to AUTO and ignores EffectiveEngineVersion.
        // Native ManagedQueryResultsConfiguration.Enabled is required; CloudFormation resolves its optional default.
        let state = AnalyticsState::new();
        let scope = Scope::new("111111111111", "us-east-1");
        call(&state,&scope,"CreateWorkGroup",json!({"Name":"defaults","Configuration":{"EngineVersion":{},"ManagedQueryResultsConfiguration":{"Enabled":false}}})).unwrap();
        let actual = call(
            &state,
            &scope,
            "GetWorkGroup",
            json!({"WorkGroup":"defaults"}),
        )
        .unwrap();
        assert_eq!(
            actual["WorkGroup"]["Configuration"]["EngineVersion"]["SelectedEngineVersion"],
            "AUTO"
        );
        assert_eq!(
            actual["WorkGroup"]["Configuration"]["ManagedQueryResultsConfiguration"]["Enabled"],
            false
        );
        assert!(call(
            &state,
            &scope,
            "CreateWorkGroup",
            json!({"Name":"malformed","Configuration":{"ManagedQueryResultsConfiguration":{}}})
        )
        .is_err());
        assert!(resolve(&state, &scope, "malformed").is_err());
        call(&state,&scope,"UpdateWorkGroup",json!({"WorkGroup":"defaults","ConfigurationUpdates":{"EngineVersion":{"EffectiveEngineVersion":"DuckDB"}}})).unwrap();
        assert_eq!(
            resolve(&state, &scope, "defaults").unwrap().engine,
            Engine::V3
        );
    }

    #[test]
    fn description_limit_counts_characters_and_failed_update_preserves_value() {
        let state = AnalyticsState::new();
        let scope = Scope::new("111111111111", "us-east-1");
        let description = "é".repeat(600);
        call(
            &state,
            &scope,
            "CreateWorkGroup",
            json!({"Name":"unicode","Description":description}),
        )
        .unwrap();
        call(
            &state,
            &scope,
            "UpdateWorkGroup",
            json!({"WorkGroup":"unicode","Description":"é".repeat(MAX_DESCRIPTION)}),
        )
        .unwrap();
        assert!(call(
            &state,
            &scope,
            "UpdateWorkGroup",
            json!({"WorkGroup":"unicode","Description":"é".repeat(MAX_DESCRIPTION+1)})
        )
        .is_err());
        assert_eq!(
            resolve(&state, &scope, "unicode")
                .unwrap()
                .description
                .chars()
                .count(),
            MAX_DESCRIPTION
        );
    }

    #[test]
    fn empty_result_configuration_inherits_workgroup_output_but_empty_location_is_invalid() {
        let mut group = WorkGroup::primary();
        group.output = Some(ResultConfiguration {
            output_location: "s3://query-results/".into(),
        });
        let mut input: StartQueryExecutionRequest =
            serde_json::from_value(json!({"QueryString":"SELECT 1","ResultConfiguration":{}}))
                .unwrap();
        validate_start(&input).unwrap();
        select(&group, &mut input).unwrap();
        assert_eq!(
            input
                .result_configuration
                .unwrap()
                .output_location
                .as_deref(),
            Some("s3://query-results/")
        );
        let input: StartQueryExecutionRequest = serde_json::from_value(
            json!({"QueryString":"SELECT 1","ResultConfiguration":{"OutputLocation":""}}),
        )
        .unwrap();
        assert!(validate_start(&input).is_err());
    }

    #[test]
    fn lifecycle_engine_and_scope_contracts() {
        // https://docs.aws.amazon.com/athena/latest/ug/duckdb-workgroups.html
        let state = AnalyticsState::new();
        let scope = Scope::new("111111111111", "us-east-1");
        let other = Scope::new("222222222222", "us-east-1");
        call(&state, &scope, "CreateWorkGroup", json!({"Name":"analytics","Configuration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}})).unwrap();
        let actual = call(
            &state,
            &scope,
            "GetWorkGroup",
            json!({"WorkGroup":"analytics"}),
        )
        .unwrap();
        assert_eq!(
            actual["WorkGroup"]["Configuration"]["EngineVersion"]["EffectiveEngineVersion"],
            "DuckDB"
        );
        assert_eq!(
            actual["WorkGroup"]["Configuration"]["ManagedQueryResultsConfiguration"]["Enabled"],
            true
        );
        assert!(call(
            &state,
            &other,
            "GetWorkGroup",
            json!({"WorkGroup":"analytics"})
        )
        .is_err());
        assert!(call(
            &state,
            &scope,
            "CreateWorkGroup",
            json!({"Name":"analytics"})
        )
        .is_err());
        call(&state, &scope, "UpdateWorkGroup", json!({"WorkGroup":"analytics","ConfigurationUpdates":{"ManagedQueryResultsConfigurationUpdates":{"Enabled":false},"ResultConfigurationUpdates":{"OutputLocation":"s3://query-results/"}}})).unwrap();
        let group = resolve(&state, &scope, "analytics").unwrap();
        assert!(!group.managed_results);
        assert_eq!(group.output.unwrap().output_location, "s3://query-results/");
        assert!(call(
            &state,
            &scope,
            "UpdateWorkGroup",
            json!({"WorkGroup":"analytics","State":"INVALID"})
        )
        .is_err());
        assert_eq!(
            resolve(&state, &scope, "analytics").unwrap().state,
            WorkGroupState::Enabled
        );
        call(
            &state,
            &scope,
            "DeleteWorkGroup",
            json!({"WorkGroup":"analytics","RecursiveDeleteOption":true}),
        )
        .unwrap();
        assert!(resolve(&state, &scope, "analytics").is_err());
        assert!(call(
            &state,
            &scope,
            "DeleteWorkGroup",
            json!({"WorkGroup":"primary"})
        )
        .is_err());
    }
    // Validation must precede the IAM service-role creation decision.
    #[test]
    fn invalid_execution_parameters_precede_service_role_preflight() {
        let state = AnalyticsState::new();
        let scope = Scope::new("111111111111", "us-east-1");
        for parameters in [json!(["1", "2"]), json!(["upper('a')"])] {
            let body = serde_json::to_vec(&json!({
                "QueryString":"SELECT ? AS proof", "ExecutionParameters":parameters,
                "EngineVersion":"DuckDB",
                "ResultConfiguration":{"OutputLocation":"s3://query-results/"}
            }))
            .unwrap();
            let result = requires_service_role(&state, &scope, "StartQueryExecution", &body);
            assert!(
                matches!(result, Err(AthenaError::InvalidRequest(_))),
                "{result:?}"
            );
        }
    }

    #[test]
    fn rejected_configuration_has_no_resource_effect_and_override_is_explicit() {
        let state = AnalyticsState::new();
        let scope = Scope::new("111111111111", "us-east-1");
        for body in [
            json!({"Name":"bad/name"}),
            json!({"Name":"duckdb","Configuration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}}),
            json!({"Name":"rejected","Configuration":{"EngineVersion":{"SelectedEngineVersion":"invented"}}}),
            json!({"Name":"rejected","Configuration":{"PublishCloudWatchMetricsEnabled":true}}),
        ] {
            assert!(call(&state, &scope, "CreateWorkGroup", body).is_err());
        }
        assert!(resolve(&state, &scope, "rejected").is_err());
        let mut group = WorkGroup::primary();
        group.enforce = true;
        let mut input:StartQueryExecutionRequest=serde_json::from_value(json!({"QueryString":"SELECT 1","EngineVersion":"DuckDB","ResultConfiguration":{"OutputLocation":"s3://query-results/"}})).unwrap();
        assert!(select(&group, &mut input).is_err());
        group.enforce = false;
        assert_eq!(select(&group, &mut input).unwrap(), (Engine::DuckDB, false));
        input.engine_version = Some("AUTO".into());
        assert!(select(&group, &mut input).is_err());
    }
    #[test]
    fn workgroups_restore_and_delete_incrementally() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.locallycloud-tmp")
            .join(format!("athena-workgroup-{}", Uuid::new_v4()));
        let database =
            Arc::new(locallycloud_state::StateDb::open(path.join("state.sqlite3")).unwrap());
        let state = AnalyticsState::with_state(
            database.clone(),
            locallycloud_state::StateCipher::with_key(&[42; 32]),
        )
        .unwrap();
        let scope = Scope::new("111111111111", "us-east-1");
        call(&state,&scope,"CreateWorkGroup",json!({"Name":"persisted","Configuration":{"EngineVersion":{"SelectedEngineVersion":"DuckDB"}}})).unwrap();
        let restored = AnalyticsState::with_state(
            database.clone(),
            locallycloud_state::StateCipher::with_key(&[42; 32]),
        )
        .unwrap();
        assert_eq!(
            resolve(&restored, &scope, "persisted").unwrap().engine,
            Engine::DuckDB
        );
        call(
            &restored,
            &scope,
            "DeleteWorkGroup",
            json!({"WorkGroup":"persisted"}),
        )
        .unwrap();
        let restored = AnalyticsState::with_state(
            database,
            locallycloud_state::StateCipher::with_key(&[42; 32]),
        )
        .unwrap();
        assert!(resolve(&restored, &scope, "persisted").is_err());
        drop(restored);
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}
