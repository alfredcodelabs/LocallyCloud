//! Broader SELECT execution using DuckDB's parser, over authorized Glue snapshots only.
use super::*;
use std::collections::{BTreeMap, HashSet};

#[path = "dialect.rs"]
mod dialect;

const MAX_SELECT_AST_DEPTH: usize = 48;
const MAX_GLUE_TABLE_REFERENCES: usize = 16;
const MAX_CTE_ALIASES: usize = 64;
const MAX_VALUES_ROWS: usize = 4096;
const MAX_VALUES_COLUMNS: usize = 1024;
const AST_SANDBOX: &str = "SET threads=2; SET memory_limit='128MiB'; SET autoinstall_known_extensions=false; SET autoload_known_extensions=false; SET enable_external_access=false; SET lock_configuration=true;";

#[derive(Clone, Copy)]
pub(super) enum Mode<'a> {
    Read,
    InsertValues,
    Mutation(MutationTarget<'a>),
}

impl<'a> Mode<'a> {
    fn mutation(self) -> Option<MutationTarget<'a>> {
        match self {
            Self::Read | Self::InsertValues => None,
            Self::Mutation(target) => Some(target),
        }
    }

    fn allows_values(self) -> bool {
        match self {
            Self::Read => false,
            Self::InsertValues => true,
            Self::Mutation(target) => target.allow_values,
        }
    }
}

impl DuckDbEngine {
    pub(super) async fn select_in(
        &self,
        work: &Path,
        access: QueryAccess<'_>,
        sql: &str,
        database: Option<&str>,
        mode: Mode<'_>,
    ) -> Result<MutationQueryResult, WorkerFailure> {
        // Parse a quoted string, never execute client SQL to discover its dependencies.
        let discovery = format!(
            "{AST_SANDBOX} SELECT json_serialize_sql({sql}) AS ast, json_deserialize_sql(json_serialize_sql({sql})) AS statement;",
            sql = sql_literal(sql)
        );
        let mut discovery = self.execute(work, &discovery, access.record, 0).await?;
        let ast = discovery
            .get_mut(0)
            .and_then(|row| row.get_mut("ast"))
            .ok_or_else(|| failure("DuckDB did not return a SELECT AST", 0))?;
        let tables = dependencies(ast, database, mode)?;
        let compatibility = dialect::normalize(ast);
        let parsed = if compatibility.rewrote_cast {
            let deserialize = format!(
                "{AST_SANDBOX} SELECT json_deserialize_sql({}) AS statement;",
                sql_literal(&ast.to_string())
            );
            self.execute(work, &deserialize, access.record, 0).await?
        } else {
            discovery
        };
        let statement = parsed[0]["statement"]
            .as_str()
            .ok_or_else(|| failure("DuckDB did not return a SELECT statement", 0))?;
        let mut setup = if compatibility.uses_iso8601_timestamp {
            dialect::iso8601_timestamp_macro()
        } else {
            String::new()
        };
        let mut allowed = Vec::new();
        let mut scanned: u64 = 0;
        let mut manifests = 0;
        let mut position_files = None;
        for (index, ((database, name), unqualified)) in tables.iter().enumerate() {
            let table =
                glue_table_snapshot(access.registry, access.scope, access.caller, database, name)
                    .await?;
            let qualified = format!("{}.{}", identifier(database), identifier(name));
            let target = mode
                .mutation()
                .filter(|target| target.database == database && target.table == name);
            if let Some(target) = target {
                if !is_iceberg_table(&table)
                    || table.parameters["metadata_location"].as_str()
                        != Some(target.expected_metadata)
                {
                    return Err(failure(
                        "ICEBERG_COMMIT_ERROR: Iceberg target changed during the mutation",
                        scanned,
                    ));
                }
            }
            if !is_iceberg_table(&table) {
                let parsed = sql::ParsedQuery {
                    database: Some(database.clone()),
                    table: name.clone(),
                    projection: Projection::All,
                    predicates: Vec::new(),
                    limit: None,
                };
                let (result, bytes) = flat::query(
                    access.registry,
                    access.scope,
                    access.caller,
                    access.record,
                    &table,
                    &parsed,
                )
                .await?;
                scanned = scanned
                    .checked_add(bytes)
                    .filter(|value| *value <= SCAN_LIMIT)
                    .ok_or_else(|| failure("Query exceeded the 64 MiB scan limit", scanned))?;
                let csv = result.csv();
                if csv.len() > MAX_RESULT_BYTES {
                    return Err(failure("Query exceeded the 64 MiB result limit", scanned));
                }
                let path = work.join(format!("flat-{index}.csv"));
                tokio::fs::write(&path, csv)
                    .await
                    .map_err(|_| failure("Cannot mirror authorized table", scanned))?;
                allowed.push(path.clone());
                let columns = result
                    .columns
                    .iter()
                    .map(|column| {
                        format!("{}:{}", sql_literal(&column.name), sql_literal(column.kind))
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                setup.push_str(&format!("CREATE SCHEMA IF NOT EXISTS {}; CREATE VIEW {qualified} AS SELECT * FROM read_csv({}, header=true, columns={{{columns}}}, nullstr='', allow_quoted_nulls=false);\n", identifier(database), sql_literal(path.to_str().ok_or_else(|| failure("Invalid mirror path", scanned))?)));
                if *unqualified && database != "main" {
                    setup.push_str(&format!(
                        "CREATE TEMP VIEW {} AS SELECT * FROM {qualified};\n",
                        identifier(name)
                    ));
                }
                continue;
            }
            let (metadata, body, list, bytes) = iceberg_snapshot_objects(
                access.registry,
                access.scope,
                access.caller,
                access.record,
                &table,
                scanned,
            )
            .await?;
            let directory = work.join(format!("snapshot-{index}"));
            let mut mirror = SnapshotMirror::new(&directory, &metadata, bytes)?;
            mirror.object_limit = MAX_MIRROR_OBJECTS.saturating_sub(allowed.len());
            mirror.manifest_limit = MAX_MIRROR_MANIFESTS.saturating_sub(manifests);
            let uri = table
                .parameters
                .get("metadata_location")
                .and_then(Value::as_str)
                .ok_or_else(|| failure("Iceberg metadata_location is missing", bytes))?;
            let path = mirror.save(uri, body).await?;
            let position_spec = target
                .map(|target| setup_mutation_relation(&mut setup, target, &path, &metadata, bytes))
                .transpose()?;
            mirror
                .prepare(access, &metadata, list, &[], position_spec)
                .await?;
            if target.is_some() {
                position_files = Some(mirror.position_files);
            }
            scanned = mirror.scanned;
            manifests += mirror.manifests;
            allowed.extend(mirror.allowed_paths);
            let qualified = format!("{}.{}", identifier(database), identifier(name));
            setup.push_str(&format!(
                "CREATE SCHEMA IF NOT EXISTS {}; CREATE VIEW {qualified} AS SELECT * FROM {};\n",
                identifier(database),
                snapshot_scan(&path)?
            ));
            if *unqualified {
                // The query context resolves unqualified names; do not use DuckDB's search path.
                if database != "main" {
                    setup.push_str(&format!(
                        "CREATE TEMP VIEW {} AS SELECT * FROM {qualified};\n",
                        identifier(name)
                    ));
                }
            }
        }
        let query = format!("SELECT * FROM ({statement}) AS lc_result");
        let describe = self
            .execute(
                work,
                &self.script(work, &allowed, &format!("{setup} DESCRIBE {query}"))?,
                access.record,
                scanned,
            )
            .await?;
        let fields = describe
            .as_array()
            .filter(|v| !v.is_empty() && v.len() <= 1024)
            .ok_or_else(|| failure("DuckDB returned invalid result columns", scanned))?;
        let columns = fields
            .iter()
            .map(|field| {
                let name = field["column_name"]
                    .as_str()
                    .ok_or_else(|| failure("DuckDB column name is missing", scanned))?;
                let kind =
                    result_kind(field["column_type"].as_str().unwrap_or("")).ok_or_else(|| {
                        failure(
                            "DuckDB SELECT returned an unsupported Athena result type",
                            scanned,
                        )
                    })?;
                Ok(ResultColumn {
                    name: name.to_owned(),
                    kind,
                })
            })
            .collect::<Result<Vec<_>, WorkerFailure>>()?;
        let select = columns
            .iter()
            .enumerate()
            .map(|(i, column)| {
                let value = identifier(&column.name);
                let value = match column.kind {
                    "timestamp" | "timestamptz" => format!("epoch_us({value})"),
                    // Athena SUM(bigint) is bigint: reject overflow instead of advertising a wider result.
                    "bigint" => format!("CAST({value} AS BIGINT)"),
                    _ => value,
                };
                format!("CAST({value} AS VARCHAR) AS c{i}")
            })
            .collect::<Vec<_>>()
            .join(",");
        let result = self
            .execute(
                work,
                &self.script(
                    work,
                    &allowed,
                    &format!("{setup} SELECT {select} FROM ({statement}) AS lc_result"),
                )?,
                access.record,
                scanned,
            )
            .await?;
        let values = result
            .as_array()
            .filter(|rows| rows.len() <= MAX_RESULT_ROWS)
            .ok_or_else(|| failure("DuckDB SELECT exceeded the result row limit", scanned))?;
        let mut rows = vec![columns.iter().map(|c| Some(c.name.clone())).collect()];
        for row in values {
            rows.push(
                columns
                    .iter()
                    .enumerate()
                    .map(|(i, column)| {
                        let value = row
                            .get(format!("c{i}"))
                            .ok_or_else(|| failure("DuckDB result column is missing", scanned))?;
                        decode_value(column.kind, value).map_err(|reason| failure(reason, scanned))
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        let partitions = if let Some(target) = mode.mutation() {
            let files = position_files
                .ok_or_else(|| failure("Iceberg mutation target is missing", scanned))?;
            restore_remote_positions(target, &files, &columns, &mut rows, scanned)?
        } else {
            HashMap::new()
        };
        Ok(MutationQueryResult {
            result: QueryResult { columns, rows },
            scanned,
            partitions,
        })
    }
}

fn setup_mutation_relation(
    setup: &mut String,
    target: MutationTarget<'_>,
    metadata_path: &Path,
    metadata: &Value,
    scanned: u64,
) -> Result<i64, WorkerFailure> {
    const DUCKDB_FILENAME: &str = "filename";
    const DUCKDB_ROW_POSITION: &str = "file_row_number";
    let default_spec = metadata["default-spec-id"]
        .as_i64()
        .ok_or_else(|| failure("Iceberg mutation target has no partition spec id", scanned))?;
    let partitioned = iceberg_partition(metadata, default_spec, scanned)?.is_some();
    let schema_id = metadata["current-schema-id"]
        .as_i64()
        .ok_or_else(|| failure("Iceberg mutation target has no schema id", scanned))?;
    let schemas = metadata["schemas"]
        .as_array()
        .ok_or_else(|| failure("Iceberg mutation target has no schemas", scanned))?;
    let fields = schemas
        .iter()
        .find(|schema| schema["schema-id"].as_i64() == Some(schema_id))
        .and_then(|schema| schema["fields"].as_array())
        .filter(|fields| !fields.is_empty())
        .ok_or_else(|| failure("Iceberg mutation target has no current schema", scanned))?;
    // DuckDB cannot scan physical Parquet row positions when an older file
    // contains this column, even if Iceberg has since renamed or dropped it.
    if schemas
        .iter()
        .filter_map(|schema| schema["fields"].as_array())
        .flatten()
        .filter_map(|field| field["name"].as_str())
        .any(|name| {
            name.eq_ignore_ascii_case(DUCKDB_ROW_POSITION)
                || partitioned && name.eq_ignore_ascii_case(DUCKDB_FILENAME)
        })
    {
        return Err(failure(
            "Current or historical Iceberg column conflicts with the DuckDB positional scan",
            scanned,
        ));
    }
    let projection = fields
        .iter()
        .map(|field| {
            let name = field["name"].as_str().ok_or_else(|| {
                failure("Iceberg mutation target has an invalid field name", scanned)
            })?;
            if [target.file_column, target.row_column]
                .iter()
                .any(|reserved| name.eq_ignore_ascii_case(reserved))
            {
                return Err(failure(
                    "Iceberg column conflicts with a positional scan column",
                    scanned,
                ));
            }
            Ok(identifier(name))
        })
        .collect::<Result<Vec<_>, WorkerFailure>>()?;
    // The filename option hits a DuckDB 1.5.4 assertion on partitioned scans.
    // Project its implicit filename column there instead.
    let file_column = if partitioned {
        PositionFileColumn::Virtual
    } else {
        PositionFileColumn::Named(target.file_column)
    };
    let scan = snapshot_scan_with_positions(metadata_path, Some(file_column))?;
    let file = identifier(target.file_column);
    let file = if partitioned {
        format!("{DUCKDB_FILENAME} AS {file}")
    } else {
        file
    };
    let row = identifier(target.row_column);
    setup.push_str(&format!(
        "CREATE TEMP VIEW {} AS SELECT {}, {file}, {DUCKDB_ROW_POSITION} AS {row} FROM {scan};\n",
        identifier(target.relation),
        projection.join(", "),
    ));
    Ok(default_spec)
}

fn restore_remote_positions(
    target: MutationTarget<'_>,
    files: &HashMap<PathBuf, PositionFile>,
    columns: &[ResultColumn],
    rows: &mut [Vec<Option<String>>],
    scanned: u64,
) -> Result<HashMap<String, Option<String>>, WorkerFailure> {
    let index = |name, kind| {
        let mut matches = columns
            .iter()
            .enumerate()
            .filter(|(_, column)| column.name == name);
        let first = matches.next();
        first
            .filter(|(_, column)| column.kind == kind && matches.next().is_none())
            .map(|(index, _)| index)
            .ok_or_else(|| {
                failure(
                    "Iceberg mutation returned invalid positional columns",
                    scanned,
                )
            })
    };
    let file_index = index(target.file_column, "varchar")?;
    let row_index = index(target.row_column, "bigint")?;
    let invalid = || {
        failure(
            "Iceberg mutation returned an invalid target position",
            scanned,
        )
    };
    let mut partitions = HashMap::new();
    for row in rows.iter_mut().skip(1) {
        let path = row.get(file_index).ok_or_else(invalid)?.as_deref();
        let position = row.get(row_index).ok_or_else(invalid)?.as_deref();
        match (path, position) {
            (None, None) if target.allow_values => {}
            (Some(path), Some(position)) => {
                let file = files.get(Path::new(path)).ok_or_else(invalid)?;
                let position = position.parse::<u64>().map_err(|_| invalid())?;
                if position >= file.rows {
                    return Err(invalid());
                }
                partitions
                    .entry(file.uri.as_str())
                    .or_insert(&file.partition);
                row[file_index] = Some(file.uri.clone());
            }
            _ => return Err(invalid()),
        }
    }
    Ok(partitions
        .into_iter()
        .map(|(uri, partition)| (uri.to_owned(), partition.clone()))
        .collect())
}

fn result_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "BIGINT" | "HUGEINT" => "bigint",
        "INTEGER" => "integer",
        "SMALLINT" => "smallint",
        "TINYINT" => "tinyint",
        "VARCHAR" => "varchar",
        "BOOLEAN" => "boolean",
        "DATE" => "date",
        "TIMESTAMP" | "TIMESTAMP_NS" | "TIMESTAMP_MS" | "TIMESTAMP_S" => "timestamp",
        "TIMESTAMP WITH TIME ZONE" => "timestamptz",
        "DECIMAL(18,2)" => "decimal(18,2)",
        "DECIMAL(38,2)" => "decimal(38,2)",
        "DOUBLE" => "double",
        "FLOAT" => "float",
        _ => return None,
    })
}

fn dependencies(
    ast: &Value,
    database: Option<&str>,
    mode: Mode<'_>,
) -> Result<BTreeMap<(String, String), bool>, WorkerFailure> {
    if ast["statements"][0]["node"]["type"] != "SELECT_NODE"
        || ast["error"] != false
        || ast["statements"].as_array().is_none_or(|v| v.len() != 1)
    {
        return Err(failure("DuckDB requires exactly one SELECT statement", 0));
    }
    let mut tables = BTreeMap::new();
    let mut target_seen = false;
    visit(
        ast,
        database,
        &mut tables,
        0,
        &HashSet::new(),
        mode,
        &mut target_seen,
    )?;
    if mode.mutation().is_some() && !target_seen {
        return Err(failure("Iceberg mutation target is missing from SELECT", 0));
    }
    Ok(tables)
}

fn visit(
    value: &Value,
    database: Option<&str>,
    tables: &mut BTreeMap<(String, String), bool>,
    depth: usize,
    visible_ctes: &HashSet<String>,
    mode: Mode<'_>,
    target_seen: &mut bool,
) -> Result<(), WorkerFailure> {
    if depth > MAX_SELECT_AST_DEPTH {
        return Err(failure("DuckDB SELECT exceeds the AST depth limit", 0));
    }
    match value {
        Value::Object(object) => {
            let mut scoped_ctes = visible_ctes.clone();
            if let Some(ctes) = object.get("cte_map") {
                let entries = ctes
                    .get("map")
                    .and_then(Value::as_array)
                    .ok_or_else(|| failure("Invalid CTE definitions in DuckDB SELECT", 0))?;
                if entries.len() > MAX_CTE_ALIASES {
                    return Err(failure("SELECT exceeds the local CTE alias limit", 0));
                }
                for entry in entries {
                    let name = entry
                        .get("key")
                        .and_then(Value::as_str)
                        .filter(|name| !name.is_empty())
                        .ok_or_else(|| failure("Invalid CTE name in DuckDB SELECT", 0))?;
                    let query = entry
                        .get("value")
                        .and_then(|value| value.get("query"))
                        .ok_or_else(|| failure("Missing CTE query in DuckDB SELECT", 0))?;
                    visit(
                        query,
                        database,
                        tables,
                        depth + 1,
                        &scoped_ctes,
                        mode,
                        target_seen,
                    )?;
                    scoped_ctes.insert(name.to_ascii_lowercase());
                    if scoped_ctes.len() > MAX_CTE_ALIASES {
                        return Err(failure("SELECT exceeds the local CTE alias limit", 0));
                    }
                }
            }
            let kind = object.get("type").and_then(Value::as_str);
            let supported_table =
                matches!(kind, Some("BASE_TABLE" | "JOIN" | "SUBQUERY" | "EMPTY"))
                    || kind == Some("EXPRESSION_LIST") && mode.allows_values();
            if object.contains_key("sample")
                && object.contains_key("query_location")
                && !supported_table
            {
                return Err(failure("Unsupported table reference in DuckDB SELECT", 0));
            }
            match kind {
                Some("RECURSIVE_CTE_NODE" | "SET_OPERATION_NODE") => {
                    return Err(failure(
                        "Recursive CTEs and set operations are unsupported",
                        0,
                    ));
                }
                Some(kind)
                    if object.get("class").and_then(Value::as_str) == Some("WINDOW")
                        && (kind != "WINDOW_ROW_NUMBER"
                            || object.get("function_name").and_then(Value::as_str)
                                != Some("row_number")
                            || ["schema", "catalog"].iter().any(|key| {
                                object
                                    .get(*key)
                                    .and_then(Value::as_str)
                                    .is_some_and(|value| !value.is_empty())
                            })) =>
                {
                    return Err(failure("Unsupported window function in DuckDB SELECT", 0));
                }
                Some("TABLE_FUNCTION" | "PIVOT" | "SHOW_REF" | "COLUMN_DATA" | "DELIM_GET") => {
                    return Err(failure(
                        "Only Glue table references, joins and SELECT subqueries are supported",
                        0,
                    ))
                }
                Some("EXPRESSION_LIST") => {
                    let rows = object.get("values").and_then(Value::as_array);
                    if !mode.allows_values()
                        || rows.is_none_or(|rows| {
                            rows.is_empty()
                                || rows.len() > MAX_VALUES_ROWS
                                || rows.iter().any(|row| {
                                    row.as_array().is_none_or(|cells| {
                                        cells.is_empty() || cells.len() > MAX_VALUES_COLUMNS
                                    })
                                })
                        })
                    {
                        return Err(failure("Invalid or unsupported DuckDB VALUES table", 0));
                    }
                }
                Some("BASE_TABLE") => {
                    let name = object
                        .get("table_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let schema = object
                        .get("schema_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if object
                        .get("catalog_name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| !name.is_empty())
                        || object
                            .get("at_clause")
                            .is_some_and(|value| !value.is_null())
                    {
                        return Err(failure("Invalid Glue table reference in SELECT", 0));
                    }
                    if let Some(target) = mode
                        .mutation()
                        .filter(|target| name.eq_ignore_ascii_case(target.relation))
                    {
                        if !schema.is_empty()
                            || scoped_ctes.contains(&name.to_ascii_lowercase())
                            || *target_seen
                        {
                            return Err(failure("Invalid Iceberg mutation target reference", 0));
                        }
                        *target_seen = true;
                        tables
                            .entry((target.database.to_owned(), target.table.to_owned()))
                            .or_insert(false);
                        if tables.len() > MAX_GLUE_TABLE_REFERENCES {
                            return Err(failure("SELECT exceeds the 16 table reference limit", 0));
                        }
                        return Ok(());
                    }
                    if !(schema.is_empty() && scoped_ctes.contains(&name.to_ascii_lowercase())) {
                        let db = if schema.is_empty() {
                            database.unwrap_or("")
                        } else {
                            schema
                        };
                        if !valid_name(name) || !valid_name(db) {
                            return Err(failure("Invalid Glue table reference in SELECT", 0));
                        }
                        tables
                            .entry((db.to_owned(), name.to_owned()))
                            .and_modify(|unqualified| *unqualified |= schema.is_empty())
                            .or_insert(schema.is_empty());
                        if tables.len() > MAX_GLUE_TABLE_REFERENCES {
                            return Err(failure("SELECT exceeds the 16 table reference limit", 0));
                        }
                    }
                }
                Some("FUNCTION")
                    if object.get("class").and_then(Value::as_str) == Some("FUNCTION") =>
                {
                    let name = object
                        .get("function_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    // DuckDB serializes the SQL ROW constructor as main.row.
                    let qualified = object
                        .get("catalog")
                        .and_then(Value::as_str)
                        .is_some_and(|catalog| !catalog.is_empty())
                        || object
                            .get("schema")
                            .and_then(Value::as_str)
                            .is_some_and(|schema| {
                                !schema.is_empty() && (name != "row" || schema != "main")
                            });
                    if qualified
                        || !matches!(
                            name,
                            "count"
                                | "count_star"
                                | "sum"
                                | "avg"
                                | "min"
                                | "max"
                                | "concat"
                                | "concat_ws"
                                | "row"
                                | "coalesce"
                                | "nullif"
                                | "if"
                                | "lower"
                                | "upper"
                                | "length"
                                | "substring"
                                | "substr"
                                | "trim"
                                | "ltrim"
                                | "rtrim"
                                | "replace"
                                | "abs"
                                | "round"
                                | "floor"
                                | "ceil"
                                | "date_trunc"
                                | dialect::ISO8601_TIMESTAMP_FUNCTION
                                | "date_part"
                                | "year"
                                | "month"
                                | "day"
                                | "+"
                                | "-"
                                | "*"
                                | "/"
                                | "%"
                                | "~~"
                                | "!~~"
                        )
                    {
                        return Err(failure(
                            format!(
                                "Unsupported function in DuckDB SELECT: {}",
                                name.chars().take(128).collect::<String>()
                            ),
                            0,
                        ));
                    }
                }
                _ => {}
            }
            for (key, value) in object {
                if key != "cte_map" {
                    visit(
                        value,
                        database,
                        tables,
                        depth + 1,
                        &scoped_ctes,
                        mode,
                        target_seen,
                    )?;
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                visit(
                    value,
                    database,
                    tables,
                    depth + 1,
                    visible_ctes,
                    mode,
                    target_seen,
                )?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_scan_rejects_conflicts_in_historical_schemas() {
        let metadata = json!({
            "current-schema-id": 2,
            "schemas": [
                {"schema-id":1,"fields":[{"id":1,"name":"FILE_ROW_NUMBER","type":"long"}]},
                {"schema-id":2,"fields":[{"id":1,"name":"id","type":"long"}]}
            ],
            "default-spec-id": 0,
            "partition-specs": [{"spec-id":0,"fields":[]}]
        });
        assert!(matches!(
            setup_mutation_relation(
                &mut String::new(), mutation_target(), Path::new("metadata/v1.metadata.json"), &metadata, 0,
            ),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("historical Iceberg column")
        ));
    }

    #[test]
    fn filename_collision_is_only_reserved_for_partitioned_targets() {
        let mut metadata = json!({
            "current-schema-id": 2,
            "schemas": [
                {"schema-id":1,"fields":[{"id":1,"name":"FILENAME","type":"string"}]},
                {"schema-id":2,"fields":[{"id":2,"name":"zone","type":"string","required":false}]}
            ],
            "default-spec-id": 0,
            "partition-specs": [{"spec-id":0,"fields":[]}]
        });
        let path = Path::new("metadata/v1.metadata.json");
        let target = mutation_target();
        let mut setup = String::new();
        setup_mutation_relation(&mut setup, target, path, &metadata, 0).unwrap();
        assert!(setup.contains("filename='lc_file'"));
        metadata["partition-specs"][0]["fields"] = json!([
            {"source-id":2,"field-id":1000,"name":"zone","transform":"identity"}
        ]);
        assert!(matches!(
            setup_mutation_relation(&mut String::new(), target, path, &metadata, 0),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("historical Iceberg column")
        ));
    }

    fn mutation_target() -> MutationTarget<'static> {
        MutationTarget {
            database: "lake",
            table: "items",
            relation: "lc_target",
            file_column: "lc_file",
            row_column: "lc_row",
            expected_metadata: "s3://lake/items/metadata/v1.metadata.json",
            allow_values: true,
        }
    }

    #[test]
    fn merge_values_still_validate_every_expression() {
        let mode = Mode::Mutation(mutation_target());
        let mut ast = json!({
            "error": false,
            "statements": [{
                "node": {
                    "type": "SELECT_NODE",
                    "from_table": {
                        "type": "JOIN",
                        "left": {"type": "BASE_TABLE", "table_name": "lc_target"},
                        "right": {
                            "type": "EXPRESSION_LIST",
                            "sample": null,
                            "query_location": 0,
                            "values": [[{"type": "VALUE_CONSTANT"}]]
                        }
                    }
                }
            }]
        });
        assert!(dependencies(&ast, None, Mode::Read).is_err());
        assert!(dependencies(&ast, None, mode).is_ok());
        ast["statements"][0]["node"]["from_table"]["right"]["values"][0][0] =
            json!({"class":"FUNCTION","type":"FUNCTION","function_name":"read_text"});
        assert!(dependencies(&ast, None, mode).is_err());
    }

    #[test]
    fn dialect_adapts_unqualified_iso8601_and_microsecond_zoned_casts() {
        let cast = |precision, schema| {
            json!({
                "class": "CAST",
                "type": "OPERATOR_CAST",
                "cast_type": {
                    "id": "UNBOUND",
                    "type_info": {
                        "type": "UNBOUND_TYPE_INFO",
                        "name": "TIMESTAMP WITH TIME ZONE",
                        "catalog": "",
                        "schema": schema,
                        "user_type_modifiers": [{ "value": precision }]
                    }
                }
            })
        };
        let mut ast = json!({
            "error": false,
            "statements": [{
                "node": {
                    "type": "SELECT_NODE",
                    "select_list": [
                        cast(6, ""),
                        cast(9, ""),
                        cast(6, "other"),
                        { "class": "FUNCTION", "type": "FUNCTION",
                          "function_name": "from_iso8601_timestamp", "schema": "", "catalog": "" }
                    ]
                }
            }]
        });
        assert!(dependencies(&ast, None, Mode::Read).is_ok());
        let compatibility = dialect::normalize(&mut ast);
        assert!(compatibility.rewrote_cast);
        assert!(compatibility.uses_iso8601_timestamp);
        let expressions = &mut ast["statements"][0]["node"]["select_list"];
        assert_eq!(
            expressions[0]["cast_type"],
            json!({ "id": "TIMESTAMP WITH TIME ZONE", "type_info": null })
        );
        assert_eq!(expressions[1], cast(9, ""));
        assert_eq!(expressions[2], cast(6, "other"));
        expressions[3]["schema"] = json!("main");
        assert!(dependencies(&ast, None, Mode::Read).is_err());
    }

    #[test]
    fn cte_names_remain_scoped_and_physical_tables_remain_authorized() {
        let base = |schema: &str, name: &str| json!({"type":"BASE_TABLE","schema_name":schema,"table_name":name,"catalog_name":""});
        let definition = |name: &str, from: Value| json!({"key":name,"value":{"query":{"node":{"type":"SELECT_NODE","from_table":from}}}});
        let node = json!({"type":"SELECT_NODE","cte_map":{"map":[
            definition("base",base("lake","items")),
            definition("dedup",base("","base"))
        ]},"from_table":base("","dedup"),"select_list":[{"class":"WINDOW","type":"WINDOW_ROW_NUMBER","function_name":"row_number","schema":"","catalog":""}]});
        let ast = json!({"error":false,"statements":[{"node":node}]});
        let actual = dependencies(&ast, None, Mode::Read).unwrap();
        assert_eq!(
            actual,
            BTreeMap::from([(("lake".into(), "items".into()), false)])
        );
        let mut escaped = ast.clone();
        escaped["statements"][0]["node"]["cte_map"]["map"][0]["value"]["query"]["node"]
            ["from_table"] =
            json!({"type":"TABLE_FUNCTION","function":{"function_name":"unapproved_reader"}});
        assert!(dependencies(&escaped, None, Mode::Read).is_err());
        let mut qualified = ast;
        qualified["statements"][0]["node"]["from_table"] = base("lake", "dedup");
        let actual = dependencies(&qualified, None, Mode::Read).unwrap();
        assert!(actual.contains_key(&("lake".into(), "dedup".into())));
    }

    #[test]
    fn dependency_discovery_rejects_external_access_and_binds_nested_tables() {
        let base = |schema: &str, name: &str| json!({"type":"BASE_TABLE","schema_name":schema,"table_name":name,"catalog_name":""});
        let wrap = |node: Value| json!({"error":false,"statements":[{"node":{"type":"SELECT_NODE","from_table":node}}]});
        let ast = wrap(
            json!({"type":"JOIN", "left":base("lake","ledger"),"right":{"type":"SUBQUERY","subquery":{"node":{"type":"SELECT_NODE","from_table":base("","ledger")}}}}),
        );
        let dependencies = dependencies(&ast, Some("lake"), Mode::Read).unwrap();
        assert_eq!(dependencies.len(), 1);
        assert_eq!(
            dependencies.get(&("lake".into(), "ledger".into())),
            Some(&true)
        );
        for reference in [
            base("", "/etc/passwd"),
            base("lake", "../secret"),
            json!({"type":"TABLE_FUNCTION","function":{"function_name":"read_csv"}}),
            json!({"type":"FUTURE_REF","sample":null,"query_location":1}),
        ] {
            assert!(super::dependencies(&wrap(reference), Some("lake"), Mode::Read).is_err());
        }
        let mut ast = ast;
        ast["statements"][0]["node"]["select_list"] = json!([{"class":"FUNCTION","type":"FUNCTION","function_name":"count_star"},
                   {"class":"FUNCTION","type":"FUNCTION","function_name":"row","schema":"main","catalog":""}]);
        assert!(super::dependencies(&ast, Some("lake"), Mode::Read).is_ok());
        ast["statements"][0]["node"]["cte_map"] = json!({"map":[{"key":"hidden"}]});
        assert!(super::dependencies(&ast, Some("lake"), Mode::Read).is_err());
        ast["statements"].as_array_mut().unwrap().push(json!({}));
        assert!(super::dependencies(&ast, Some("lake"), Mode::Read).is_err());
        for name in [
            "read_text",
            "getenv",
            "json_execute_serialized_sql",
            "query",
        ] {
            let ast = wrap(json!({"class":"FUNCTION","type":"FUNCTION","function_name":name}));
            assert!(super::dependencies(&ast, Some("lake"), Mode::Read).is_err());
        }
    }
}
