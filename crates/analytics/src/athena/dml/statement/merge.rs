//! Plan replacement rows and positional deletes for bounded Iceberg MERGE statements.
//! https://docs.aws.amazon.com/athena/latest/ug/merge-into-statement.html

use super::*;
use std::collections::HashSet;

pub(super) const MERGE_FORM: &str =
    "Local Athena Iceberg MERGE requires a parenthesized SELECT or VALUES source with an alias";
const INVALID_CLAUSE: &str =
    "Local Athena Iceberg MERGE supports one matched UPDATE, one matched DELETE and one unmatched INSERT";
const ACTION: &str = "_locallycloud_merge_action";
const KEEP: &str = "keep";
const UPDATE: &str = "update";
const INSERT: &str = "insert";
const DELETE: &str = "delete";

pub(super) struct Merge<'a> {
    target_alias: Option<String>,
    source_alias: String,
    source_columns: Vec<String>,
    source: &'a str,
    predicate: &'a str,
    matched: Vec<Matched<'a>>,
    unmatched: Option<Unmatched<'a>>,
}

struct Matched<'a> {
    predicate: &'a str,
    action: MatchedAction<'a>,
}

enum MatchedAction<'a> {
    Update(BTreeMap<String, &'a str>),
    Delete,
}

impl MatchedAction<'_> {
    fn marker(&self) -> &'static str {
        match self {
            Self::Update(_) => UPDATE,
            Self::Delete => DELETE,
        }
    }
}

struct Unmatched<'a> {
    predicate: &'a str,
    columns: Vec<String>,
    values: Vec<&'a str>,
}

impl<'a> Merge<'a> {
    pub(super) fn parse(sql: &'a str, mut tokens: Tokens<'a>) -> Result<Self, WorkerFailure> {
        let target_alias = if tokens.peek().is_some_and(|token| token.word("USING")) {
            None
        } else {
            Some(alias(sql, &mut tokens)?)
        };
        expect(&mut tokens, |token| token.word("USING"), MERGE_FORM)?;
        expect(&mut tokens, |token| token.symbol(b'('), MERGE_FORM)?;
        if !tokens
            .peek()
            .is_some_and(|token| token.word("SELECT") || token.word("WITH") || token.word("VALUES"))
        {
            return Err(WorkerFailure::failed(MERGE_FORM, 0));
        }
        let source = fragment(sql, &mut tokens, |token| token.symbol(b')'), MERGE_FORM)?;
        expect(&mut tokens, |token| token.symbol(b')'), MERGE_FORM)?;
        let source_alias = alias(sql, &mut tokens)?;
        let source_columns = column_list(sql, &mut tokens)?;
        expect(&mut tokens, |token| token.word("ON"), MERGE_FORM)?;
        let predicate = fragment(sql, &mut tokens, |token| token.word("WHEN"), MERGE_FORM)?;

        let mut matched: Vec<Matched<'a>> = Vec::new();
        let mut unmatched = None;
        while tokens.peek().is_some() {
            expect(&mut tokens, |token| token.word("WHEN"), INVALID_CLAUSE)?;
            let not_matched = consume(&mut tokens, |token| token.word("NOT"));
            expect(&mut tokens, |token| token.word("MATCHED"), INVALID_CLAUSE)?;
            let guard = if consume(&mut tokens, |token| token.word("AND")) {
                fragment(sql, &mut tokens, |token| token.word("THEN"), INVALID_CLAUSE)?
            } else {
                "TRUE"
            };
            expect(&mut tokens, |token| token.word("THEN"), INVALID_CLAUSE)?;
            if not_matched {
                if unmatched.is_some() {
                    return Err(WorkerFailure::failed(INVALID_CLAUSE, 0));
                }
                unmatched = Some(Unmatched::parse(sql, guard, &mut tokens)?);
            } else {
                let clause = Matched::parse(sql, guard, &mut tokens)?;
                if matched
                    .iter()
                    .any(|current| current.action.marker() == clause.action.marker())
                {
                    return Err(WorkerFailure::failed(INVALID_CLAUSE, 0));
                }
                matched.push(clause);
            }
        }
        if matched.is_empty() && unmatched.is_none() {
            return Err(WorkerFailure::failed(INVALID_CLAUSE, 0));
        }

        Ok(Self {
            target_alias,
            source_alias,
            source_columns,
            source,
            predicate,
            matched,
            unmatched,
        })
    }

    pub(super) fn select(
        &self,
        table: &str,
        schema: &iceberg::spec::Schema,
        position: &duckdb::MutationTarget<'_>,
    ) -> Result<String, WorkerFailure> {
        let target = self.target_alias.as_deref().unwrap_or(table);
        if target.eq_ignore_ascii_case(&self.source_alias) {
            return Err(WorkerFailure::failed(
                "Iceberg MERGE target and source aliases must differ",
                0,
            ));
        }
        let target = sql_identifier(target);
        let source = sql_identifier(&self.source_alias);
        let flags = format!("lc_{}", Uuid::new_v4().simple());
        let file_column = sql_identifier(position.file_column);
        let row_column = sql_identifier(position.row_column);
        let target_file = format!("{target}.{file_column}");
        let insert_guard = self
            .unmatched
            .as_ref()
            .map_or("FALSE", |insert| insert.predicate);
        let matched_actions = self
            .matched
            .iter()
            .map(|clause| {
                format!(
                    "WHEN ({}) IS TRUE THEN '{}'",
                    clause.predicate,
                    clause.action.marker()
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        let insert_action = format!(
            "WHEN {target_file} IS NULL THEN CASE WHEN ({insert_guard}) IS TRUE THEN '{INSERT}' ELSE '{KEEP}' END"
        );
        let action = if matched_actions.is_empty() {
            format!("CASE {insert_action} ELSE '{KEEP}' END")
        } else {
            format!(
                "CASE WHEN {target_file} IS NOT NULL
                   THEN CASE {matched_actions} ELSE '{KEEP}' END
                 {insert_action} ELSE '{KEEP}' END"
            )
        };

        let fields = schema.as_struct().fields();
        let insert_values = self
            .unmatched
            .as_ref()
            .map(|insert| insert.field_values(fields))
            .transpose()?
            .unwrap_or_default();
        let assignments = self.matched.iter().find_map(|clause| match &clause.action {
            MatchedAction::Update(assignments) => Some(assignments),
            MatchedAction::Delete => None,
        });
        if assignments.is_some_and(|assignments| {
            assignments.keys().any(|column| {
                !fields
                    .iter()
                    .any(|field| field.name.eq_ignore_ascii_case(column))
            })
        }) {
            return Err(WorkerFailure::failed(
                "Iceberg MERGE UPDATE refers to an unknown column",
                0,
            ));
        }
        let output = fields
            .iter()
            .enumerate()
            .map(|(index, field)| {
                let current = format!("{target}.{}", sql_identifier(&field.name));
                let column = field.name.to_ascii_lowercase();
                let updated = assignments.and_then(|assignments| assignments.get(&column));
                let mut clauses = String::new();
                if self.unmatched.is_some() {
                    let inserted = insert_values.get(&column).copied().unwrap_or("NULL");
                    clauses.push_str(&format!(
                        "WHEN {flags}.action = '{INSERT}' THEN ({inserted}) "
                    ));
                }
                if let Some(updated) = updated {
                    clauses.push_str(&format!(
                        "WHEN {flags}.action = '{UPDATE}' THEN ({updated}) "
                    ));
                }
                let projection = if clauses.is_empty() {
                    current
                } else {
                    format!("CASE {clauses}ELSE {current} END")
                };
                format!(
                    "CASE WHEN {flags}.action IN ('{INSERT}', '{UPDATE}') THEN {projection} END AS lc_c{index}"
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let source_names = if self.source_columns.is_empty() {
            String::new()
        } else {
            let names = self
                .source_columns
                .iter()
                .map(|name| sql_identifier(name))
                .collect::<Vec<_>>()
                .join(", ");
            format!("({names})")
        };
        let destination = sql_identifier(position.relation);
        Ok(format!(
            "SELECT {output}, {flags}.action AS {ACTION}, {target_file} AS {file_column}, {target}.{row_column} AS {row_column} \
             FROM {destination} AS {target} \
             RIGHT OUTER JOIN ({}) AS {source}{source_names} \
             ON ({}) CROSS JOIN LATERAL (SELECT {action} AS action) AS {flags} \
             WHERE {target_file} IS NOT NULL OR {flags}.action = '{INSERT}'",
            self.source, self.predicate,
        ))
    }

    pub(super) fn project(
        &self,
        mut result: QueryResult,
        scanned: u64,
        target: &duckdb::MutationTarget<'_>,
    ) -> Result<MutationRows, WorkerFailure> {
        let invalid =
            || WorkerFailure::failed("Iceberg MERGE returned invalid mutation markers", scanned);
        let expected_width = result.columns.len();
        let ordinal = result.columns.pop().ok_or_else(invalid)?;
        let file = result.columns.pop().ok_or_else(invalid)?;
        let action = result.columns.pop().ok_or_else(invalid)?;
        if ordinal.name != target.row_column
            || ordinal.kind != "bigint"
            || file.name != target.file_column
            || file.kind != "varchar"
            || action.name != ACTION
            || action.kind != "varchar"
        {
            return Err(invalid());
        }

        let mut seen = HashSet::new();
        let mut updated_count = 0;
        let mut removed = Vec::new();
        let mut retained = Vec::new();
        for (index, mut row) in result.rows.into_iter().enumerate() {
            if row.len() != expected_width {
                return Err(invalid());
            }
            if index == 0 {
                row.truncate(result.columns.len());
                retained.push(row);
                continue;
            }
            let position = take_position(&mut row, scanned)?;
            let action = row.pop().ok_or_else(invalid)?;
            if let Some(position) = &position {
                if !seen.insert((position.file.clone(), position.row)) {
                    return Err(WorkerFailure::failed(
                        "MERGE_TARGET_ROW_MULTIPLE_MATCHES: One MERGE target table row matched more than one source row",
                        scanned,
                    ));
                }
            }
            match (action.as_deref(), position) {
                (Some(KEEP), Some(_)) => {}
                (Some(UPDATE), Some(position)) => {
                    retained.push(row);
                    removed.push(position);
                    updated_count += 1;
                }
                (Some(INSERT), None) => {
                    retained.push(row);
                    updated_count += 1;
                }
                (Some(DELETE), Some(position)) => {
                    removed.push(position);
                    updated_count += 1;
                }
                _ => return Err(invalid()),
            }
        }
        result.rows = retained;
        Ok(MutationRows {
            result,
            updated: updated_count,
            removed,
        })
    }
}

impl<'a> Matched<'a> {
    fn parse(
        sql: &'a str,
        predicate: &'a str,
        tokens: &mut Tokens<'a>,
    ) -> Result<Self, WorkerFailure> {
        if consume(tokens, |token| token.word("DELETE")) {
            return Ok(Self {
                predicate,
                action: MatchedAction::Delete,
            });
        }
        expect(tokens, |token| token.word("UPDATE"), INVALID_CLAUSE)?;
        expect(tokens, |token| token.word("SET"), INVALID_CLAUSE)?;
        let mut assignments = BTreeMap::new();
        loop {
            let column = identifier(
                sql,
                tokens
                    .next()
                    .ok_or_else(|| WorkerFailure::failed(INVALID_CLAUSE, 0))?,
                INVALID_CLAUSE,
            )?;
            expect(tokens, |token| token.symbol(b'='), INVALID_CLAUSE)?;
            let value = fragment(
                sql,
                tokens,
                |token| token.symbol(b',') || token.word("WHEN"),
                INVALID_CLAUSE,
            )?;
            if assignments
                .insert(column.to_ascii_lowercase(), value)
                .is_some()
            {
                return Err(WorkerFailure::failed(
                    "Iceberg MERGE UPDATE repeats a column assignment",
                    0,
                ));
            }
            if !consume(tokens, |token| token.symbol(b',')) {
                break;
            }
        }
        Ok(Self {
            predicate,
            action: MatchedAction::Update(assignments),
        })
    }
}

impl<'a> Unmatched<'a> {
    fn parse(
        sql: &'a str,
        predicate: &'a str,
        tokens: &mut Tokens<'a>,
    ) -> Result<Self, WorkerFailure> {
        expect(tokens, |token| token.word("INSERT"), INVALID_CLAUSE)?;
        let columns = column_list(sql, tokens)?;
        expect(tokens, |token| token.word("VALUES"), INVALID_CLAUSE)?;
        expect(tokens, |token| token.symbol(b'('), INVALID_CLAUSE)?;
        let mut values = Vec::new();
        loop {
            values.push(fragment(
                sql,
                tokens,
                |token| token.symbol(b',') || token.symbol(b')'),
                INVALID_CLAUSE,
            )?);
            if !consume(tokens, |token| token.symbol(b',')) {
                break;
            }
        }
        expect(tokens, |token| token.symbol(b')'), INVALID_CLAUSE)?;
        Ok(Self {
            predicate,
            columns,
            values,
        })
    }

    fn field_values(
        &self,
        fields: &[iceberg::spec::NestedFieldRef],
    ) -> Result<BTreeMap<String, &'a str>, WorkerFailure> {
        let names = if self.columns.is_empty() {
            fields
                .iter()
                .map(|field| field.name.to_ascii_lowercase())
                .collect::<Vec<_>>()
        } else {
            self.columns
                .iter()
                .map(|name| name.to_ascii_lowercase())
                .collect::<Vec<_>>()
        };
        if names.len() != self.values.len()
            || names.iter().any(|name| {
                !fields
                    .iter()
                    .any(|field| field.name.eq_ignore_ascii_case(name))
            })
        {
            return Err(WorkerFailure::failed(
                "Iceberg MERGE INSERT columns do not match target and values",
                0,
            ));
        }
        Ok(names.into_iter().zip(self.values.iter().copied()).collect())
    }
}

fn alias(sql: &str, tokens: &mut Tokens<'_>) -> Result<String, WorkerFailure> {
    consume(tokens, |token| token.word("AS"));
    identifier(
        sql,
        tokens
            .next()
            .ok_or_else(|| WorkerFailure::failed(MERGE_FORM, 0))?,
        MERGE_FORM,
    )
}

fn column_list(sql: &str, tokens: &mut Tokens<'_>) -> Result<Vec<String>, WorkerFailure> {
    if !consume(tokens, |token| token.symbol(b'(')) {
        return Ok(Vec::new());
    }
    let mut columns = Vec::new();
    let mut unique = HashSet::new();
    loop {
        let column = identifier(
            sql,
            tokens
                .next()
                .ok_or_else(|| WorkerFailure::failed(MERGE_FORM, 0))?,
            MERGE_FORM,
        )?;
        if !unique.insert(column.to_ascii_lowercase()) {
            return Err(WorkerFailure::failed(
                "Iceberg MERGE column list contains duplicates",
                0,
            ));
        }
        columns.push(column);
        if !consume(tokens, |token| token.symbol(b',')) {
            break;
        }
    }
    expect(tokens, |token| token.symbol(b')'), MERGE_FORM)?;
    Ok(columns)
}

fn consume(
    tokens: &mut Tokens<'_>,
    predicate: impl FnOnce(&parameters::Token<'_>) -> bool,
) -> bool {
    if tokens.peek().is_some_and(predicate) {
        tokens.next();
        true
    } else {
        false
    }
}

fn expect(
    tokens: &mut Tokens<'_>,
    predicate: impl FnOnce(&parameters::Token<'_>) -> bool,
    message: &'static str,
) -> Result<(), WorkerFailure> {
    consume(tokens, predicate)
        .then_some(())
        .ok_or_else(|| WorkerFailure::failed(message, 0))
}

fn fragment<'a>(
    sql: &'a str,
    tokens: &mut Tokens<'a>,
    stop: impl Fn(&parameters::Token<'_>) -> bool,
    message: &'static str,
) -> Result<&'a str, WorkerFailure> {
    let invalid = || WorkerFailure::failed(message, 0);
    let mut first = None;
    let mut last = None;
    let mut brackets = Vec::new();
    let mut cases = 0_usize;
    let mut escape_prefix = None;
    while let Some(token) = tokens.peek() {
        if brackets.is_empty() && cases == 0 && stop(token) {
            break;
        }
        if escape_prefix == Some(token.start) && sql.as_bytes().get(token.start) == Some(&b'\'') {
            return Err(WorkerFailure::failed(
                "Iceberg MERGE does not support escape string literals",
                0,
            ));
        }
        escape_prefix = token.word("E").then_some(token.end);
        if token.word("CASE") {
            cases += 1;
        } else if token.word("END") {
            cases = cases.checked_sub(1).ok_or_else(invalid)?;
        }
        match [b'(', b'[', b'{', b')', b']', b'}']
            .into_iter()
            .find(|symbol| token.symbol(*symbol))
        {
            Some(b'(') => brackets.push(b')'),
            Some(b'[') => brackets.push(b']'),
            Some(b'{') => brackets.push(b'}'),
            Some(closing) if brackets.pop() != Some(closing) => return Err(invalid()),
            _ => {}
        }
        first.get_or_insert(token.start);
        last = Some(token.end);
        tokens.next();
    }
    if !brackets.is_empty() || cases != 0 {
        return Err(invalid());
    }
    first
        .zip(last)
        .and_then(|(start, end)| sql.get(start..end))
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, PrimitiveType, Schema, Type};

    const FILE_COLUMN: &str = "lc_file";
    const ROW_COLUMN: &str = "lc_row";
    const FILE_A: &str = "s3://bucket/data/a.parquet";
    const FILE_B: &str = "s3://bucket/data/b.parquet";
    const INSERT_OR_UPDATE: &str =
        "MERGE INTO lake.items AS t USING (VALUES (1, 3)) AS s (id, amount)
        ON (t.id = s.id)
        WHEN MATCHED AND CASE WHEN t.amount IS NULL THEN TRUE ELSE t.amount <> s.amount END
            THEN UPDATE SET amount = s.amount
        WHEN NOT MATCHED THEN INSERT (id, amount) VALUES (s.id, s.amount)";

    fn schema() -> Schema {
        Schema::builder()
            .with_fields([
                NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
                NestedField::optional(2, "amount", Type::Primitive(PrimitiveType::Long)).into(),
            ])
            .build()
            .unwrap()
    }

    fn target() -> duckdb::MutationTarget<'static> {
        duckdb::MutationTarget {
            database: "lake",
            table: "items",
            relation: "lc_target",
            file_column: FILE_COLUMN,
            row_column: ROW_COLUMN,
            expected_metadata: "s3://bucket/metadata.json",
            allow_values: true,
        }
    }

    fn parse(sql: &str) -> Merge<'_> {
        let Mutation::Merge(merge) = Statement::parse(sql, None).unwrap().mutation else {
            panic!("fixture must be a MERGE");
        };
        merge
    }

    fn result(rows: &[[Option<&str>; 4]]) -> QueryResult {
        let columns = [
            ("lc_c0", "bigint"),
            (ACTION, "varchar"),
            (FILE_COLUMN, "varchar"),
            (ROW_COLUMN, "bigint"),
        ];
        QueryResult {
            columns: columns
                .iter()
                .map(|(name, kind)| ResultColumn {
                    name: (*name).into(),
                    kind,
                })
                .collect(),
            rows: std::iter::once(columns.map(|(name, _)| Some(name)))
                .chain(rows.iter().copied())
                .map(|row| {
                    row.into_iter()
                        .map(|value| value.map(str::to_owned))
                        .collect()
                })
                .collect(),
        }
    }

    #[test]
    fn merge_duplicate_matches_use_file_and_physical_position_even_without_an_action() {
        let statement = parse(INSERT_OR_UPDATE);
        let duplicate = result(&[
            [Some("1"), Some(UPDATE), Some(FILE_A), Some("0")],
            [None, Some(KEEP), Some(FILE_A), Some("0")],
        ]);
        let rejected = statement.project(duplicate, 0, &target());
        assert!(
            matches!(rejected, Err(WorkerFailure::Failed { reason, .. }) if reason.contains("MERGE_TARGET_ROW_MULTIPLE_MATCHES"))
        );

        let distinct = result(&[
            [Some("1"), Some(UPDATE), Some(FILE_A), Some("0")],
            [None, Some(KEEP), Some(FILE_B), Some("0")],
        ]);
        let rows = statement.project(distinct, 0, &target()).unwrap();
        assert_eq!(rows.updated, 1);
        assert_eq!(
            rows.result.rows,
            vec![vec![Some("lc_c0".into())], vec![Some("1".into())]]
        );
        assert_eq!(rows.removed.len(), 1);
        assert_eq!(
            (rows.removed[0].file.as_str(), rows.removed[0].row),
            (FILE_A, 0)
        );
    }

    #[test]
    fn merge_rejects_unauthorized_syntax_before_lowering() {
        for sql in [
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN DELETE WHEN MATCHED AND FALSE THEN DELETE",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN NOT MATCHED THEN DELETE",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN UPDATE SET amount=1 WHEN MATCHED THEN UPDATE SET amount=2",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN NOT MATCHED THEN INSERT (id, id) VALUES (1, 2)",
            "MERGE INTO lake.items t USING (SELECT E'1') s ON TRUE WHEN MATCHED THEN UPDATE SET amount=1",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN UPDATE SET amount=(s.id",
        ] {
            assert!(Statement::parse(sql, None).is_err(), "{sql}");
        }
    }

    fn duckdb(script: &str) -> Option<Value> {
        let Some(executable) = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN") else {
            eprintln!("Set LOCALLYCLOUD_TEST_DUCKDB_BIN to validate real DuckDB MERGE lowering");
            return None;
        };
        let output = std::process::Command::new(executable)
            .args(["-no-init", "-bail", "-batch", "-json", "-c", script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Some(serde_json::from_slice(&output.stdout).unwrap())
    }

    #[test]
    fn merge_lowers_to_real_duckdb_insert_then_update() {
        let first = INSERT_OR_UPDATE.replace("(1, 3)", "(1, 2)");
        let insert = parse(&first).select("items", &schema(), &target()).unwrap();
        let update = parse(INSERT_OR_UPDATE)
            .select("items", &schema(), &target())
            .unwrap();
        let script = format!(
            "CREATE TABLE lc_target(id BIGINT, amount BIGINT, {FILE_COLUMN} VARCHAR, {ROW_COLUMN} BIGINT);
             INSERT INTO lc_target SELECT lc_c0, lc_c1, '{FILE_A}', 0 FROM ({insert});
             SELECT * FROM ({update});"
        );
        if let Some(rows) = duckdb(&script) {
            assert_eq!(
                rows,
                json!([{"lc_c0": 1, "lc_c1": 3, (ACTION): UPDATE, (FILE_COLUMN): FILE_A, (ROW_COLUMN): 0}])
            );
        }
    }

    #[test]
    fn merge_delete_projects_physical_positions_without_replacement_data() {
        let statement = parse(
            "MERGE INTO lake.items t USING (VALUES (1), (2)) s (id)
             ON t.id = s.id WHEN MATCHED THEN DELETE",
        );
        let result = result(&[
            [None, Some(DELETE), Some(FILE_A), Some("0")],
            [None, Some(DELETE), Some(FILE_B), Some("0")],
        ]);
        let actual = statement.project(result, 0, &target()).unwrap();
        assert_eq!(actual.result.rows, vec![vec![Some("lc_c0".into())]]);
        assert_eq!(actual.updated, 2);
        assert_eq!(
            actual
                .removed
                .iter()
                .map(|delete| (delete.file.as_str(), delete.row))
                .collect::<Vec<_>>(),
            vec![(FILE_A, 0), (FILE_B, 0)],
        );
    }

    #[test]
    fn merge_lowers_ordered_delete_update_and_insert_to_real_duckdb() {
        let statement = parse(
            "MERGE INTO lake.items t USING (VALUES (1, 0), (2, 15), (3, 20)) AS s (id, amount)
             ON t.id = s.id
             WHEN MATCHED AND s.amount = 0 THEN DELETE
             WHEN MATCHED THEN UPDATE SET amount = s.amount
             WHEN NOT MATCHED THEN INSERT (id, amount) VALUES (s.id, s.amount)",
        );
        let select = statement.select("items", &schema(), &target()).unwrap();
        let script = format!(
            "CREATE TABLE lc_target(id BIGINT, amount BIGINT, {FILE_COLUMN} VARCHAR, {ROW_COLUMN} BIGINT);
             INSERT INTO lc_target VALUES (1, 5, '{FILE_A}', 3), (2, 10, '{FILE_A}', 8), (4, 40, '{FILE_B}', 0);
             SELECT * FROM ({select}) ORDER BY lc_c0 NULLS FIRST;"
        );
        if let Some(rows) = duckdb(&script) {
            assert_eq!(
                rows,
                json!([
                    {"lc_c0": null, "lc_c1": null, (ACTION): DELETE, (FILE_COLUMN): FILE_A, (ROW_COLUMN): 3},
                    {"lc_c0": 2, "lc_c1": 15, (ACTION): UPDATE, (FILE_COLUMN): FILE_A, (ROW_COLUMN): 8},
                    {"lc_c0": 3, "lc_c1": 20, (ACTION): INSERT, (FILE_COLUMN): null, (ROW_COLUMN): null}
                ])
            );
        }
    }
}
