//! Copy-on-write planning for a single matched UPDATE and a single unmatched INSERT.
//! https://docs.aws.amazon.com/athena/latest/ug/merge-into-statement.html

use super::*;
use std::collections::HashSet;

pub(super) const MERGE_FORM: &str =
    "Local Athena Iceberg MERGE requires a parenthesized SELECT or VALUES source with an alias";
const INVALID_CLAUSE: &str =
    "Local Athena Iceberg MERGE supports one WHEN MATCHED UPDATE and one WHEN NOT MATCHED INSERT";
const UPDATED: &str = "_locallycloud_merge_updated";
const TARGET_ORDINAL: &str = "_locallycloud_merge_ordinal";

pub(super) struct Merge<'a> {
    target_alias: Option<String>,
    source_alias: String,
    source_columns: Vec<String>,
    source: &'a str,
    predicate: &'a str,
    matched: Option<Matched<'a>>,
    unmatched: Option<Unmatched<'a>>,
}

struct Matched<'a> {
    predicate: &'a str,
    assignments: BTreeMap<String, &'a str>,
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

        let mut matched = None;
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
            match (not_matched, matched.is_none(), unmatched.is_none()) {
                (false, true, _) => matched = Some(Matched::parse(sql, guard, &mut tokens)?),
                (true, _, true) => unmatched = Some(Unmatched::parse(sql, guard, &mut tokens)?),
                _ => return Err(WorkerFailure::failed(INVALID_CLAUSE, 0)),
            }
        }
        if matched.is_none() && unmatched.is_none() {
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
        database: &str,
        table: &str,
        schema: &iceberg::spec::Schema,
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
        let ordinal = format!("lc_{}", Uuid::new_v4().simple());
        let present = format!("lc_{}", Uuid::new_v4().simple());
        let flags = format!("lc_{}", Uuid::new_v4().simple());
        let target_row = format!("{target}.{ordinal}");
        let insert_guard = self
            .unmatched
            .as_ref()
            .map_or("FALSE", |insert| insert.predicate);
        let update_guard = self
            .matched
            .as_ref()
            .map_or("FALSE", |update| update.predicate);
        let update = format!(
            "CASE WHEN {target_row} IS NOT NULL AND {source}.{present} IS TRUE THEN ({update_guard}) IS TRUE ELSE FALSE END"
        );
        let insert =
            format!("CASE WHEN {target_row} IS NULL THEN ({insert_guard}) IS TRUE ELSE FALSE END");

        let fields = schema.as_struct().fields();
        let insert_values = self
            .unmatched
            .as_ref()
            .map(|insert| insert.field_values(fields))
            .transpose()?
            .unwrap_or_default();
        if self.matched.as_ref().is_some_and(|update| {
            update.assignments.keys().any(|column| {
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
                let updated = self
                    .matched
                    .as_ref()
                    .and_then(|branch| branch.assignments.get(&column));
                let mut clauses = String::new();
                if self.unmatched.is_some() {
                    let inserted = insert_values.get(&column).copied().unwrap_or("NULL");
                    clauses.push_str(&format!("WHEN {target_row} IS NULL THEN ({inserted}) "));
                }
                if let Some(updated) = updated {
                    clauses.push_str(&format!("WHEN {flags}.did_update THEN ({updated}) "));
                }
                let projection = if clauses.is_empty() {
                    current
                } else {
                    format!("CASE {clauses}ELSE {current} END")
                };
                format!("{projection} AS lc_c{index}")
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
        let destination = format!("{}.{}", sql_identifier(database), sql_identifier(table));
        Ok(format!(
            "SELECT {output}, {flags}.did_update OR {flags}.did_insert AS {UPDATED}, {target_row} AS {TARGET_ORDINAL} \
             FROM (SELECT *, row_number() OVER () AS {ordinal} FROM {destination}) AS {target} \
             FULL OUTER JOIN (SELECT *, TRUE AS {present} FROM ({}) AS lc_source{source_names}) AS {source} \
             ON ({}) CROSS JOIN LATERAL (SELECT {update} AS did_update, {insert} AS did_insert) AS {flags} \
             WHERE {target_row} IS NOT NULL OR {flags}.did_insert",
            self.source, self.predicate,
        ))
    }

    pub(super) fn project(
        &self,
        mut result: QueryResult,
        scanned: u64,
    ) -> Result<(QueryResult, u64), WorkerFailure> {
        let invalid =
            || WorkerFailure::failed("Iceberg MERGE returned invalid mutation markers", scanned);
        let ordinal = result.columns.pop().ok_or_else(invalid)?;
        let updated = result.columns.pop().ok_or_else(invalid)?;
        if ordinal.name != TARGET_ORDINAL
            || ordinal.kind != "bigint"
            || updated.name != UPDATED
            || updated.kind != "boolean"
        {
            return Err(invalid());
        }

        let mut seen = HashSet::new();
        let mut updated_count = 0;
        for (index, row) in result.rows.iter_mut().enumerate() {
            let ordinal = row.pop().ok_or_else(invalid)?;
            let changed = row.pop().ok_or_else(invalid)?;
            if index == 0 {
                continue;
            }
            if let Some(ordinal) = ordinal {
                let ordinal = ordinal
                    .parse::<u64>()
                    .ok()
                    .filter(|ordinal| *ordinal > 0)
                    .ok_or_else(invalid)?;
                if !seen.insert(ordinal) {
                    return Err(WorkerFailure::failed(
                        "MERGE_TARGET_ROW_MULTIPLE_MATCHES: One MERGE target table row matched more than one source row",
                        scanned,
                    ));
                }
            }
            match changed.as_deref() {
                Some("true") => updated_count += 1,
                Some("false") => {}
                _ => return Err(invalid()),
            }
        }
        Ok((result, updated_count))
    }
}

impl<'a> Matched<'a> {
    fn parse(
        sql: &'a str,
        predicate: &'a str,
        tokens: &mut Tokens<'a>,
    ) -> Result<Self, WorkerFailure> {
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
            assignments,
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

    #[test]
    fn merge_rejects_multiple_source_matches_even_when_one_guard_does_not_apply() {
        let statement = Statement::parse(INSERT_OR_UPDATE, None).unwrap();
        let result = QueryResult {
            columns: vec![
                ResultColumn {
                    name: "lc_c0".into(),
                    kind: "bigint",
                },
                ResultColumn {
                    name: UPDATED.into(),
                    kind: "boolean",
                },
                ResultColumn {
                    name: TARGET_ORDINAL.into(),
                    kind: "bigint",
                },
            ],
            rows: vec![
                vec![
                    Some("lc_c0".into()),
                    Some(UPDATED.into()),
                    Some(TARGET_ORDINAL.into()),
                ],
                vec![Some("1".into()), Some("true".into()), Some("3".into())],
                vec![Some("1".into()), Some("false".into()), Some("3".into())],
            ],
        };
        let result = statement.project(result, 0);
        assert!(
            matches!(result, Err(WorkerFailure::Failed { reason, .. }) if reason.contains("MERGE_TARGET_ROW_MULTIPLE_MATCHES"))
        );
    }

    #[test]
    fn merge_rejects_unauthorized_syntax_before_lowering() {
        for sql in [
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN DELETE",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN UPDATE SET amount=1 WHEN MATCHED THEN UPDATE SET amount=2",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN NOT MATCHED THEN INSERT (id, id) VALUES (1, 2)",
            "MERGE INTO lake.items t USING (SELECT E'1') s ON TRUE WHEN MATCHED THEN UPDATE SET amount=1",
            "MERGE INTO lake.items t USING (SELECT 1 AS id) s ON TRUE WHEN MATCHED THEN UPDATE SET amount=(s.id",
        ] {
            assert!(Statement::parse(sql, None).is_err(), "{sql}");
        }
    }

    #[test]
    fn merge_lowers_to_real_duckdb_insert_then_update() {
        let Some(executable) = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN") else {
            eprintln!("Set LOCALLYCLOUD_TEST_DUCKDB_BIN to validate real DuckDB MERGE lowering");
            return;
        };
        let first = INSERT_OR_UPDATE.replace("(1, 3)", "(1, 2)");
        let select = |sql| {
            Statement::parse(sql, None)
                .unwrap()
                .select(&schema())
                .unwrap()
                .into_owned()
        };
        let insert = select(&first);
        let update = select(INSERT_OR_UPDATE);
        let script = format!(
            "CREATE SCHEMA lake; CREATE TABLE lake.items(id BIGINT, amount BIGINT);
             INSERT INTO lake.items SELECT lc_c0, lc_c1 FROM ({insert});
             SELECT lc_c0, lc_c1, {UPDATED}, {TARGET_ORDINAL} FROM ({update});"
        );
        let output = std::process::Command::new(executable)
            .args(["-no-init", "-bail", "-batch", "-json", "-c", &script])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let rows: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            rows,
            json!([{"lc_c0": 1, "lc_c1": 3, (UPDATED): true, (TARGET_ORDINAL): 1}])
        );
    }
}
