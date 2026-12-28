//! Parse the Iceberg mutation envelope before lowering its expressions to a read-only SELECT.
use super::*;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::iter::Peekable;

mod insert;
mod merge;

const UPDATE_FORM: &str =
    "Local Athena Iceberg UPDATE requires UPDATE table SET column = expression [WHERE predicate]";
const DELETE_FORM: &str =
    "Local Athena Iceberg DELETE requires DELETE FROM table [WHERE predicate]";
const MUTATION_DATABASE: &str = "Iceberg DML requires a database";
const UPDATED_COLUMN: &str = "_locallycloud_updated";

pub(super) struct Statement<'a> {
    pub database: String,
    pub table: String,
    mutation: Mutation<'a>,
}

enum Mutation<'a> {
    Insert(insert::Insert<'a>),
    Update(Update<'a>),
    Delete(&'a str),
    Merge(merge::Merge<'a>),
}

struct Update<'a> {
    assignments: BTreeMap<String, &'a str>,
    predicate: &'a str,
}

impl<'a> Statement<'a> {
    pub fn parse(sql: &'a str, default_database: Option<&str>) -> Result<Self, WorkerFailure> {
        let (mut tokens, _) = parameters::tokens(sql)
            .map_err(|_| WorkerFailure::failed("Invalid SQL tokens in Iceberg DML", 0))?;
        if tokens.last().is_some_and(|token| token.symbol(b';')) {
            tokens.pop();
        }
        if tokens.iter().any(|token| token.symbol(b';')) {
            return Err(WorkerFailure::failed(
                "Iceberg DML requires exactly one statement",
                0,
            ));
        }
        let end = tokens.last().map(|token| token.end);
        let mut tokens = tokens.into_iter().peekable();
        let verb = tokens
            .next()
            .ok_or_else(|| WorkerFailure::failed("Iceberg DML statement is empty", 0))?;
        let (database, table, mutation) = if verb.word("INSERT") {
            if !tokens.next().is_some_and(|token| token.word("INTO")) {
                return Err(WorkerFailure::failed(insert::INSERT_FORM, 0));
            }
            let (database, table) =
                table_name(sql, &mut tokens, default_database, insert::INSERT_FORM)?;
            (
                database,
                table,
                Mutation::Insert(insert::Insert::parse(sql, tokens, end)?),
            )
        } else if verb.word("UPDATE") {
            let (database, table) = table_name(sql, &mut tokens, default_database, UPDATE_FORM)?;
            (
                database,
                table,
                Mutation::Update(Update::parse(sql, tokens)?),
            )
        } else if verb.word("DELETE") {
            // https://docs.aws.amazon.com/athena/latest/ug/delete-statement.html
            if !tokens.next().is_some_and(|token| token.word("FROM")) {
                return Err(WorkerFailure::failed(DELETE_FORM, 0));
            }
            let (database, table) = table_name(sql, &mut tokens, default_database, DELETE_FORM)?;
            let predicate = match tokens.next() {
                Some(token) if token.word("WHERE") => {
                    expression(sql, &mut tokens, false, DELETE_FORM)?
                }
                None => "TRUE",
                Some(_) => return Err(WorkerFailure::failed(DELETE_FORM, 0)),
            };
            (database, table, Mutation::Delete(predicate))
        } else if verb.word("MERGE") {
            if !tokens.next().is_some_and(|token| token.word("INTO")) {
                return Err(WorkerFailure::failed(merge::MERGE_FORM, 0));
            }
            let (database, table) =
                table_name(sql, &mut tokens, default_database, merge::MERGE_FORM)?;
            (
                database,
                table,
                Mutation::Merge(merge::Merge::parse(sql, tokens)?),
            )
        } else {
            return Err(WorkerFailure::failed(
                "Iceberg DML is not supported for this statement",
                0,
            ));
        };
        Ok(Self {
            database,
            table,
            mutation,
        })
    }

    fn select(
        &self,
        schema: &iceberg::spec::Schema,
        target: &duckdb::MutationTarget<'_>,
    ) -> Result<Cow<'a, str>, WorkerFailure> {
        let select = match &self.mutation {
            Mutation::Insert(insert) => Cow::Borrowed(insert.source_sql()),
            Mutation::Update(update) => Cow::Owned(update.select(&self.table, schema, target)?),
            Mutation::Delete(predicate) => {
                let columns = schema
                    .as_struct()
                    .fields()
                    .iter()
                    .enumerate()
                    .map(|(index, field)| format!("{} AS lc_c{index}", sql_identifier(&field.name)))
                    .collect::<Vec<_>>()
                    .join(", ");
                Cow::Owned(format!(
                    "SELECT {columns}, ({predicate}) IS TRUE AS {UPDATED_COLUMN}, {}, {} FROM {} AS {}",
                    sql_identifier(target.file_column),
                    sql_identifier(target.row_column),
                    sql_identifier(target.relation),
                    sql_identifier(&self.table),
                ))
            }
            Mutation::Merge(merge) => Cow::Owned(merge.select(&self.table, schema, target)?),
        };
        Ok(select)
    }

    pub async fn read(
        &self,
        access: duckdb::QueryAccess<'_>,
        schema: &iceberg::spec::Schema,
        database: Option<&str>,
        expected_metadata: &str,
        initial_scanned: u64,
        engine: &dyn IcebergQueryEngine,
    ) -> Result<(MutationRows, u64, FilePartitions), WorkerFailure> {
        let relation = format!("lc_{}", Uuid::new_v4().simple());
        let file_column = format!("lc_{}", Uuid::new_v4().simple());
        let row_column = format!("lc_{}", Uuid::new_v4().simple());
        let target = duckdb::MutationTarget {
            database: &self.database,
            table: &self.table,
            expected_metadata,
            relation: &relation,
            file_column: &file_column,
            row_column: &row_column,
            allow_values: matches!(self.mutation, Mutation::Merge(_)),
        };
        let select = self.select(schema, &target)?;
        let (result, scanned, partitions) = match &self.mutation {
            Mutation::Insert(insert) => {
                let (result, scanned) = insert.read(engine, access, database).await?;
                let result =
                    insert.align(result, schema, initial_scanned.saturating_add(scanned))?;
                (result, scanned, FilePartitions::new())
            }
            Mutation::Merge(_) | Mutation::Update(_) | Mutation::Delete(_) => {
                let query = engine
                    .query_mutation(access, &select, database, target)
                    .await?;
                (query.result, query.scanned, query.partitions)
            }
        };
        let scanned = initial_scanned
            .checked_add(scanned)
            .filter(|total| *total <= SCAN_LIMIT)
            .ok_or_else(|| {
                WorkerFailure::failed("Query exceeded the local scan limit", initial_scanned)
            })?;
        Ok((self.project(result, scanned, &target)?, scanned, partitions))
    }

    pub fn operation(&self) -> Operation {
        match &self.mutation {
            Mutation::Insert(_) => Operation::Append,
            Mutation::Delete(_) => Operation::Delete,
            Mutation::Update(_) | Mutation::Merge(_) => Operation::Overwrite,
        }
    }

    pub fn project(
        &self,
        result: QueryResult,
        scanned: u64,
        target: &duckdb::MutationTarget<'_>,
    ) -> Result<MutationRows, WorkerFailure> {
        match &self.mutation {
            Mutation::Insert(_) => {
                let updated = result.rows.len().saturating_sub(1) as u64;
                Ok(MutationRows {
                    result,
                    updated,
                    removed: Vec::new(),
                })
            }
            Mutation::Update(_) => AffectedRows::Replace.project(result, scanned, target),
            Mutation::Delete(_) => AffectedRows::Remove.project(result, scanned, target),
            Mutation::Merge(merge) => merge.project(result, scanned, target),
        }
    }
}

enum AffectedRows {
    Replace,
    Remove,
}

impl AffectedRows {
    fn project(
        self,
        mut result: QueryResult,
        scanned: u64,
        target: &duckdb::MutationTarget<'_>,
    ) -> Result<MutationRows, WorkerFailure> {
        let invalid =
            || WorkerFailure::failed("Iceberg mutation returned invalid row markers", scanned);
        if result
            .columns
            .pop()
            .is_none_or(|c| c.name != target.row_column)
            || result
                .columns
                .pop()
                .is_none_or(|c| c.name != target.file_column)
        {
            return Err(invalid());
        }
        let marker = result
            .columns
            .pop()
            .filter(|column| column.name == UPDATED_COLUMN && column.kind == "boolean");
        if marker.is_none() {
            return Err(invalid());
        }
        let mut input = result.rows.into_iter();
        let mut header = input.next().ok_or_else(invalid)?;
        let header_width = header.len().checked_sub(3).ok_or_else(invalid)?;
        header.truncate(header_width);
        let mut added = vec![header];
        let mut removed = Vec::new();
        for mut row in input {
            let position = take_position(&mut row, scanned)?.ok_or_else(invalid)?;
            let affected = match row.pop().flatten().as_deref() {
                Some("true") => true,
                Some("false") => false,
                _ => return Err(invalid()),
            };
            if affected {
                removed.push(position);
                if matches!(self, Self::Replace) {
                    added.push(row);
                }
            }
        }
        result.rows = added;
        Ok(MutationRows {
            result,
            updated: removed.len() as u64,
            removed,
        })
    }
}

type Tokens<'a> = Peekable<std::vec::IntoIter<parameters::Token<'a>>>;

fn column_list(
    sql: &str,
    tokens: &mut Tokens<'_>,
    form: &'static str,
    duplicate: &'static str,
) -> Result<Vec<String>, WorkerFailure> {
    let invalid = || WorkerFailure::failed(form, 0);
    if !consume(tokens, |token| token.symbol(b'(')) {
        return Ok(Vec::new());
    }
    let mut columns = Vec::new();
    let mut unique = HashSet::new();
    loop {
        let column = identifier(sql, tokens.next().ok_or_else(invalid)?, form)?;
        if !unique.insert(column.to_ascii_lowercase()) {
            return Err(WorkerFailure::failed(duplicate, 0));
        }
        columns.push(column);
        if !consume(tokens, |token| token.symbol(b',')) {
            break;
        }
    }
    expect(tokens, |token| token.symbol(b')'), form)?;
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

impl<'a> Update<'a> {
    fn parse(sql: &'a str, mut tokens: Tokens<'a>) -> Result<Self, WorkerFailure> {
        let invalid = || WorkerFailure::failed(UPDATE_FORM, 0);
        if !tokens.next().is_some_and(|token| token.word("SET")) {
            return Err(invalid());
        }
        let mut assignments = BTreeMap::new();
        let predicate = loop {
            let column = identifier(sql, tokens.next().ok_or_else(invalid)?, UPDATE_FORM)?;
            if !tokens.next().is_some_and(|token| token.symbol(b'=')) {
                return Err(invalid());
            }
            let value = expression(sql, &mut tokens, true, UPDATE_FORM)?;
            if assignments
                .insert(column.to_ascii_lowercase(), value)
                .is_some()
            {
                return Err(WorkerFailure::failed(
                    "Iceberg UPDATE repeats a column assignment",
                    0,
                ));
            }
            let Some(separator) = tokens.next() else {
                break "TRUE";
            };
            if separator.word("WHERE") {
                break expression(sql, &mut tokens, false, UPDATE_FORM)?;
            }
            if !separator.symbol(b',') {
                return Err(invalid());
            }
        };
        Ok(Self {
            assignments,
            predicate,
        })
    }

    fn select(
        &self,
        table: &str,
        schema: &iceberg::spec::Schema,
        target: &duckdb::MutationTarget<'_>,
    ) -> Result<String, WorkerFailure> {
        let fields = schema.as_struct().fields();
        if self.assignments.keys().any(|column| {
            !fields
                .iter()
                .any(|field| field.name.eq_ignore_ascii_case(column))
        }) {
            return Err(WorkerFailure::failed(
                "Iceberg UPDATE refers to an unknown column",
                0,
            ));
        }
        let flag = format!("lc_{}", Uuid::new_v4().simple());
        let columns = fields
            .iter()
            .enumerate()
            .map(|(index, field)| {
                let name = sql_identifier(&field.name);
                match self.assignments.get(&field.name.to_ascii_lowercase()) {
                    Some(value) => {
                        format!("CASE WHEN {flag} THEN ({value}) ELSE {name} END AS lc_c{index}")
                    }
                    None => format!("{name} AS lc_c{index}"),
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        let table = sql_identifier(table);
        Ok(format!(
            "SELECT {columns}, {flag} AS {UPDATED_COLUMN}, {}, {} FROM (SELECT *, ({}) IS TRUE AS {flag} FROM {} AS {table}) AS {table}",
            sql_identifier(target.file_column),
            sql_identifier(target.row_column),
            self.predicate,
            sql_identifier(target.relation),
        ))
    }
}

fn expression<'a>(
    sql: &'a str,
    tokens: &mut Tokens<'a>,
    assignment: bool,
    form: &str,
) -> Result<&'a str, WorkerFailure> {
    let invalid = || WorkerFailure::failed(form, 0);
    let mut depth = 0usize;
    let mut first = None;
    let mut end = None;
    while let Some(token) = tokens.peek() {
        if depth == 0 && assignment && (token.symbol(b',') || token.word("WHERE")) {
            break;
        }
        if token.symbol(b'(') {
            depth += 1;
        }
        if token.symbol(b')') {
            depth = depth.checked_sub(1).ok_or_else(invalid)?;
        }
        first.get_or_insert(token.start);
        end = Some(token.end);
        tokens.next();
    }
    if depth != 0 {
        return Err(invalid());
    }
    first
        .zip(end)
        .and_then(|(start, end)| sql.get(start..end))
        .ok_or_else(invalid)
}

fn table_name(
    sql: &str,
    tokens: &mut Tokens<'_>,
    default_database: Option<&str>,
    form: &str,
) -> Result<(String, String), WorkerFailure> {
    let invalid = || WorkerFailure::failed(form, 0);
    let first = identifier(sql, tokens.next().ok_or_else(invalid)?, form)?;
    if tokens.peek().is_some_and(|token| token.symbol(b'.')) {
        tokens.next();
        return Ok((
            first,
            identifier(sql, tokens.next().ok_or_else(invalid)?, form)?,
        ));
    }
    let database = default_database
        .filter(|name| valid_name(name))
        .ok_or_else(|| WorkerFailure::failed(MUTATION_DATABASE, 0))?;
    Ok((database.to_owned(), first))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn identifier(
    sql: &str,
    token: parameters::Token<'_>,
    form: &str,
) -> Result<String, WorkerFailure> {
    let name = sql
        .get(token.start..token.end)
        .ok_or_else(|| WorkerFailure::failed(form, 0))?;
    if let Some(quoted) = name
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .filter(|value| valid_name(value))
    {
        return Ok(quoted.to_owned());
    }
    if valid_name(name)
        && name
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
    {
        return Ok(name.to_ascii_lowercase());
    }
    Err(WorkerFailure::failed(form, 0))
}

fn sql_identifier(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, PrimitiveType, Schema, Type};

    const TARGET: duckdb::MutationTarget<'_> = duckdb::MutationTarget {
        database: "lake",
        table: "items",
        relation: "lc_target",
        file_column: "lc_file",
        row_column: "lc_row",
        expected_metadata: "s3://analytics-data/items/metadata/v1.json",
        allow_values: false,
    };

    #[test]
    fn update_uses_one_target_predicate_and_rejects_multiple_statements() {
        let schema = Schema::builder()
            .with_fields([
                NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
                NestedField::optional(2, "tag", Type::Primitive(PrimitiveType::String)).into(),
            ])
            .build()
            .unwrap();
        let update = Statement::parse(
            "UPDATE \"lake\".items SET id = id + 1, tag = concat('a,b', tag) WHERE id < 42;",
            None,
        )
        .unwrap();
        let select = update.select(&schema, &TARGET).unwrap();
        assert_eq!(select.matches("id < 42").count(), 1);
        assert!(select.contains("concat('a,b', tag)"));
        assert!(select.contains("FROM \"lc_target\" AS \"items\""));
        assert!(Statement::parse("UPDATE lake.items SET id = 1; SELECT 1", None).is_err());
        assert!(Statement::parse("UPDATE lake.items SET id = 1), tag = 'x'", None).is_err());
        assert!(Statement::parse("UPDATE lake.items SET id = 1, ID = 2", None).is_err());
    }

    #[test]
    fn delete_keeps_rows_where_the_predicate_is_false_or_null() {
        let schema = Schema::builder()
            .with_fields([
                NestedField::optional(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
            ])
            .build()
            .unwrap();
        let statement = Statement::parse("DELETE FROM events WHERE id = 42", Some("lake")).unwrap();
        assert_eq!(
            statement.select(&schema, &TARGET).unwrap(),
            "SELECT \"id\" AS lc_c0, (id = 42) IS TRUE AS _locallycloud_updated, \"lc_file\", \"lc_row\" FROM \"lc_target\" AS \"events\"",
        );
        let all = Statement::parse("DELETE FROM lake.events", None).unwrap();
        assert!(all
            .select(&schema, &TARGET)
            .unwrap()
            .contains("(TRUE) IS TRUE"));

        let file = "s3://analytics-data/items/data/input.parquet";
        let result = |flags: [&str; 2]| QueryResult {
            columns: vec![
                ResultColumn {
                    name: "id".into(),
                    kind: "bigint",
                },
                ResultColumn {
                    name: UPDATED_COLUMN.into(),
                    kind: "boolean",
                },
                ResultColumn {
                    name: "lc_file".into(),
                    kind: "varchar",
                },
                ResultColumn {
                    name: "lc_row".into(),
                    kind: "bigint",
                },
            ],
            rows: vec![
                vec![
                    Some("id".into()),
                    Some(UPDATED_COLUMN.into()),
                    Some("lc_file".into()),
                    Some("lc_row".into()),
                ],
                vec![
                    Some("42".into()),
                    Some(flags[0].into()),
                    Some(file.into()),
                    Some("0".into()),
                ],
                vec![
                    None,
                    Some(flags[1].into()),
                    Some(file.into()),
                    Some("1".into()),
                ],
            ],
        };
        let deleted = statement
            .project(result(["true", "false"]), 0, &TARGET)
            .unwrap();
        assert_eq!(deleted.updated, 1);
        assert_eq!(deleted.result.rows, [vec![Some("id".into())]]);
        assert_eq!(
            deleted.removed,
            [PositionDelete {
                file: file.into(),
                row: 0
            }]
        );
        let retained = statement
            .project(result(["false", "false"]), 0, &TARGET)
            .unwrap();
        assert_eq!(retained.updated, 0);
        assert!(retained.removed.is_empty());
        let deleted = all.project(result(["true", "true"]), 0, &TARGET).unwrap();
        assert_eq!(deleted.updated, 2);
        assert_eq!(deleted.removed.len(), 2);
        assert_eq!(deleted.result.rows.len(), 1);

        for invalid in [
            "DELETE events",
            "DELETE FROM lake.events WHERE",
            "DELETE FROM lake.events LIMIT 1",
            "DELETE FROM lake.events WHERE (id = 42",
            "DELETE FROM lake.events WHERE id = 42; SELECT 1",
        ] {
            assert!(Statement::parse(invalid, None).is_err(), "{invalid}");
        }
    }
}
