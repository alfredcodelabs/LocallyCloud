//! Parse the Iceberg mutation envelope before lowering its expressions to a read-only SELECT.
use super::*;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::iter::Peekable;

mod merge;

const INSERT_FORM: &str = "Local Athena Iceberg INSERT requires INSERT INTO table SELECT ...";
const UPDATE_FORM: &str =
    "Local Athena Iceberg UPDATE requires UPDATE table SET column = expression [WHERE predicate]";
const MUTATION_DATABASE: &str = "Iceberg DML requires a database";
const UPDATED_COLUMN: &str = "_locallycloud_updated";

pub(super) struct Statement<'a> {
    pub database: String,
    pub table: String,
    mutation: Mutation<'a>,
}

enum Mutation<'a> {
    Insert(&'a str),
    Update(Update<'a>),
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
                return Err(WorkerFailure::failed(INSERT_FORM, 0));
            }
            let (database, table) = table_name(sql, &mut tokens, default_database, INSERT_FORM)?;
            let start = tokens
                .next()
                .filter(|token| token.word("SELECT") || token.word("WITH"))
                .ok_or_else(|| WorkerFailure::failed(INSERT_FORM, 0))?
                .start;
            let select = end
                .and_then(|end| sql.get(start..end))
                .ok_or_else(|| WorkerFailure::failed(INSERT_FORM, 0))?;
            (database, table, Mutation::Insert(select))
        } else if verb.word("UPDATE") {
            let (database, table) = table_name(sql, &mut tokens, default_database, UPDATE_FORM)?;
            (
                database,
                table,
                Mutation::Update(Update::parse(sql, tokens)?),
            )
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

    fn select(&self, schema: &iceberg::spec::Schema) -> Result<Cow<'a, str>, WorkerFailure> {
        let select = match &self.mutation {
            Mutation::Insert(select) => Cow::Borrowed(*select),
            Mutation::Update(update) => {
                Cow::Owned(update.select(&self.database, &self.table, schema)?)
            }
            Mutation::Merge(merge) => {
                Cow::Owned(merge.select(&self.database, &self.table, schema)?)
            }
        };
        Ok(select)
    }

    pub async fn read(
        &self,
        access: duckdb::QueryAccess<'_>,
        schema: &iceberg::spec::Schema,
        database: Option<&str>,
        engine: &dyn IcebergQueryEngine,
    ) -> Result<(QueryResult, u64), WorkerFailure> {
        let select = self.select(schema)?;
        match &self.mutation {
            Mutation::Merge(_) => engine.query_merge(access, &select, database).await,
            Mutation::Insert(_) | Mutation::Update(_) => {
                engine.query_sql(access, &select, database).await
            }
        }
    }

    pub fn operation(&self) -> Operation {
        match &self.mutation {
            Mutation::Insert(_) => Operation::Append,
            Mutation::Update(_) | Mutation::Merge(_) => Operation::Overwrite,
        }
    }

    pub fn project(
        &self,
        mut result: QueryResult,
        scanned: u64,
    ) -> Result<(QueryResult, u64), WorkerFailure> {
        let updated = match &self.mutation {
            Mutation::Insert(_) => result.rows.len().saturating_sub(1) as u64,
            Mutation::Update(_) => {
                let invalid = || {
                    WorkerFailure::failed("Iceberg UPDATE returned an invalid row count", scanned)
                };
                let marker = result
                    .columns
                    .pop()
                    .filter(|column| column.name == UPDATED_COLUMN && column.kind == "boolean");
                if marker.is_none() {
                    return Err(invalid());
                }
                let mut updated = 0_u64;
                for (index, row) in result.rows.iter_mut().enumerate() {
                    let flag = row.pop().ok_or_else(invalid)?;
                    if index > 0 {
                        match flag.as_deref() {
                            Some("true") => updated += 1,
                            Some("false") => {}
                            _ => return Err(invalid()),
                        }
                    }
                }
                updated
            }
            Mutation::Merge(merge) => return merge.project(result, scanned),
        };
        Ok((result, updated))
    }
}

type Tokens<'a> = Peekable<std::vec::IntoIter<parameters::Token<'a>>>;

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
            let value = expression(sql, &mut tokens, true)?;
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
                break expression(sql, &mut tokens, false)?;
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
        database: &str,
        table: &str,
        schema: &iceberg::spec::Schema,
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
            "SELECT {columns}, {flag} AS {UPDATED_COLUMN} FROM (SELECT *, ({}) IS TRUE AS {flag} FROM {}.{table}) AS {table}",
            self.predicate, sql_identifier(database),
        ))
    }
}

fn expression<'a>(
    sql: &'a str,
    tokens: &mut Tokens<'a>,
    assignment: bool,
) -> Result<&'a str, WorkerFailure> {
    let invalid = || WorkerFailure::failed(UPDATE_FORM, 0);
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
        let select = update.select(&schema).unwrap();
        assert_eq!(select.matches("id < 42").count(), 1);
        assert!(select.contains("concat('a,b', tag)"));
        assert!(select.contains("FROM \"lake\".\"items\""));
        assert!(Statement::parse("UPDATE lake.items SET id = 1; SELECT 1", None).is_err());
        assert!(Statement::parse("UPDATE lake.items SET id = 1), tag = 'x'", None).is_err());
        assert!(Statement::parse("UPDATE lake.items SET id = 1, ID = 2", None).is_err());
    }
}
