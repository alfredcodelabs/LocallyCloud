//! Resolve INSERT source columns before writing an Iceberg append snapshot.
use super::*;

pub(super) const INSERT_FORM: &str =
    "Local Athena Iceberg INSERT requires INSERT INTO table [(columns)] SELECT or VALUES";
const DUPLICATE_COLUMN: &str = "Iceberg INSERT column list contains duplicates";

enum Source<'a> {
    Select(&'a str),
    Values(&'a str),
}

pub(super) struct Insert<'a> {
    columns: Vec<String>,
    source: Source<'a>,
}

impl<'a> Insert<'a> {
    pub(super) fn parse(
        sql: &'a str,
        mut tokens: Tokens<'a>,
        end: Option<usize>,
    ) -> Result<Self, WorkerFailure> {
        let invalid = || WorkerFailure::failed(INSERT_FORM, 0);
        let columns = column_list(sql, &mut tokens, INSERT_FORM, DUPLICATE_COLUMN)?;
        let verb = tokens.next().ok_or_else(invalid)?;
        let source = end
            .and_then(|end| sql.get(verb.start..end))
            .ok_or_else(invalid)?;
        let source = match verb {
            token if token.word("SELECT") || token.word("WITH") => Source::Select(source),
            token if token.word("VALUES") => Source::Values(source),
            _ => return Err(invalid()),
        };
        Ok(Self { columns, source })
    }

    pub(super) fn source_sql(&self) -> &'a str {
        match self.source {
            Source::Select(sql) | Source::Values(sql) => sql,
        }
    }

    pub(super) async fn read(
        &self,
        engine: &dyn IcebergQueryEngine,
        access: duckdb::QueryAccess<'_>,
        database: Option<&str>,
    ) -> Result<(QueryResult, u64), WorkerFailure> {
        match self.source {
            Source::Select(sql) => engine.query_sql(access, sql, database).await,
            Source::Values(sql) => engine.query_insert_values(access, sql, database).await,
        }
    }

    pub(super) fn align(
        &self,
        result: QueryResult,
        schema: &iceberg::spec::Schema,
        scanned: u64,
    ) -> Result<QueryResult, WorkerFailure> {
        if self.columns.is_empty() {
            return Ok(result);
        }
        let invalid_width = || {
            WorkerFailure::failed(
                "Iceberg INSERT source width differs from its column list",
                scanned,
            )
        };
        if self.columns.len() != result.columns.len() {
            return Err(invalid_width());
        }
        let fields = schema.as_struct().fields();
        let by_name: HashMap<_, _> = fields
            .iter()
            .enumerate()
            .map(|(index, field)| (field.name.to_ascii_lowercase(), index))
            .collect();
        let mut source_indices = vec![None; fields.len()];
        for (index, name) in self.columns.iter().enumerate() {
            let slot = by_name
                .get(&name.to_ascii_lowercase())
                .and_then(|index| source_indices.get_mut(*index))
                .ok_or_else(|| {
                    WorkerFailure::failed("Iceberg INSERT refers to an unknown column", scanned)
                })?;
            *slot = Some(index);
        }
        let columns = fields
            .iter()
            .zip(&source_indices)
            .map(|(field, index)| {
                let kind = match index {
                    Some(index) => result.columns.get(*index).ok_or_else(invalid_width)?.kind,
                    None if field.write_default.is_some() => {
                        return Err(WorkerFailure::failed(
                            "Iceberg INSERT cannot apply a column write default",
                            scanned,
                        ));
                    }
                    None if field.required => {
                        return Err(WorkerFailure::failed(
                            "Iceberg INSERT omits a required column",
                            scanned,
                        ));
                    }
                    None => iceberg_column_kind(&field.field_type, scanned)?,
                };
                Ok(ResultColumn {
                    name: field.name.clone(),
                    kind,
                })
            })
            .collect::<Result<Vec<_>, WorkerFailure>>()?;
        let mut rows = vec![columns
            .iter()
            .map(|column| Some(column.name.clone()))
            .collect()];
        for mut row in result.rows.into_iter().skip(1) {
            if row.len() != self.columns.len() {
                return Err(invalid_width());
            }
            rows.push(
                source_indices
                    .iter()
                    .map(|index| {
                        index
                            .and_then(|index| row.get_mut(index))
                            .and_then(Option::take)
                    })
                    .collect(),
            );
        }
        Ok(QueryResult { columns, rows })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, PrimitiveType, Schema, Type};

    #[test]
    fn insert_aligns_explicit_columns_and_rejects_invalid_projections() {
        // https://docs.aws.amazon.com/athena/latest/ug/querying-iceberg-insert-into.html
        let schema = Schema::builder()
            .with_fields([
                NestedField::required(1, "id", Type::Primitive(PrimitiveType::String)).into(),
                NestedField::optional(2, "note", Type::Primitive(PrimitiveType::String)).into(),
                NestedField::optional(3, "qty", Type::Primitive(PrimitiveType::Int)).into(),
            ])
            .build()
            .unwrap();
        let parse = |sql| {
            let statement = Statement::parse(sql, None).unwrap();
            let Mutation::Insert(insert) = statement.mutation else {
                panic!("expected INSERT");
            };
            insert
        };
        let source = QueryResult {
            columns: vec![
                ResultColumn {
                    name: "col0".into(),
                    kind: "integer",
                },
                ResultColumn {
                    name: "col1".into(),
                    kind: "varchar",
                },
            ],
            rows: vec![
                vec![Some("col0".into()), Some("col1".into())],
                vec![Some("2".into()), Some("test".into())],
            ],
        };
        let insert = parse("INSERT INTO lake.items (qty, \"ID\") VALUES (2, 'test');");
        let aligned = insert.align(source.clone(), &schema, 0).unwrap();
        assert_eq!(
            aligned.rows[1],
            [Some("test".into()), None, Some("2".into())]
        );
        assert_eq!(aligned.columns[1].kind, "varchar");
        for sql in [
            "INSERT INTO lake.items (qty, missing) VALUES (2, 'test')",
            "INSERT INTO lake.items (qty, note) VALUES (2, 'test')",
            "INSERT INTO lake.items (id) SELECT 'test', 'extra'",
        ] {
            assert!(
                parse(sql).align(source.clone(), &schema, 0).is_err(),
                "{sql}"
            );
        }
        for sql in [
            "INSERT INTO lake.items (id, \"ID\") VALUES ('one', 'two')",
            "INSERT INTO lake.items (id) VALUES ('test'); SELECT 1",
        ] {
            assert!(Statement::parse(sql, None).is_err(), "{sql}");
        }
    }
}
