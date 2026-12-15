//! Typed partition routing shared by Iceberg data and position-delete writers.
use super::*;
use iceberg::spec::{Datum, Literal, Transform};
use std::collections::{hash_map::Entry, HashMap};

pub(super) const MAX_DML_PARTITIONS: usize = 100;
const MAX_PARTITION_VALUE_BYTES: usize = 64 * 1024;

pub(super) struct PartitionRows {
    pub partition: Struct,
    pub result: QueryResult,
}

#[derive(Clone, Copy)]
enum PartitionPlan {
    Unpartitioned,
    Identity {
        column: usize,
        scalar: Scalar,
        required: bool,
    },
}

#[derive(Clone, Copy)]
enum Scalar {
    Date,
    String,
}

impl PartitionPlan {
    fn new(metadata: &TableMetadata, scanned: u64) -> Result<Self, WorkerFailure> {
        let spec = metadata.default_partition_spec();
        let field = match spec.fields() {
            [] => return Ok(Self::Unpartitioned),
            [field] if field.transform == Transform::Identity => field,
            _ => {
                return Err(WorkerFailure::failed(
                    "Local Athena Iceberg DML supports one identity partition",
                    scanned,
                ))
            }
        };
        let (column, source) = metadata
            .current_schema()
            .as_struct()
            .fields()
            .iter()
            .enumerate()
            .find(|(_, source)| source.id == field.source_id)
            .ok_or_else(|| {
                WorkerFailure::failed("Iceberg partition source column is missing", scanned)
            })?;
        let scalar = match source.field_type.as_primitive_type() {
            Some(PrimitiveType::Date) => Scalar::Date,
            Some(PrimitiveType::String) => Scalar::String,
            _ => {
                return Err(WorkerFailure::failed(
                    "Local Athena Iceberg DML partition source must be date or string",
                    scanned,
                ))
            }
        };
        Ok(Self::Identity {
            column,
            scalar,
            required: source.required,
        })
    }

    fn partition(self, value: Option<&str>, scanned: u64) -> Result<Struct, WorkerFailure> {
        let literal = match (self, value) {
            (Self::Unpartitioned, None) => return Ok(Struct::empty()),
            (Self::Unpartitioned, Some(_)) => {
                return Err(WorkerFailure::failed(
                    "Unpartitioned Iceberg file has an unexpected partition value",
                    scanned,
                ))
            }
            (Self::Identity { required: true, .. }, None) => {
                return Err(WorkerFailure::failed(
                    "Required Iceberg partition column contains NULL",
                    scanned,
                ))
            }
            (Self::Identity { .. }, None) => None,
            (Self::Identity { scalar, .. }, Some(value)) => {
                if value.len() > MAX_PARTITION_VALUE_BYTES {
                    return Err(WorkerFailure::failed(
                        "Iceberg partition value exceeds the local size limit",
                        scanned,
                    ));
                }
                let datum = match scalar {
                    Scalar::Date => Datum::date_from_str(value).map_err(|_| {
                        WorkerFailure::failed("Invalid Iceberg date partition", scanned)
                    })?,
                    Scalar::String => Datum::string(value),
                };
                Some(Literal::from(datum))
            }
        };
        Ok(std::iter::once(literal).collect())
    }
}

pub(super) fn validate(metadata: &TableMetadata, scanned: u64) -> Result<(), WorkerFailure> {
    PartitionPlan::new(metadata, scanned).map(|_| ())
}

pub(super) fn partition_for_value(
    metadata: &TableMetadata,
    value: Option<&str>,
    scanned: u64,
) -> Result<Struct, WorkerFailure> {
    PartitionPlan::new(metadata, scanned)?.partition(value, scanned)
}

pub(super) fn group(
    metadata: &TableMetadata,
    result: QueryResult,
    scanned: u64,
) -> Result<Vec<PartitionRows>, WorkerFailure> {
    let plan = PartitionPlan::new(metadata, scanned)?;
    let QueryResult { columns, rows } = result;
    let invalid_schema = || {
        WorkerFailure::failed(
            "Iceberg mutation rows differ from their target schema",
            scanned,
        )
    };
    let mut rows = rows.into_iter();
    let header = rows.next().ok_or_else(invalid_schema)?;
    if columns.len() != metadata.current_schema().as_struct().fields().len()
        || header.len() != columns.len()
    {
        return Err(invalid_schema());
    }
    if rows.len() > MAX_RESULT_ROWS {
        return Err(WorkerFailure::failed(
            "Iceberg mutation exceeded the local result row limit",
            scanned,
        ));
    }

    let header_bytes = columns
        .iter()
        .map(|column| column.name.len())
        .chain(header.iter().flatten().map(String::len))
        .fold(0usize, usize::saturating_add);
    let mut output_bytes = 0usize;
    let mut indices = HashMap::new();
    let mut groups: Vec<PartitionRows> = Vec::new();
    for row in rows {
        if row.len() != columns.len() {
            return Err(invalid_schema());
        }
        for value in row.iter().flatten() {
            count_output(&mut output_bytes, value.len(), scanned)?;
        }
        let value = match plan {
            PartitionPlan::Unpartitioned => None,
            PartitionPlan::Identity { column, .. } => {
                row.get(column).ok_or_else(invalid_schema)?.as_deref()
            }
        };
        let partition = plan.partition(value, scanned)?;
        let index = match indices.entry(partition) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                if groups.len() >= MAX_DML_PARTITIONS {
                    return Err(WorkerFailure::failed(
                        "Iceberg mutation exceeded the local partition count limit",
                        scanned,
                    ));
                }
                count_output(&mut output_bytes, header_bytes, scanned)?;
                // Retain the key in both the grouping index and the writer's descriptor.
                count_output(
                    &mut output_bytes,
                    value.map_or(0, |value| value.len().saturating_mul(2)),
                    scanned,
                )?;
                let index = groups.len();
                groups.push(PartitionRows {
                    partition: entry.key().clone(),
                    result: QueryResult {
                        columns: columns.clone(),
                        rows: vec![header.clone()],
                    },
                });
                entry.insert(index);
                index
            }
        };
        groups
            .get_mut(index)
            .ok_or_else(invalid_schema)?
            .result
            .rows
            .push(row);
    }
    Ok(groups)
}

fn count_output(total: &mut usize, size: usize, scanned: u64) -> Result<(), WorkerFailure> {
    *total = total.saturating_add(size);
    if *total > MAX_RESULT_BYTES {
        return Err(WorkerFailure::failed(
            "Iceberg mutation exceeded the local partition output size limit",
            scanned,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, Schema, TableMetadataBuilder, Type, UnboundPartitionSpec};
    use iceberg::TableCreation;

    fn metadata(
        kind: PrimitiveType,
        required: bool,
        transform: Option<Transform>,
    ) -> TableMetadata {
        const SOURCE_ID: i32 = 42;
        let source = if required {
            NestedField::required(SOURCE_ID, "partition_source", Type::Primitive(kind))
        } else {
            NestedField::optional(SOURCE_ID, "partition_source", Type::Primitive(kind))
        };
        let schema = Schema::builder()
            .with_fields([
                NestedField::required(12, "id", Type::Primitive(PrimitiveType::Long)).into(),
                source.into(),
            ])
            .build()
            .unwrap();
        let partition_spec = transform.map(|transform| {
            UnboundPartitionSpec::builder()
                .add_partition_field(SOURCE_ID, "p", transform)
                .unwrap()
                .build()
        });
        TableMetadataBuilder::from_table_creation(
            TableCreation::builder()
                .name("items".into())
                .location("s3://partition-fixture/items".into())
                .schema(schema)
                .partition_spec_opt(partition_spec)
                .build(),
        )
        .unwrap()
        .build()
        .unwrap()
        .metadata
    }

    fn result(kind: &'static str, values: impl IntoIterator<Item = Option<String>>) -> QueryResult {
        let columns = vec![
            ResultColumn {
                name: "query_id_alias".into(),
                kind: "bigint",
            },
            ResultColumn {
                name: "query_partition_alias".into(),
                kind,
            },
        ];
        let header = columns
            .iter()
            .map(|column| Some(column.name.clone()))
            .collect();
        let rows = std::iter::once(header)
            .chain(
                values
                    .into_iter()
                    .enumerate()
                    .map(|(index, value)| vec![Some(index.to_string()), value]),
            )
            .collect();
        QueryResult { columns, rows }
    }

    #[test]
    fn groups_dates_by_partition_source_id_and_preserves_headers() {
        let metadata = metadata(PrimitiveType::Date, false, Some(Transform::Identity));
        let input = result(
            "date",
            [
                Some("1969-12-31"),
                None,
                Some("1970-01-02"),
                Some("1969-12-31"),
            ]
            .into_iter()
            .map(|value| value.map(str::to_owned)),
        );
        let header = input.rows[0].clone();
        let groups = group(&metadata, input, 0).unwrap();
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].partition.fields(), &[Some(Literal::date(-1))]);
        assert_eq!(groups[1].partition.fields(), &[None]);
        assert_eq!(groups[2].partition.fields(), &[Some(Literal::date(1))]);
        assert_eq!(groups[0].result.rows[0], header);
        assert_eq!(groups[0].result.columns[1].name, "query_partition_alias");
        assert_eq!(
            groups[0]
                .result
                .rows
                .iter()
                .skip(1)
                .map(|row| row[0].as_deref())
                .collect::<Vec<_>>(),
            vec![Some("0"), Some("3")],
        );
        assert_eq!(
            partition_for_value(&metadata, Some("1969-12-31"), 0).unwrap(),
            groups[0].partition,
        );
    }

    #[test]
    fn distinguishes_null_from_empty_string_and_validates_original_partitions() {
        let optional = metadata(PrimitiveType::String, false, Some(Transform::Identity));
        let groups = group(
            &optional,
            result("varchar", [None, Some(String::new()), None]),
            0,
        )
        .unwrap();
        assert_eq!(groups[0].partition.fields(), &[None]);
        assert_eq!(groups[0].result.rows.len(), 3);
        assert_eq!(groups[1].partition.fields(), &[Some(Literal::string(""))]);

        let required = metadata(PrimitiveType::String, true, Some(Transform::Identity));
        assert!(partition_for_value(&required, None, 0).is_err());
        assert!(group(&required, result("varchar", [None]), 0).is_err());

        let unpartitioned = metadata(PrimitiveType::String, false, None);
        assert_eq!(
            partition_for_value(&unpartitioned, None, 0).unwrap(),
            Struct::empty()
        );
        assert!(partition_for_value(&unpartitioned, Some("unexpected"), 0).is_err());
        let groups = group(
            &unpartitioned,
            result("varchar", [None, Some("row".into())]),
            0,
        )
        .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].result.rows.len(), 3);
    }

    #[test]
    fn rejects_untested_layouts_and_invalid_dates_before_grouping() {
        let transformed = metadata(PrimitiveType::Date, false, Some(Transform::Year));
        assert!(validate(&transformed, 0).is_err());
        assert!(group(&transformed, result("date", []), 0).is_err());
        let identity = metadata(PrimitiveType::Date, false, Some(Transform::Identity));
        assert!(validate(&identity, 0).is_ok());
        assert!(partition_for_value(&identity, Some("2024-02-30"), 0).is_err());
    }

    #[test]
    fn bounds_partition_count_values_and_output_bytes() {
        let metadata = metadata(PrimitiveType::String, false, Some(Transform::Identity));
        let inputs = |count| {
            result(
                "varchar",
                (0..count).map(|value: usize| Some(value.to_string())),
            )
        };
        let groups = group(&metadata, inputs(MAX_DML_PARTITIONS), 5).unwrap();
        assert_eq!(groups.len(), MAX_DML_PARTITIONS);
        assert!(
            matches!(group(&metadata, inputs(MAX_DML_PARTITIONS + 1), 5),
                Err(WorkerFailure::Failed {reason, scanned: 5, ..}) if reason.contains("partition count"))
        );
        let oversized = "a".repeat(MAX_PARTITION_VALUE_BYTES + 1);
        assert!(partition_for_value(&metadata, Some(&oversized), 0).is_err());
        let mut output_bytes = MAX_RESULT_BYTES - 1;
        assert!(count_output(&mut output_bytes, 1, 0).is_ok());
        assert!(count_output(&mut output_bytes, 1, 0).is_err());
    }
}
