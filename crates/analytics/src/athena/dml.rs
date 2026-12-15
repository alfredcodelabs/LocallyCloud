//! Iceberg v2 mutations publish immutable S3 objects with Glue optimistic locking.
//! https://docs.aws.amazon.com/athena/latest/ug/querying-iceberg-insert-into.html
use super::*;
use iceberg::io::FileIO;
use iceberg::spec::{
    DataContentType, DataFileBuilder, DataFileFormat, FormatVersion, ManifestFile, ManifestList,
    ManifestListWriter, ManifestWriterBuilder, Operation, PrimitiveType, Snapshot, Struct, Summary,
    TableMetadata,
};

const MAX_WRITE_MANIFESTS: usize = 256;
const MAX_ICEBERG_OBJECT_KEY_BYTES: usize = 1024;
const GLUE_ERROR_LIMIT: usize = 8 * 1024;
mod position;
mod statement;

pub(super) struct PreparedMutation {
    pub updated: u64,
    pub scanned: u64,
    publication: Option<Publication>,
}

struct Publication {
    objects: Vec<S3Object>,
    update: Value,
}

struct S3Object {
    location: S3Location,
    body: Bytes,
}

pub(super) struct MutationRows {
    pub result: QueryResult,
    pub updated: u64,
    pub removed: Vec<PositionDelete>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PositionDelete {
    pub file: String,
    pub row: u64,
}

pub(super) fn take_position(
    row: &mut Vec<Option<String>>,
    scanned: u64,
) -> Result<Option<PositionDelete>, WorkerFailure> {
    let invalid =
        || WorkerFailure::failed("Iceberg query returned an invalid row position", scanned);
    let index = row.pop().ok_or_else(invalid)?;
    let file = row.pop().ok_or_else(invalid)?;
    match (file, index) {
        (None, None) => Ok(None),
        (Some(file), Some(index)) => {
            let path = parse_s3_location(&file).map_err(|_| invalid())?;
            if path.key.is_empty() || path.key.len() > MAX_ICEBERG_OBJECT_KEY_BYTES {
                return Err(invalid());
            }
            let row = index
                .parse::<i64>()
                .ok()
                .and_then(|value| u64::try_from(value).ok())
                .ok_or_else(invalid)?;
            Ok(Some(PositionDelete { file, row }))
        }
        _ => Err(invalid()),
    }
}

struct EncodedRows {
    data: Bytes,
    count: u64,
}

#[derive(Default)]
struct SnapshotRows {
    data: Option<EncodedRows>,
    deletes: Option<EncodedRows>,
}

pub(super) async fn prepare(
    access: duckdb::QueryAccess<'_>,
    sql: &str,
    database: Option<&str>,
    engine: &dyn IcebergQueryEngine,
) -> Result<PreparedMutation, WorkerFailure> {
    let statement = statement::Statement::parse(sql, database)?;
    let output: Value = glue_json_request(
        access.registry,
        access.scope,
        access.caller,
        "GetTable",
        json!({"CatalogId":access.scope.account_id(),"DatabaseName":statement.database,"Name":statement.table}),
    )
    .await?;
    let mut input = output["Table"]
        .as_object()
        .ok_or_else(|| WorkerFailure::failed("Glue returned an invalid Iceberg table", 0))?
        .clone();
    let table: GlueTableOutput = serde_json::from_value(output["Table"].clone())
        .map_err(|_| WorkerFailure::failed("Glue returned an invalid Iceberg table", 0))?;
    if !is_iceberg_table(&table) {
        return Err(WorkerFailure::failed(
            "Local Athena DML supports only Iceberg tables",
            0,
        ));
    }
    let version = input
        .remove("VersionId")
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| WorkerFailure::failed("Iceberg table is missing Glue version", 0))?;
    for field in ["CatalogId", "DatabaseName", "CreateTime", "UpdateTime"] {
        input.remove(field);
    }
    let metadata_uri = table.parameters["metadata_location"]
        .as_str()
        .ok_or_else(|| WorkerFailure::failed("Iceberg table is missing metadata_location", 0))?;
    let (metadata_json, _, manifest_list, scanned) = iceberg_snapshot_objects(
        access.registry,
        access.scope,
        access.caller,
        access.record,
        &table,
        0,
    )
    .await?;
    let metadata: TableMetadata = serde_json::from_value(metadata_json)
        .map_err(|_| WorkerFailure::failed("Iceberg metadata is invalid", scanned))?;
    if !metadata.default_partition_spec().fields().is_empty()
        || metadata.default_sort_order_id() != 0
    {
        return Err(WorkerFailure::failed(
            "Local Athena Iceberg DML requires an unpartitioned table without a sort order",
            scanned,
        ));
    }
    let root = parse_s3_location(metadata.location())
        .map_err(|_| WorkerFailure::failed("Iceberg table location is invalid", scanned))?;
    validate_metadata_location(&root, metadata_uri, scanned)?;
    let token = Uuid::new_v4();
    let locations = ObjectLocations::new(&root, token, scanned)?;
    let parameters = input
        .get_mut("Parameters")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| WorkerFailure::failed("Iceberg table parameters are invalid", scanned))?;
    parameters.insert("previous_metadata_location".into(), json!(metadata_uri));
    parameters.insert("metadata_location".into(), json!(locations.metadata.uri()));
    let update = json!({
        "CatalogId":access.scope.account_id(),
        "DatabaseName":statement.database,
        "TableInput":input,
        "VersionId":version,
        "SkipArchive":true
    });
    authorize_glue_request(
        access.registry,
        access.scope,
        access.caller,
        "UpdateTable",
        &update,
    )?;
    let select_access = duckdb::QueryAccess {
        registry: access.registry,
        scope: access.scope,
        caller: access.caller,
        record: access.record,
    };
    let (
        MutationRows {
            result,
            updated,
            removed,
        },
        scanned,
    ) = statement
        .read(
            select_access,
            metadata.current_schema(),
            database,
            metadata_uri,
            scanned,
            engine,
        )
        .await?;
    let row_count = result.rows.len().saturating_sub(1);
    let operation = statement.operation();
    let schema = metadata.current_schema().clone();
    let partition_spec_id = metadata.default_partition_spec_id();
    let (rows, previous) = tokio::task::spawn_blocking(move || {
        let fields = insert_columns(&schema, &result, scanned)?;
        if updated == 0 {
            return Ok((SnapshotRows::default(), Vec::new()));
        }
        let data = if row_count > 0 {
            let data = unload::encode_iceberg(&result, &fields)
                .map_err(|reason| WorkerFailure::failed(reason, scanned))?;
            Some(EncodedRows {
                data: Bytes::from(data),
                count: row_count as u64,
            })
        } else {
            None
        };
        let deletes = if removed.is_empty() {
            None
        } else {
            let count = removed.len() as u64;
            let data = position::encode(removed, scanned)?;
            Some(EncodedRows { data, count })
        };
        let additional = usize::from(data.is_some()) + usize::from(deletes.is_some());
        let previous = read_manifest_list(&manifest_list, additional, scanned)?;
        if deletes.is_some()
            && previous
                .iter()
                .any(|file| file.partition_spec_id != partition_spec_id)
        {
            return Err(WorkerFailure::failed(
                "Existing Iceberg data uses a different partition specification",
                scanned,
            ));
        }
        Ok((SnapshotRows { data, deletes }, previous))
    })
    .await
    .map_err(|_| WorkerFailure::failed("Iceberg Parquet writer failed", scanned))??;
    if updated == 0 {
        return Ok(PreparedMutation {
            updated,
            scanned,
            publication: None,
        });
    }
    ensure_running(access.record)?;
    let objects = write_objects(
        metadata,
        metadata_uri,
        previous,
        locations,
        token,
        operation,
        rows,
        scanned,
    )
    .await?;
    Ok(PreparedMutation {
        updated,
        scanned,
        publication: Some(Publication { objects, update }),
    })
}

fn insert_columns<'a>(
    schema: &'a iceberg::spec::Schema,
    result: &QueryResult,
    scanned: u64,
) -> Result<Vec<unload::IcebergColumn<'a>>, WorkerFailure> {
    let fields = schema.as_struct().fields();
    if fields.len() != result.columns.len() {
        return Err(WorkerFailure::failed(
            "Iceberg SELECT column count differs from its target schema",
            scanned,
        ));
    }
    fields
        .iter()
        .zip(&result.columns)
        .map(|(field, source)| {
            let kind = match field.field_type.as_primitive_type() {
                Some(PrimitiveType::Boolean) => "boolean",
                Some(PrimitiveType::Int) => "integer",
                Some(PrimitiveType::Long) => "bigint",
                Some(PrimitiveType::Float) => "float",
                Some(PrimitiveType::Double) => "double",
                Some(PrimitiveType::Date) => "date",
                Some(PrimitiveType::Timestamp) => "timestamp",
                Some(PrimitiveType::Timestamptz) => "timestamptz",
                Some(PrimitiveType::String) => "varchar",
                Some(PrimitiveType::Decimal {
                    precision: 18,
                    scale: 2,
                }) => "decimal(18,2)",
                _ => {
                    return Err(WorkerFailure::failed(
                        "Iceberg DML column type is unsupported",
                        scanned,
                    ))
                }
            };
            if source.kind != kind
                && !matches!(
                    (source.kind, kind),
                    ("tinyint" | "smallint", "integer")
                        | ("tinyint" | "smallint" | "integer", "bigint")
                        | ("float", "double")
                )
            {
                return Err(WorkerFailure::failed(
                    "Iceberg SELECT column type differs from its target schema",
                    scanned,
                ));
            }
            Ok(unload::IcebergColumn {
                name: &field.name,
                kind,
                id: field.id,
                required: field.required,
            })
        })
        .collect()
}

fn validate_metadata_location(
    root: &S3Location,
    uri: &str,
    scanned: u64,
) -> Result<(), WorkerFailure> {
    let prefix = root.key.trim_end_matches('/');
    let valid_prefix = prefix.is_empty()
        || prefix
            .split('/')
            .all(|part| !part.is_empty() && !matches!(part, "." | ".."));
    let location = parse_s3_location(uri)
        .map_err(|_| WorkerFailure::failed("Iceberg metadata location is invalid", scanned))?;
    if !valid_prefix
        || prefix.contains(['\\', '\0'])
        || location.bucket != root.bucket
        || (!prefix.is_empty() && !location.key.starts_with(&format!("{prefix}/")))
    {
        return Err(WorkerFailure::failed(
            "Iceberg metadata must be stored under the table location",
            scanned,
        ));
    }
    Ok(())
}

struct ObjectLocations {
    data: S3Location,
    manifest: S3Location,
    deletes: S3Location,
    delete_manifest: S3Location,
    list: S3Location,
    metadata: S3Location,
}

impl ObjectLocations {
    fn new(root: &S3Location, token: Uuid, scanned: u64) -> Result<Self, WorkerFailure> {
        let location = |name: String| {
            let prefix = root.key.trim_end_matches('/');
            let key = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if key.len() > MAX_ICEBERG_OBJECT_KEY_BYTES {
                return Err(WorkerFailure::failed(
                    "Iceberg table location is too long",
                    scanned,
                ));
            }
            Ok(S3Location {
                bucket: root.bucket.clone(),
                key,
            })
        };
        Ok(Self {
            data: location(format!("data/{token}.parquet"))?,
            manifest: location(format!("metadata/{token}-m0.avro"))?,
            deletes: location(format!("data/{token}-pos-delete.parquet"))?,
            delete_manifest: location(format!("metadata/{token}-m1.avro"))?,
            list: location(format!("metadata/snap-{token}.avro"))?,
            metadata: location(format!("metadata/{token}.metadata.json"))?,
        })
    }
}

fn read_manifest_list(
    bytes: &[u8],
    additional_manifests: usize,
    scanned: u64,
) -> Result<Vec<ManifestFile>, WorkerFailure> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let invalid = || WorkerFailure::failed("Iceberg manifest list is invalid", scanned);
    // The Iceberg parser collects the whole manifest list. Bound its input's
    // record count first, while reserving room for the new manifests.
    let reader = AvroReader::new(bytes).map_err(|_| invalid())?;
    let limit = MAX_WRITE_MANIFESTS.saturating_sub(additional_manifests);
    for (index, record) in reader.take(limit + 1).enumerate() {
        record.map_err(|_| invalid())?;
        if index == limit {
            return Err(WorkerFailure::failed(
                "Iceberg snapshot exceeds the local manifest limit for mutations",
                scanned,
            ));
        }
    }
    Ok(ManifestList::parse_with_version(bytes, FormatVersion::V2)
        .map_err(|_| invalid())?
        .consume_entries()
        .into_iter()
        .collect())
}

#[allow(clippy::too_many_arguments)]
async fn write_objects(
    metadata: TableMetadata,
    previous_metadata: &str,
    mut manifests: Vec<ManifestFile>,
    paths: ObjectLocations,
    token: Uuid,
    operation: Operation,
    rows: SnapshotRows,
    scanned: u64,
) -> Result<Vec<S3Object>, WorkerFailure> {
    let failure = || WorkerFailure::failed("Could not build Iceberg mutation snapshot", scanned);
    let snapshot_id = i64::try_from(token.as_u128() & i64::MAX as u128).map_err(|_| failure())?;
    if metadata.snapshot_by_id(snapshot_id).is_some() {
        return Err(failure());
    }
    let sequence = metadata
        .last_sequence_number()
        .checked_add(1)
        .ok_or_else(failure)?;
    let io = FileIO::new_with_memory();
    let list_uri = format!("memory:///{token}-list.avro");
    let data_count = rows.data.as_ref().map_or(0, |rows| rows.count);
    let delete_count = rows.deletes.as_ref().map_or(0, |rows| rows.count);
    let mut added_bytes = 0;
    let mut objects = Vec::with_capacity(6);
    for (content, rows, data_path, manifest_path, number) in [
        (
            DataContentType::Data,
            rows.data,
            paths.data,
            paths.manifest,
            0,
        ),
        (
            DataContentType::PositionDeletes,
            rows.deletes,
            paths.deletes,
            paths.delete_manifest,
            1,
        ),
    ] {
        let Some(rows) = rows else {
            continue;
        };
        added_bytes += rows.data.len();
        let file = DataFileBuilder::default()
            .content(content)
            .file_path(data_path.uri())
            .file_format(DataFileFormat::Parquet)
            .partition(Struct::empty())
            .partition_spec_id(metadata.default_partition_spec_id())
            .record_count(rows.count)
            .file_size_in_bytes(rows.data.len() as u64)
            .build()
            .map_err(|_| failure())?;
        let manifest_uri = format!("memory:///{token}-manifest-{number}.avro");
        let writer = ManifestWriterBuilder::new(
            io.new_output(&manifest_uri).map_err(|_| failure())?,
            Some(snapshot_id),
            metadata.current_schema().clone(),
            metadata.default_partition_spec().as_ref().clone(),
        );
        let mut writer = if content == DataContentType::Data {
            writer.build_v2_data()
        } else {
            writer.build_v2_deletes()
        };
        writer.add_file(file, sequence).map_err(|_| failure())?;
        let mut manifest = writer.write_manifest_file().await.map_err(|_| failure())?;
        manifest.manifest_path = manifest_path.uri();
        manifests.push(manifest);
        let manifest = io
            .new_input(&manifest_uri)
            .map_err(|_| failure())?
            .read()
            .await
            .map_err(|_| failure())?;
        objects.extend([
            S3Object {
                location: data_path,
                body: rows.data,
            },
            S3Object {
                location: manifest_path,
                body: manifest,
            },
        ]);
    }
    let mut list_writer = ManifestListWriter::v2(
        io.new_output(&list_uri)
            .map_err(|_| failure())?
            .writer()
            .await
            .map_err(|_| failure())?,
        snapshot_id,
        metadata.current_snapshot_id(),
        sequence,
    );
    list_writer
        .add_manifests(manifests.into_iter())
        .map_err(|_| failure())?;
    list_writer.close().await.map_err(|_| failure())?;
    let timestamp =
        i64::try_from(time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000)
            .map_err(|_| failure())?;
    let snapshot = Snapshot::builder()
        .with_snapshot_id(snapshot_id)
        .with_parent_snapshot_id(metadata.current_snapshot_id())
        .with_sequence_number(sequence)
        .with_timestamp_ms(timestamp)
        .with_manifest_list(paths.list.uri())
        .with_schema_id(metadata.current_schema_id())
        .with_summary(Summary {
            operation,
            additional_properties: std::collections::HashMap::from([
                (
                    "added-data-files".into(),
                    usize::from(data_count > 0).to_string(),
                ),
                (
                    "added-delete-files".into(),
                    usize::from(delete_count > 0).to_string(),
                ),
                (
                    "added-position-delete-files".into(),
                    usize::from(delete_count > 0).to_string(),
                ),
                ("added-records".into(), data_count.to_string()),
                ("added-position-deletes".into(), delete_count.to_string()),
                ("added-files-size".into(), added_bytes.to_string()),
            ]),
        })
        .build();
    let metadata = metadata
        .into_builder(Some(previous_metadata.to_owned()))
        .set_branch_snapshot(snapshot, "main")
        .map_err(|_| failure())?
        .build()
        .map_err(|_| failure())?
        .metadata;
    let list = io
        .new_input(&list_uri)
        .map_err(|_| failure())?
        .read()
        .await
        .map_err(|_| failure())?;
    let metadata = Bytes::from(serde_json::to_vec(&metadata).map_err(|_| failure())?);
    objects.extend([
        S3Object {
            location: paths.list,
            body: list,
        },
        S3Object {
            location: paths.metadata,
            body: metadata,
        },
    ]);
    if objects
        .iter()
        .any(|object| object.body.len() > MAX_RESULT_BYTES)
    {
        return Err(WorkerFailure::failed(
            "Iceberg DML exceeded the local output limit",
            scanned,
        ));
    }
    Ok(objects)
}

impl PreparedMutation {
    pub(super) fn intent(&self) -> Option<(&str, &str, &str)> {
        let update = &self.publication.as_ref()?.update;
        let table = &update["TableInput"];
        Some((
            update["DatabaseName"].as_str()?,
            table["Name"].as_str()?,
            table["Parameters"]["metadata_location"].as_str()?,
        ))
    }

    pub(super) async fn publish(
        self,
        access: duckdb::QueryAccess<'_>,
    ) -> Result<(), WorkerFailure> {
        let Some(publication) = self.publication else {
            return Ok(());
        };
        let query_id = {
            let query = access.record.lock().map_err(|_| {
                WorkerFailure::failed("Athena query state is unavailable", self.scanned)
            })?;
            HeaderValue::from_str(&query.id).map_err(|_| {
                WorkerFailure::failed("Athena query identifier is invalid", self.scanned)
            })?
        };
        for object in &publication.objects {
            let S3Location { bucket, key } = &object.location;
            require_iam(
                access.registry,
                access.scope,
                access.caller,
                "s3:PutObject",
                &format!("arn:aws:s3:::{bucket}/{key}"),
                self.scanned,
            )?;
        }
        let mut written = Vec::new();
        for object in publication.objects {
            let location = object.location;
            if let Err(error) = put_object(
                access.registry,
                access.scope,
                access.caller,
                &location.bucket,
                &location.key,
                object.body,
                self.scanned,
            )
            .await
            {
                return Err(cleanup(&access, written, self.scanned, error).await);
            }
            written.push(location);
        }
        let mut glue_headers = HeaderMap::new();
        glue_headers.insert(
            crate::glue::ICEBERG_COMMIT_HEADER,
            HeaderValue::from_static("1"),
        );
        glue_headers.insert(crate::glue::ICEBERG_QUERY_HEADER, query_id);
        let response = match glue_json_response(
            access.registry,
            access.scope,
            access.caller,
            "UpdateTable",
            &publication.update,
            glue_headers,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                return Err(cleanup(&access, written, self.scanned, error).await);
            }
        };
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        // A client error is a rejected commit. Preserve otherwise ambiguous S3
        // objects in case Glue wrote the pointer before returning an internal error.
        let body = axum::body::to_bytes(response.into_body(), GLUE_ERROR_LIMIT).await;
        let conflict = body
            .ok()
            .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
            .is_some_and(|value| {
                value["__type"]
                    .as_str()
                    .and_then(|kind| kind.rsplit('#').next())
                    == Some("ConcurrentModificationException")
            });
        let message = if conflict {
            "ICEBERG_COMMIT_ERROR: Iceberg target changed during the mutation"
        } else {
            "ICEBERG_COMMIT_ERROR: Glue rejected the Iceberg update"
        };
        let error = WorkerFailure::failed(message, self.scanned);
        if status.is_client_error() {
            return Err(cleanup(&access, written, self.scanned, error).await);
        }
        Err(error)
    }
}

async fn cleanup(
    access: &duckdb::QueryAccess<'_>,
    objects: Vec<S3Location>,
    scanned: u64,
    mut error: WorkerFailure,
) -> WorkerFailure {
    let mut removed_all = true;
    for location in objects.into_iter().rev() {
        removed_all &= delete_object(
            access.registry,
            access.scope,
            access.caller,
            &location.bucket,
            &location.key,
            scanned,
        )
        .await
        .is_ok();
    }
    if let WorkerFailure::Failed { reason, .. } = &mut error {
        if !removed_all {
            reason.push_str(". Some unpublished Iceberg objects could not be removed");
        }
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use iceberg::spec::{NestedField, Schema, TableMetadataBuilder, Type};
    use iceberg::TableCreation;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    #[test]
    fn preflights_manifest_count_before_decoding_descriptors() {
        let mut writer = apache_avro::Writer::new(&apache_avro::Schema::Long, Vec::new());
        for _ in 0..MAX_WRITE_MANIFESTS {
            writer.append(0_i64).unwrap();
        }
        let bytes = writer.into_inner().unwrap();
        assert!(matches!(
            read_manifest_list(&bytes, 1, 0),
            Err(WorkerFailure::Failed { reason, .. }) if reason.contains("manifest limit")
        ));
    }

    #[tokio::test]
    async fn writes_real_field_ids_and_preserves_snapshot_history() {
        let schema = Schema::builder()
            .with_fields([NestedField::required(
                7,
                "identity",
                Type::Primitive(PrimitiveType::Long),
            )
            .into()])
            .build()
            .unwrap();
        let root = "s3://analytics-data/mutable";
        let mut uri = format!("{root}/metadata/v0.metadata.json");
        let mut metadata = TableMetadataBuilder::from_table_creation(
            TableCreation::builder()
                .name("mutable".into())
                .location(root.into())
                .schema(schema)
                .build(),
        )
        .unwrap()
        .build()
        .unwrap()
        .metadata;
        let root = parse_s3_location(root).unwrap();
        let mut first_snapshot = None;
        let mut prior_list = Bytes::new();
        let mut old_file: Option<String> = None;
        for (value, operation) in [
            (Some(7), Operation::Append),
            (Some(8), Operation::Overwrite),
            (None, Operation::Delete),
            (Some(9), Operation::Append),
        ] {
            let data = if let Some(value) = value {
                let result = QueryResult::count("source_id".into(), value);
                let columns = insert_columns(metadata.current_schema(), &result, 0).unwrap();
                let data = Bytes::from(unload::encode_iceberg(&result, &columns).unwrap());
                let reader = SerializedFileReader::new(data.clone()).unwrap();
                let field = &reader.metadata().file_metadata().schema().get_fields()[0];
                assert_eq!(field.name(), "identity");
                // The Iceberg creation builder may renumber schema fields.
                assert_eq!(
                    field.get_basic_info().id(),
                    metadata.current_schema().as_struct().fields()[0].id
                );
                Some(EncodedRows { data, count: 1 })
            } else {
                None
            };
            let token = Uuid::new_v4();
            let paths = ObjectLocations::new(&root, token, 0).unwrap();
            let deletes = if operation == Operation::Append {
                None
            } else {
                let file = old_file.take().unwrap();
                let data = position::encode(vec![PositionDelete { file, row: 0 }], 0).unwrap();
                Some(EncodedRows { data, count: 1 })
            };
            old_file = data.as_ref().map(|_| paths.data.uri());
            let additional = usize::from(data.is_some()) + usize::from(deletes.is_some());
            let previous = read_manifest_list(&prior_list, additional, 0).unwrap();
            let manifest_count = previous.len() + additional;
            let objects = write_objects(
                metadata,
                &uri,
                previous,
                paths,
                token,
                operation.clone(),
                SnapshotRows { data, deletes },
                0,
            )
            .await
            .unwrap();
            assert_eq!(objects.len(), additional * 2 + 2);
            let metadata_object = objects.last().unwrap();
            metadata = serde_json::from_slice(&metadata_object.body).unwrap();
            uri = metadata_object.location.uri();
            let current = metadata.current_snapshot().unwrap();
            assert_eq!(current.summary().operation, operation);
            let manifest_list = &objects[objects.len() - 2].body;
            assert!(!manifest_list.is_empty());
            assert_eq!(
                read_manifest_list(manifest_list, 0, 0).unwrap().len(),
                manifest_count
            );
            assert_eq!(current.parent_snapshot_id(), first_snapshot);
            first_snapshot = Some(current.snapshot_id());
            prior_list = manifest_list.clone();
        }
        assert_eq!(metadata.snapshots().len(), 4);
    }
}
