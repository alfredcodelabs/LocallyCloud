use super::*;
use iceberg::io::FileIO;
use iceberg::spec::{
    DataContentType, DataFile, DataFileBuilder, DataFileFormat, Literal, ManifestContentType,
    ManifestFile, ManifestListWriter, ManifestWriterBuilder, NestedField, Operation, PrimitiveType,
    Schema, Snapshot, Struct, Summary, TableMetadata, TableMetadataBuilder, Transform, Type,
    UnboundPartitionSpec,
};
use iceberg::TableCreation;
use parquet::data_type::{ByteArray, ByteArrayType, Int64Type};
use parquet::file::properties::WriterProperties;
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::parser::parse_message_type;

const ROOT: &str = "s3://analytics-data/events";
const FIRST_FILE: &str = "events/data/first.parquet";
const SECOND_FILE: &str = "events/data/second.parquet";
const DELETE_FILE: &str = "events/data/deletes.parquet";
const SNAPSHOT_ID: i64 = 42;
const SEQUENCE: i64 = 1;
const METADATA: &str = "events/metadata/v1.metadata.json";
const MANIFEST_LIST: &str = "events/metadata/snap.avro";

#[test]
fn validates_delete_manifest_file_content_and_format() {
    let file = |content, format: &str| {
        AvroValue::Record(vec![
            ("content".into(), AvroValue::Int(content)),
            ("file_format".into(), AvroValue::String(format.into())),
        ])
    };
    for content in [
        DataContentType::PositionDeletes,
        DataContentType::EqualityDeletes,
    ] {
        let record = file(content as i32, "PARQUET");
        assert!(validate_file_content(&record, ManifestContentType::Deletes, 0).is_ok());
        assert!(validate_file_content(&record, ManifestContentType::Data, 0).is_err());
    }
    let record = file(DataContentType::PositionDeletes as i32, "PUFFIN");
    assert!(matches!(
        validate_file_content(&record, ManifestContentType::Deletes, 0),
        Err(WorkerFailure::Failed { reason, .. }) if reason.contains("only Parquet")
    ));
}

#[derive(Clone, Copy)]
enum TestFile<'a> {
    Data(Option<&'a str>),
    Delete(&'a str),
}

fn parquet_file(ids: &[i64], kind: TestFile<'_>) -> Bytes {
    // Iceberg v2 reserves these two Parquet field IDs for positional deletes.
    // https://iceberg.apache.org/spec/#position-delete-files
    let schema = match kind {
        TestFile::Delete(_) => {
            "message deletes { REQUIRED BINARY file_path (UTF8) = 2147483546; REQUIRED INT64 pos = 2147483545; }"
        }
        TestFile::Data(_) => "message data { REQUIRED INT64 id = 1; OPTIONAL BINARY zone (UTF8) = 2; }",
    };
    let mut bytes = Vec::new();
    let mut file = SerializedFileWriter::new(
        &mut bytes,
        Arc::new(parse_message_type(schema).unwrap()),
        Arc::new(WriterProperties::builder().build()),
    )
    .unwrap();
    let mut group = file.next_row_group().unwrap();
    if let TestFile::Delete(path) = kind {
        let mut paths = group.next_column().unwrap().unwrap();
        paths
            .typed::<ByteArrayType>()
            .write_batch(&vec![ByteArray::from(path); ids.len()], None, None)
            .unwrap();
        paths.close().unwrap();
    }
    let mut numbers = group.next_column().unwrap().unwrap();
    numbers
        .typed::<Int64Type>()
        .write_batch(ids, None, None)
        .unwrap();
    numbers.close().unwrap();
    if let TestFile::Data(zone) = kind {
        let mut zones = group.next_column().unwrap().unwrap();
        let values = zone
            .map(|value| vec![ByteArray::from(value); ids.len()])
            .unwrap_or_default();
        let levels = vec![i16::from(zone.is_some()); ids.len()];
        zones
            .typed::<ByteArrayType>()
            .write_batch(&values, Some(&levels), None)
            .unwrap();
        zones.close().unwrap();
    }
    group.close().unwrap();
    file.close().unwrap();
    Bytes::from(bytes)
}

fn descriptor(
    key: &str,
    size: usize,
    count: u64,
    kind: DataContentType,
    zone: Option<&str>,
) -> DataFile {
    DataFileBuilder::default()
        .content(kind)
        .file_path(format!("s3://analytics-data/{key}"))
        .file_format(DataFileFormat::Parquet)
        .record_count(count)
        .file_size_in_bytes(size as u64)
        .partition(Struct::from_iter([zone.map(Literal::string)]))
        .build()
        .unwrap()
}

async fn manifest(
    io: &FileIO,
    metadata: &TableMetadata,
    key: &str,
    kind: ManifestContentType,
    files: Vec<DataFile>,
) -> (ManifestFile, Bytes) {
    let path = format!("memory:///{key}");
    let writer = ManifestWriterBuilder::new(
        io.new_output(&path).unwrap(),
        Some(SNAPSHOT_ID),
        metadata.current_schema().clone(),
        metadata.default_partition_spec().as_ref().clone(),
    );
    let mut writer = match kind {
        ManifestContentType::Data => writer.build_v2_data(),
        ManifestContentType::Deletes => writer.build_v2_deletes(),
    };
    for file in files {
        writer.add_file(file, SEQUENCE).unwrap();
    }
    let mut descriptor = writer.write_manifest_file().await.unwrap();
    descriptor.manifest_path = format!("s3://analytics-data/{key}");
    let body = io.new_input(&path).unwrap().read().await.unwrap();
    (descriptor, body)
}

async fn seed_snapshot(registry: &Weak<ServiceRegistry>, scope: &Scope) {
    let schema = Schema::builder()
        .with_fields([
            NestedField::required(1, "id", Type::Primitive(PrimitiveType::Long)).into(),
            NestedField::optional(2, "zone", Type::Primitive(PrimitiveType::String)).into(),
        ])
        .build()
        .unwrap();
    let spec = UnboundPartitionSpec::builder()
        .add_partition_field(2, "zone", Transform::Identity)
        .unwrap()
        .build();
    let metadata = TableMetadataBuilder::from_table_creation(
        TableCreation::builder()
            .name("events".into())
            .location(ROOT.into())
            .schema(schema)
            .partition_spec(spec)
            .build(),
    )
    .unwrap()
    .build()
    .unwrap()
    .metadata;
    let data_a = parquet_file(&[10, 20, 30], TestFile::Data(Some("north")));
    let data_b = parquet_file(&[20, 40], TestFile::Data(None));
    let deletes = parquet_file(
        &[1],
        TestFile::Delete(&format!("s3://analytics-data/{FIRST_FILE}")),
    );
    let io = FileIO::new_with_memory();
    let data_key = "events/metadata/data.avro";
    let (data_manifest, data_body) = manifest(
        &io,
        &metadata,
        data_key,
        ManifestContentType::Data,
        vec![
            descriptor(
                FIRST_FILE,
                data_a.len(),
                3,
                DataContentType::Data,
                Some("north"),
            ),
            descriptor(SECOND_FILE, data_b.len(), 2, DataContentType::Data, None),
        ],
    )
    .await;
    let delete_key = "events/metadata/deletes.avro";
    let (delete_manifest, delete_body) = manifest(
        &io,
        &metadata,
        delete_key,
        ManifestContentType::Deletes,
        vec![descriptor(
            DELETE_FILE,
            deletes.len(),
            1,
            DataContentType::PositionDeletes,
            Some("north"),
        )],
    )
    .await;
    let mut writer = ManifestListWriter::v2(
        io.new_output("memory:///snap.avro")
            .unwrap()
            .writer()
            .await
            .unwrap(),
        SNAPSHOT_ID,
        None,
        SEQUENCE,
    );
    writer
        .add_manifests([data_manifest, delete_manifest].into_iter())
        .unwrap();
    writer.close().await.unwrap();
    let list = io
        .new_input("memory:///snap.avro")
        .unwrap()
        .read()
        .await
        .unwrap();
    let snapshot = Snapshot::builder()
        .with_snapshot_id(SNAPSHOT_ID)
        .with_sequence_number(SEQUENCE)
        .with_timestamp_ms(metadata.last_updated_ms())
        .with_manifest_list(format!("s3://analytics-data/{MANIFEST_LIST}"))
        .with_summary(Summary {
            operation: Operation::Delete,
            additional_properties: HashMap::new(),
        })
        .with_schema_id(metadata.current_schema_id())
        .build();
    let metadata = metadata
        .into_builder(None)
        .set_branch_snapshot(snapshot, "main")
        .unwrap()
        .build()
        .unwrap()
        .metadata;
    let metadata = Bytes::from(serde_json::to_vec(&metadata).unwrap());
    for (key, body) in [
        (FIRST_FILE, data_a),
        (SECOND_FILE, data_b),
        (DELETE_FILE, deletes),
        (data_key, data_body),
        (delete_key, delete_body),
        (MANIFEST_LIST, list),
        (METADATA, metadata),
    ] {
        put_object(registry, scope, None, "analytics-data", key, body, 0)
            .await
            .unwrap();
    }
    let _: Value = glue_json_request(
        registry,
        scope,
        None,
        "CreateTable",
        json!({
            "DatabaseName": "analytics_db",
            "TableInput": {
                "Name": "position_events",
                "Parameters": {
                    "table_type": "ICEBERG",
                    "metadata_location": format!("s3://analytics-data/{METADATA}")
                },
                "StorageDescriptor": {"Location": ROOT}
            }
        }),
    )
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires explicitly installed official DuckDB CLI and matching avro/iceberg extensions"]
async fn duckdb_reads_position_deletes_from_authorized_iceberg_mirror() {
    let executable = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_BIN").unwrap();
    let extensions = std::env::var_os("LOCALLYCLOUD_TEST_DUCKDB_EXTENSIONS_DIR").unwrap();
    let work = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("athena-position-deletes-{}", Uuid::new_v4()));
    let (registry, _) = super::super::tests::analytics_registry();
    locallycloud_s3::register(&registry);
    let scope = Scope::new(super::super::tests::ACCOUNT_ID, super::super::tests::REGION);
    let weak = Arc::downgrade(&registry);
    assert!(s3_request(
        &weak,
        &scope,
        None,
        "s3:CreateBucket",
        "arn:aws:s3:::analytics-data".into(),
        Method::PUT,
        "/analytics-data".parse().unwrap(),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await
    .unwrap()
    .status()
    .is_success());
    super::super::tests::seed_glue_catalog(&registry, &scope).await;
    seed_snapshot(&weak, &scope).await;
    let engine = Arc::new(DuckDbEngine::new(
        executable.into(),
        extensions.into(),
        work.clone(),
    ));
    let handler = AthenaHandler::with_query_engine(weak.clone(), Some(engine.clone()));
    let request = ServiceRequest {
        method: Method::POST,
        uri: "/".parse().unwrap(),
        headers: HeaderMap::new(),
        body: Bytes::new(),
        region: scope.region().into(),
        account_id: scope.account_id().into(),
        request_id: "position-delete-query".into(),
    };
    let mut last_record = None;
    for (query, column, expected) in [
        (
            "SELECT count(*) AS live FROM analytics_db.position_events",
            "live",
            vec!["4"],
        ),
        (
            "SELECT id FROM analytics_db.position_events ORDER BY id",
            "id",
            vec!["10", "20", "30", "40"],
        ),
    ] {
        let start = handler
            .start_query_execution(
                serde_json::from_value(json!({
                    "QueryString": query,
                    "ResultConfiguration": {"OutputLocation": "s3://analytics-data/results/"}
                }))
                .unwrap(),
                &request,
                None,
            )
            .await
            .unwrap();
        let id = start["QueryExecutionId"].as_str().unwrap();
        let record = handler
            .query(scope.account_id(), scope.region(), id)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if !matches!(
                    record.lock().unwrap().state,
                    QueryState::Queued | QueryState::Running
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        {
            let record = record.lock().unwrap();
            assert_eq!(record.state, QueryState::Succeeded, "{:?}", record.reason);
        }
        let actual = handler
            .get_query_results(
                GetQueryResultsRequest {
                    query_result_type: None,
                    query_execution_id: id.into(),
                    max_results: None,
                    next_token: None,
                },
                &request,
                None,
            )
            .await
            .unwrap();
        let rows = actual["ResultSet"]["Rows"].as_array().unwrap();
        let values = rows
            .iter()
            .map(|row| row["Data"][0]["VarCharValue"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            values,
            std::iter::once(column).chain(expected).collect::<Vec<_>>()
        );
        last_record = Some(record);
    }
    let record = last_record.unwrap();
    record.lock().unwrap().state = QueryState::Running;
    let access = || QueryAccess {
        registry: &weak,
        scope: &scope,
        caller: None,
        record: &record,
    };
    let metadata = format!("s3://analytics-data/{METADATA}");
    let target = MutationTarget {
        database: "analytics_db",
        table: "position_events",
        relation: "lc_target",
        file_column: "lc_file",
        row_column: "lc_pos",
        expected_metadata: &metadata,
        allow_values: true,
    };
    // The regular source view for a self-merge keeps its original schema.
    let query = concat!(
        "SELECT src.*, t.lc_file, t.lc_pos FROM lc_target AS t ",
        "JOIN analytics_db.position_events AS src ON t.id = src.id ",
        "WHERE t.id IN (20,30) ORDER BY src.id",
    );
    let mutation = engine
        .query_mutation(access(), query, None, target)
        .await
        .unwrap();
    let first = format!("s3://analytics-data/{FIRST_FILE}");
    let second = format!("s3://analytics-data/{SECOND_FILE}");
    assert_eq!(
        mutation.result.rows,
        vec![
            vec![
                Some("id".into()),
                Some("zone".into()),
                Some("lc_file".into()),
                Some("lc_pos".into())
            ],
            vec![
                Some("20".into()),
                None,
                Some(second.clone()),
                Some("0".into())
            ],
            vec![
                Some("30".into()),
                Some("north".into()),
                Some(first.clone()),
                Some("2".into())
            ],
        ],
    );
    assert_eq!(
        mutation.partitions,
        HashMap::from([(first, Some("north".into())), (second, None)])
    );
    let stale_target = MutationTarget {
        expected_metadata: "s3://analytics-data/events/metadata/stale.metadata.json",
        ..target
    };
    assert!(matches!(
        engine
            .query_mutation(access(), query, None, stale_target)
            .await,
        Err(WorkerFailure::Failed {
            kind: Some(crate::athena::QueryFailureKind::IcebergCommitConflict),
            ..
        })
    ));
    let current = get_object(&weak, &scope, None, "analytics-data", METADATA, 0)
        .await
        .unwrap();
    let mut evolved = serde_json::from_slice::<Value>(&current).unwrap();
    evolved["partition-specs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"spec-id":1,"fields":[]}));
    evolved["default-spec-id"] = json!(1);
    put_object(
        &weak,
        &scope,
        None,
        "analytics-data",
        METADATA,
        serde_json::to_vec(&evolved).unwrap().into(),
        0,
    )
    .await
    .unwrap();
    assert!(matches!(
        engine.query_mutation(access(), query, None, target).await,
        Err(WorkerFailure::Failed { reason, .. }) if reason.contains("current partition spec")
    ));
    tokio::fs::remove_dir_all(work).await.unwrap();
}
