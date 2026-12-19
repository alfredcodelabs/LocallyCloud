//! Iceberg v2 position delete layout, ordered by original data URI then physical row.
//! https://iceberg.apache.org/spec/#position-delete-files
use super::*;
use iceberg::metadata_columns::{
    RESERVED_FIELD_ID_DELETE_FILE_PATH, RESERVED_FIELD_ID_DELETE_FILE_POS,
};
use parquet::basic::Compression;
use parquet::data_type::{ByteArray, ByteArrayType, Int64Type};
use parquet::file::{properties::WriterProperties, writer::SerializedFileWriter};
use parquet::schema::parser::parse_message_type;

pub(super) fn encode(
    mut positions: Vec<PositionDelete>,
    scanned: u64,
) -> Result<Bytes, WorkerFailure> {
    let failed =
        || WorkerFailure::failed("Could not encode Iceberg position delete Parquet", scanned);
    positions.sort_unstable();
    if positions.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(WorkerFailure::failed(
            "Iceberg mutation reported the same target position more than once",
            scanned,
        ));
    }
    let schema = format!(
        "message position_deletes {{ REQUIRED BINARY file_path (UTF8) = {RESERVED_FIELD_ID_DELETE_FILE_PATH}; REQUIRED INT64 pos = {RESERVED_FIELD_ID_DELETE_FILE_POS}; }}",
    );
    let schema = Arc::new(parse_message_type(&schema).map_err(|_| failed())?);
    let properties = Arc::new(
        WriterProperties::builder()
            .set_compression(Compression::SNAPPY)
            .build(),
    );
    let mut writer =
        SerializedFileWriter::new(Vec::new(), schema, properties).map_err(|_| failed())?;
    let mut group = writer.next_row_group().map_err(|_| failed())?;
    let mut files = group
        .next_column()
        .map_err(|_| failed())?
        .ok_or_else(failed)?;
    let names = positions
        .iter()
        .map(|position| ByteArray::from(position.file.as_str()))
        .collect::<Vec<_>>();
    files
        .typed::<ByteArrayType>()
        .write_batch(&names, None, None)
        .map_err(|_| failed())?;
    files.close().map_err(|_| failed())?;
    let mut indices = group
        .next_column()
        .map_err(|_| failed())?
        .ok_or_else(failed)?;
    let values = positions
        .iter()
        .map(|position| i64::try_from(position.row))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| failed())?;
    indices
        .typed::<Int64Type>()
        .write_batch(&values, None, None)
        .map_err(|_| failed())?;
    indices.close().map_err(|_| failed())?;
    group.close().map_err(|_| failed())?;
    writer.into_inner().map(Bytes::from).map_err(|_| failed())
}
