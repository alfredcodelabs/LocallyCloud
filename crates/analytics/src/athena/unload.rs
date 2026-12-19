//! Bounded Parquet UNLOAD using the existing authorized query and S3 paths.
//! https://docs.aws.amazon.com/athena/latest/ug/unload.html
use super::*;
use parquet::basic::{
    Compression, ConvertedType, LogicalType, Repetition, TimeUnit, Type as PhysicalType,
};
use parquet::data_type::{
    BoolType, ByteArray, ByteArrayType, DataType, DoubleType, FloatType, Int32Type, Int64Type,
};
use parquet::file::properties::WriterProperties;
use parquet::file::writer::{SerializedColumnWriter, SerializedFileWriter};
use parquet::schema::types::Type;

const UNIX_EPOCH_JULIAN_DAY: i32 = 2_440_588;
const DECIMAL_CENTS_DIVISOR: i128 = 10_000_000_000_000_000;
const NANOSECONDS_PER_MICROSECOND: i128 = 1000;
const DECIMAL_PRECISION: i32 = 18;
const DECIMAL_SCALE: i32 = 2;
const MANIFEST_COLUMN_NAME: &str = "file";

pub(super) struct Unload {
    query: String,
    destination: S3Location,
    compression: Compression,
}

pub(super) fn parse(sql: &str) -> Result<Option<Unload>, String> {
    let (tokens, _) = parameters::tokens(sql).map_err(|_| "Invalid SQL tokens in UNLOAD")?;
    if !tokens.first().is_some_and(|token| token.word("UNLOAD")) {
        return Ok(None);
    }
    let open = tokens
        .get(1)
        .filter(|token| token.symbol(b'('))
        .ok_or("UNLOAD requires a parenthesized query")?;
    let mut depth = 1usize;
    let mut close = None;
    for (index, token) in tokens.iter().enumerate().skip(2) {
        if token.symbol(b'(') {
            depth += 1;
        }
        if token.symbol(b')') {
            depth -= 1;
            if depth == 0 {
                close = Some(index);
                break;
            }
        }
    }
    let close = close.ok_or("UNLOAD query has no closing parenthesis")?;
    let end = tokens.get(close).ok_or("UNLOAD query is incomplete")?;
    let query = sql
        .get(open.end..end.start)
        .filter(|query| !query.trim().is_empty())
        .ok_or("UNLOAD query is empty")?
        .to_owned();
    let mut tail = tokens
        .get(close + 1..)
        .ok_or("UNLOAD is incomplete")?
        .iter();
    if !tail.next().is_some_and(|token| token.word("TO")) {
        return Err("UNLOAD requires TO".into());
    }
    let uri = tail
        .next()
        .and_then(|token| token.string(sql))
        .ok_or("UNLOAD requires a quoted S3 destination")?;
    let destination = parse_s3_location(&uri)?;
    if !tail.next().is_some_and(|token| token.word("WITH"))
        || !tail.next().is_some_and(|token| token.symbol(b'('))
    {
        return Err("UNLOAD requires WITH properties".into());
    }
    let mut format = None;
    let mut compression = None;
    loop {
        let name = tail.next().ok_or("UNLOAD properties are incomplete")?;
        let target = if name.word("format") {
            &mut format
        } else if name.word("compression") {
            &mut compression
        } else {
            return Err("Native UNLOAD supports only format and compression properties".into());
        };
        if target.is_some() || !tail.next().is_some_and(|token| token.symbol(b'=')) {
            return Err("UNLOAD has duplicate or invalid properties".into());
        }
        *target = Some(
            tail.next()
                .and_then(|token| token.string(sql))
                .ok_or("UNLOAD properties require string values")?
                .to_ascii_uppercase(),
        );
        let separator = tail
            .next()
            .ok_or("UNLOAD properties have no closing parenthesis")?;
        if separator.symbol(b')') {
            break;
        }
        if !separator.symbol(b',') {
            return Err("Invalid UNLOAD property separator".into());
        }
    }
    if format.as_deref() != Some("PARQUET") {
        return Err("Native UNLOAD requires format = 'PARQUET'".into());
    }
    let compression = match compression.as_deref() {
        None | Some("GZIP") => Compression::GZIP(Default::default()),
        Some("SNAPPY") => Compression::SNAPPY,
        _ => return Err("Native Parquet UNLOAD supports GZIP and SNAPPY compression".into()),
    };
    if let Some(token) = tail.next() {
        if !token.symbol(b';') || tail.next().is_some() {
            return Err("UNLOAD requires exactly one statement".into());
        }
    }
    Ok(Some(Unload {
        query,
        destination,
        compression,
    }))
}

pub(super) fn is_unload(sql: &str) -> bool {
    parse(sql).is_ok_and(|query| query.is_some())
}

pub(super) fn manifest_key(prefix: &str, id: &str) -> String {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        format!("{id}-manifest.csv")
    } else {
        format!("{prefix}/{id}-manifest.csv")
    }
}

pub(super) async fn execute(
    query: Unload,
    access: duckdb::QueryAccess<'_>,
    spec: &QuerySpec,
    engine: Option<&dyn IcebergQueryEngine>,
) -> Result<(QueryResult, u64), WorkerFailure> {
    if !destination_is_empty(
        access.registry,
        access.scope,
        access.caller,
        &query.destination,
    )
    .await?
    {
        return Err(WorkerFailure::failed("UNLOAD destination must be empty", 0));
    }
    let mut select = spec.clone();
    select.query_string = query.query;
    let (result, scanned) = read_query(
        access.registry,
        access.scope,
        access.caller,
        access.record,
        &select,
        engine,
    )
    .await?;
    ensure_running(access.record)?;
    let compression = query.compression;
    let body = tokio::task::spawn_blocking(move || encode(&result, compression))
        .await
        .map_err(|_| WorkerFailure::failed("Parquet writer worker failed", scanned))?
        .map_err(|reason| WorkerFailure::failed(reason, scanned))?;
    if body.len() > MAX_RESULT_BYTES {
        return Err(WorkerFailure::failed(
            format!("UNLOAD exceeded the local output limit of {MAX_RESULT_BYTES} bytes"),
            scanned,
        ));
    }
    let id = access
        .record
        .lock()
        .map_err(|_| WorkerFailure::failed("Query state is unavailable", scanned))?
        .id
        .clone();
    let prefix = query.destination.key.trim_end_matches('/');
    let filename = format!("{id}_00000.parquet");
    let key = if prefix.is_empty() {
        filename
    } else {
        format!("{prefix}/{filename}")
    };
    ensure_running(access.record)?;
    put_object(
        access.registry,
        access.scope,
        access.caller,
        &query.destination.bucket,
        &key,
        Bytes::from(body),
        scanned,
    )
    .await?;
    let uri = S3Location {
        bucket: query.destination.bucket,
        key,
    }
    .uri();
    Ok((
        QueryResult {
            columns: vec![ResultColumn {
                name: MANIFEST_COLUMN_NAME.into(),
                kind: "varchar",
            }],
            rows: vec![vec![Some(MANIFEST_COLUMN_NAME.into())], vec![Some(uri)]],
        },
        scanned,
    ))
}

#[derive(Clone, Copy)]
enum Kind {
    String,
    Long,
    Int,
    Boolean,
    Float,
    Double,
    Date,
    Timestamp,
    Decimal,
}

impl Kind {
    fn parse(value: &str) -> Result<Self, String> {
        match value {
            "varchar" => Ok(Self::String),
            "bigint" => Ok(Self::Long),
            "integer" | "smallint" | "tinyint" => Ok(Self::Int),
            "boolean" => Ok(Self::Boolean),
            "float" => Ok(Self::Float),
            "double" => Ok(Self::Double),
            "date" => Ok(Self::Date),
            "timestamp" | "timestamptz" => Ok(Self::Timestamp),
            "decimal(18,2)" => Ok(Self::Decimal),
            _ => Err("Unsupported result column type for native Parquet UNLOAD".into()),
        }
    }
    fn schema(self, name: &str, iceberg: Option<&IcebergColumn<'_>>) -> Result<Arc<Type>, String> {
        let physical = match self {
            Self::String => PhysicalType::BYTE_ARRAY,
            Self::Long | Self::Timestamp | Self::Decimal => PhysicalType::INT64,
            Self::Int | Self::Date => PhysicalType::INT32,
            Self::Boolean => PhysicalType::BOOLEAN,
            Self::Float => PhysicalType::FLOAT,
            Self::Double => PhysicalType::DOUBLE,
        };
        let logical = match self {
            Self::String => ConvertedType::UTF8,
            Self::Date => ConvertedType::DATE,
            Self::Timestamp => ConvertedType::TIMESTAMP_MICROS,
            Self::Decimal => ConvertedType::DECIMAL,
            Self::Long | Self::Int | Self::Boolean | Self::Float | Self::Double => {
                ConvertedType::NONE
            }
        };
        let mut builder = Type::primitive_type_builder(name, physical)
            .with_repetition(Repetition::OPTIONAL)
            .with_converted_type(logical);
        if let Some(column) = iceberg {
            builder = builder.with_id(Some(column.id));
            if column.required {
                builder = builder.with_repetition(Repetition::REQUIRED);
            }
            if matches!(self, Self::Timestamp) {
                builder = builder
                    .with_converted_type(ConvertedType::NONE)
                    .with_logical_type(Some(LogicalType::timestamp(
                        column.kind == "timestamptz",
                        TimeUnit::MICROS,
                    )));
            }
        }
        if matches!(self, Self::Decimal) {
            builder = builder
                .with_precision(DECIMAL_PRECISION)
                .with_scale(DECIMAL_SCALE);
        }
        builder
            .build()
            .map(Arc::new)
            .map_err(|_| "Cannot encode Parquet schema".into())
    }
}

pub(super) fn encode(result: &QueryResult, compression: Compression) -> Result<Vec<u8>, String> {
    encode_columns(result, compression, None)
}

pub(super) struct IcebergColumn<'a> {
    pub name: &'a str,
    pub kind: &'static str,
    pub id: i32,
    pub required: bool,
}

pub(super) fn encode_iceberg(
    result: &QueryResult,
    columns: &[IcebergColumn<'_>],
) -> Result<Vec<u8>, String> {
    if columns.len() != result.columns.len() {
        return Err("Iceberg SELECT column count differs from its target schema".into());
    }
    encode_columns(result, Compression::SNAPPY, Some(columns))
}

fn encode_columns(
    result: &QueryResult,
    compression: Compression,
    iceberg: Option<&[IcebergColumn<'_>]>,
) -> Result<Vec<u8>, String> {
    let mut input_bytes = 0usize;
    for row in result.rows.iter().skip(1) {
        if row.len() != result.columns.len() {
            return Err("UNLOAD row differs from its schema".into());
        }
        for value in row.iter().flatten() {
            input_bytes = input_bytes.saturating_add(value.len());
            if input_bytes > MAX_RESULT_BYTES {
                return Err(format!(
                    "UNLOAD exceeded the local input value limit of {MAX_RESULT_BYTES} bytes"
                ));
            }
        }
    }
    let kinds = (0..result.columns.len())
        .map(|index| {
            let kind = iceberg.map_or(result.columns[index].kind, |fields| fields[index].kind);
            Kind::parse(kind)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let fields = result
        .columns
        .iter()
        .zip(&kinds)
        .enumerate()
        .map(|(index, (column, kind))| {
            let field = iceberg.map(|fields| &fields[index]);
            kind.schema(field.map_or(&column.name, |field| field.name), field)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let schema = Arc::new(
        Type::group_type_builder("athena")
            .with_fields(fields)
            .build()
            .map_err(|_| "Cannot encode Parquet schema")?,
    );
    let properties = Arc::new(
        WriterProperties::builder()
            .set_compression(compression)
            .build(),
    );
    let mut bytes = Vec::new();
    {
        let mut writer = SerializedFileWriter::new(&mut bytes, schema, properties)
            .map_err(|_| "Cannot create Parquet writer")?;
        let mut group = writer
            .next_row_group()
            .map_err(|_| "Cannot create Parquet row group")?;
        for (index, kind) in kinds.iter().enumerate() {
            let values = ParquetValues {
                rows: result.rows.get(1..).unwrap_or_default(),
                index,
                required: iceberg.is_some_and(|fields| fields[index].required),
            };
            let mut column = group
                .next_column()
                .map_err(|_| "Cannot create Parquet column")?
                .ok_or("Missing Parquet writer column")?;
            match kind {
                Kind::String => values
                    .write::<ByteArrayType>(&mut column, |value| Ok(ByteArray::from(value)))?,
                Kind::Long => values.write::<Int64Type>(&mut column, number)?,
                Kind::Int => values.write::<Int32Type>(&mut column, number)?,
                Kind::Boolean => values.write::<BoolType>(&mut column, number)?,
                Kind::Float => values.write::<FloatType>(&mut column, number)?,
                Kind::Double => values.write::<DoubleType>(&mut column, number)?,
                Kind::Date => values.write::<Int32Type>(&mut column, |value| {
                    let format =
                        time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
                            .map_err(|_| "Invalid date format")?;
                    let date = time::Date::parse(value, &format)
                        .map_err(|_| "Invalid date in UNLOAD result")?;
                    date.to_julian_day()
                        .checked_sub(UNIX_EPOCH_JULIAN_DAY)
                        .ok_or_else(|| "UNLOAD date is out of range".into())
                })?,
                Kind::Timestamp => values.write::<Int64Type>(&mut column, |value| {
                    let value = time::OffsetDateTime::parse(
                        value,
                        &time::format_description::well_known::Rfc3339,
                    )
                    .map_err(|_| "Invalid timestamp in UNLOAD result")?;
                    i64::try_from(value.unix_timestamp_nanos() / NANOSECONDS_PER_MICROSECOND)
                        .map_err(|_| "UNLOAD timestamp is out of range".into())
                })?,
                Kind::Decimal => values.write::<Int64Type>(&mut column, |value| {
                    let scaled = sql::decimal_comparable(value)
                        .filter(|value| value % DECIMAL_CENTS_DIVISOR == 0)
                        .ok_or("Invalid decimal in UNLOAD result")?;
                    i64::try_from(scaled / DECIMAL_CENTS_DIVISOR)
                        .map_err(|_| "UNLOAD decimal is out of range".into())
                })?,
            }
            column.close().map_err(|_| "Cannot finish Parquet column")?;
        }
        group
            .close()
            .map_err(|_| "Cannot finish Parquet row group")?;
        writer.close().map_err(|_| "Cannot finish Parquet file")?;
    }
    Ok(bytes)
}

fn number<T: std::str::FromStr>(value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| "Invalid scalar in UNLOAD result".into())
}

struct ParquetValues<'a> {
    rows: &'a [Vec<Option<String>>],
    index: usize,
    required: bool,
}

impl ParquetValues<'_> {
    fn write<T: DataType>(
        &self,
        column: &mut SerializedColumnWriter<'_>,
        parse: impl Fn(&str) -> Result<T::T, String>,
    ) -> Result<(), String> {
        let mut values = Vec::new();
        let mut definitions = Vec::new();
        for row in self.rows {
            match row
                .get(self.index)
                .ok_or("Parquet row differs from its schema")?
            {
                Some(value) => {
                    values.push(parse(value)?);
                    definitions.push(1);
                }
                None if self.required => return Err("Required Iceberg column contains NULL".into()),
                None => definitions.push(0),
            }
        }
        column
            .typed::<T>()
            .write_batch(&values, (!self.required).then_some(&definitions), None)
            .map_err(|_| "Cannot encode Parquet values")?;
        Ok(())
    }
}
