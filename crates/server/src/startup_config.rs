//! Resolve startup inputs once; services receive validated, immutable settings.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use crate::ec2_runtime::Ec2RuntimeConfig;
use locallycloud_apigateway::ApiGatewayConfig;
use locallycloud_cloudformation::CloudFormationConfig;
use locallycloud_cloudfront::{CloudFrontConfig, ViewerCountries};
use locallycloud_cloudwatch_logs::LogsConfig;
use locallycloud_cognito::CognitoConfig;
use locallycloud_core::config::LocallyCloudConfig;
use locallycloud_core::observability::{LogColor, LogFormat, LoggingConfig};
use locallycloud_dynamodb::DynamoDbConfig;
use locallycloud_eventbridge::EventBridgeConfig;
use locallycloud_firehose::FirehoseConfig;
use locallycloud_iam_sts::{IamConfig, IamCredentials};
use locallycloud_kinesis::KinesisConfig;
use locallycloud_lambda::config::{LambdaExecutionConfig, ResolvedLambdaExecutionConfig};
use locallycloud_s3::{S3Config, S3CredentialSources};
use locallycloud_ses::{SesConfig, SesCredentials};
use locallycloud_sns::SnsConfig;
use locallycloud_sqs::SqsConfig;
use locallycloud_state::StateDb;
use locallycloud_stepfunctions::StepFunctionsConfig;
use serde::{Deserialize, Deserializer};
use tokio::io::AsyncReadExt;

const MAX_CONFIG_BYTES: u64 = 64 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    #[error("invalid startup configuration: {0}")]
    Invalid(String),
    #[error("configuration file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid configuration document at line {line}, column {column}; check field names and types")]
    Document { line: usize, column: usize },
    #[error(transparent)]
    State(#[from] locallycloud_state::StateError),
    #[error("state startup task failed")]
    StateTask,
}

pub struct StartupConfig {
    pub common: LocallyCloudConfig,
    pub iam: IamConfig,
    pub iam_credentials: IamCredentials,
    pub lambda: ResolvedLambdaExecutionConfig,
    pub duckdb: DuckDbConfig,
    pub ec2: Ec2RuntimeConfig,
    pub cloudformation: CloudFormationConfig,
    pub cloudfront: ViewerCountries,
    pub apigateway: ApiGatewayConfig,
    pub state: StateConfig,
    pub logging: LoggingConfig,
    pub s3: S3Config,
    pub s3_credential_sources: std::sync::Arc<S3CredentialSources>,
    pub sqs: SqsConfig,
    pub ses: SesConfig,
    pub ses_credentials: SesCredentials,
    pub dynamodb: DynamoDbConfig,
    pub eventbridge: EventBridgeConfig,
    pub stepfunctions: StepFunctionsConfig,
    pub sns: SnsConfig,
    pub kinesis: KinesisConfig,
    pub firehose: FirehoseConfig,
    pub ssm: locallycloud_ssm::SsmConfig,
    pub secretsmanager: locallycloud_secretsmanager::SecretsManagerConfig,
    pub kms: locallycloud_kms::KmsConfig,
    pub monitoring: locallycloud_cloudwatch_monitoring::MonitoringConfig,
    pub cognito: CognitoConfig,
    pub rds_data: locallycloud_rds_data::RdsDataRuntimeConfig,
    pub cloudtrail: locallycloud_cloudtrail::CloudTrailConfig,
    pub logs: LogsConfig,
    pub rds: locallycloud_rds::ResolvedRdsConfig,
    pub route53: locallycloud_route53::Route53Config,
    pub ecr: locallycloud_ecr::EcrConfig,
}

pub struct StateConfig {
    pub path: PathBuf,
}

impl StateConfig {
    pub async fn load() -> Result<Self, StartupError> {
        let get = |name: &str| std::env::var_os(name);
        Self::resolve(load_document(&get).await?.state.path, &get)
    }

    fn resolve(
        configured_path: Option<PathBuf>,
        get: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<Self, StartupError> {
        let path = match get("LOCALLYCLOUD_STATE_DB") {
            Some(path) => absolute(path.into(), "LOCALLYCLOUD_STATE_DB")?,
            None => match configured_path {
                Some(path) => absolute(path, "state.path")?,
                None => StateDb::default_path_from_lookup(get)?,
            },
        };
        Ok(Self { path })
    }

    pub async fn open(&self) -> Result<StateDb, StartupError> {
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || StateDb::open(path))
            .await
            .map_err(|_| StartupError::StateTask)?
            .map_err(StartupError::from)
    }
}

// Omitted fields inherit defaults; explicit null is a configuration error.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CommonOverrides {
    #[serde(deserialize_with = "present")]
    host: Option<String>,
    #[serde(deserialize_with = "present")]
    port: Option<u16>,
    #[serde(deserialize_with = "present")]
    region: Option<String>,
    #[serde(deserialize_with = "present")]
    account_id: Option<String>,
    #[serde(deserialize_with = "present")]
    allow_http: Option<bool>,
    #[serde(deserialize_with = "present")]
    ui_enabled: Option<bool>,
    #[serde(deserialize_with = "present")]
    upstream_timeout_secs: Option<u64>,
    #[serde(deserialize_with = "present")]
    max_request_body_bytes: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct StateOverrides {
    #[serde(deserialize_with = "present")]
    path: Option<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DuckDbOverrides {
    executable: Option<PathBuf>,
    extensions_dir: Option<PathBuf>,
    work_dir: Option<PathBuf>,
}

pub struct DuckDbConfig {
    pub executable: Option<PathBuf>,
    pub extensions_dir: PathBuf,
    pub work_dir: PathBuf,
}

impl DuckDbOverrides {
    fn resolve(self, get: &dyn Fn(&str) -> Option<OsString>) -> Result<DuckDbConfig, StartupError> {
        let cache = get("XDG_CACHE_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(get("HOME").unwrap_or_else(|| ".".into())).join(".cache")
            })
            .join("locallycloud/analytics/duckdb");
        let resolve = |setting: &str, value: Option<PathBuf>| {
            get(setting)
                .map(PathBuf::from)
                .or(value)
                .map(|path| {
                    if path.as_os_str().is_empty() {
                        return Err(invalid(setting));
                    }
                    Ok(std::path::absolute(path)?)
                })
                .transpose()
        };
        Ok(DuckDbConfig {
            executable: resolve("LOCALLYCLOUD_DUCKDB_BIN", self.executable)?,
            extensions_dir: resolve("LOCALLYCLOUD_DUCKDB_EXTENSIONS_DIR", self.extensions_dir)?
                .unwrap_or(std::path::absolute(cache.join("extensions"))?),
            work_dir: resolve("LOCALLYCLOUD_DUCKDB_WORK_DIR", self.work_dir)?
                .unwrap_or(std::path::absolute(cache.join("queries"))?),
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    common: CommonOverrides,
    iam: IamConfig,
    lambda: LambdaExecutionConfig,
    duckdb: DuckDbOverrides,
    ec2: Ec2RuntimeConfig,
    cloudformation: CloudFormationConfig,
    cloudfront: CloudFrontConfig,
    apigateway: ApiGatewayConfig,
    state: StateOverrides,
    logging: LoggingConfig,
    s3: S3Config,
    sqs: SqsConfig,
    ses: SesConfig,
    dynamodb: DynamoDbConfig,
    eventbridge: EventBridgeConfig,
    stepfunctions: StepFunctionsConfig,
    sns: SnsConfig,
    kinesis: KinesisConfig,
    firehose: FirehoseConfig,
    ssm: locallycloud_ssm::SsmConfig,
    secretsmanager: locallycloud_secretsmanager::SecretsManagerConfig,
    kms: locallycloud_kms::KmsConfig,
    monitoring: locallycloud_cloudwatch_monitoring::MonitoringConfig,
    cognito: CognitoConfig,
    rds_data: locallycloud_rds_data::RdsDataRuntimeConfig,
    cloudtrail: locallycloud_cloudtrail::CloudTrailConfig,
    logs: LogsConfig,
    rds: locallycloud_rds::RdsConfig,
    route53: locallycloud_route53::Route53Config,
    ecr: locallycloud_ecr::EcrConfig,
}

fn invalid(setting: &str) -> StartupError {
    StartupError::Invalid(format!("{setting} is empty, invalid or not UTF-8"))
}

fn absolute(path: PathBuf, setting: &str) -> Result<PathBuf, StartupError> {
    if !path.is_absolute() {
        return Err(StartupError::Invalid(format!(
            "{setting} must be an absolute path"
        )));
    }
    Ok(path)
}

fn configuration_path(
    get: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Option<(PathBuf, bool)>, StartupError> {
    if let Some(path) = get("LOCALLYCLOUD_CONFIG_FILE") {
        return Ok(Some((
            absolute(path.into(), "LOCALLYCLOUD_CONFIG_FILE")?,
            true,
        )));
    }
    let base = match get("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(path) => absolute(path.into(), "XDG_CONFIG_HOME")?,
        None => match get("HOME").filter(|v| !v.is_empty()) {
            Some(path) => absolute(path.into(), "HOME")?.join(".config"),
            None => return Ok(None),
        },
    };
    Ok(Some((base.join("locallycloud/config.json"), false)))
}

async fn load_document(get: &dyn Fn(&str) -> Option<OsString>) -> Result<FileConfig, StartupError> {
    match configuration_path(get)? {
        Some((path, explicit)) => read_file(path, explicit).await,
        None => Ok(FileConfig::default()),
    }
}

pub async fn runtime_packs_dir() -> Result<PathBuf, StartupError> {
    let get = |name: &str| std::env::var_os(name);
    let document = load_document(&get).await?;
    Ok(document
        .lambda
        .resolve_with(&get, &std::env::current_dir()?)
        .map_err(StartupError::Invalid)?
        .runtime_packs_dir)
}

impl StartupConfig {
    pub async fn load() -> Result<Self, StartupError> {
        Self::load_with(&|name| std::env::var_os(name)).await
    }

    async fn load_with(get: &dyn Fn(&str) -> Option<OsString>) -> Result<Self, StartupError> {
        Self::resolve(load_document(get).await?, get)
    }

    fn resolve(
        document: FileConfig,
        get: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<Self, StartupError> {
        let common = resolve_common(document.common, get)?;
        let s3 = document
            .s3
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let s3_credential_sources = std::sync::Arc::new(
            S3CredentialSources::from_lookup(get).map_err(StartupError::Invalid)?,
        );
        let sqs = document
            .sqs
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let dynamodb = document
            .dynamodb
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let eventbridge = document
            .eventbridge
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let stepfunctions = document
            .stepfunctions
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let ses = document
            .ses
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let ses_credentials =
            SesCredentials::from_lookup(&ses, get).map_err(StartupError::Invalid)?;
        let sns = document
            .sns
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let kinesis = document
            .kinesis
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let firehose = document
            .firehose
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let ssm = document
            .ssm
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let secretsmanager = document
            .secretsmanager
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let kms = document
            .kms
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        kms.validate_bind(common.listen_addr)
            .map_err(StartupError::Invalid)?;
        let monitoring = document
            .monitoring
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let cognito = document
            .cognito
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let rds_data = document
            .rds_data
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let cloudtrail = document
            .cloudtrail
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let logs = document
            .logs
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let mut logging = document.logging;
        if let Some(value) = get("RUST_LOG") {
            logging.filter = value.into_string().map_err(|_| invalid("RUST_LOG"))?;
        }
        if let Some(value) = get("LOCALLYCLOUD_LOG_FORMAT") {
            logging.format = match value.to_str() {
                Some("auto") => LogFormat::Auto,
                Some("pretty") => LogFormat::Pretty,
                Some("json") => LogFormat::Json,
                _ => return Err(invalid("LOCALLYCLOUD_LOG_FORMAT")),
            };
        }
        if let Some(value) = get("LOCALLYCLOUD_LOG_COLOR") {
            logging.color = match value.to_str() {
                Some("auto") => LogColor::Auto,
                Some("always") => LogColor::Always,
                Some("never") => LogColor::Never,
                _ => return Err(invalid("LOCALLYCLOUD_LOG_COLOR")),
            };
        }
        if logging.color == LogColor::Auto && get("NO_COLOR").is_some_and(|value| !value.is_empty())
        {
            logging.color = LogColor::Never;
        }
        logging.validate().map_err(StartupError::Invalid)?;
        let iam = if ["LOCALLYCLOUD_IAM_ENFORCEMENT", "LOCALSTACK_IAM_ENFORCEMENT"]
            .iter()
            .any(|key| get(key).is_some())
        {
            IamConfig::from_lookup(get).map_err(|error| StartupError::Invalid(error.to_string()))?
        } else {
            document.iam
        };
        let iam_credentials = IamCredentials::from_lookup(&common.account_id, iam, get)
            .map_err(|error| StartupError::Invalid(error.to_string()))?;
        let current_dir = std::env::current_dir()?;
        let ecr = document
            .ecr
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        let route53 = document
            .route53
            .resolve_with(get)
            .map_err(StartupError::Invalid)?;
        // The RDS directory follows either form of an explicit SQLite override.
        let rds_lookup = |name: &str| {
            get(name).or_else(|| match name {
                "LOCALLYCLOUD_STATE_DB" => document
                    .state
                    .path
                    .as_ref()
                    .map(|path| path.as_os_str().to_owned()),
                _ => None,
            })
        };
        let rds = document
            .rds
            .resolve_with(&rds_lookup, &current_dir)
            .map_err(StartupError::Invalid)?;
        let lambda = document
            .lambda
            .resolve_with(get, &current_dir)
            .map_err(StartupError::Invalid)?;
        let ec2 = document
            .ec2
            .resolve_with(get, &current_dir)
            .map_err(StartupError::Invalid)?;
        let mut cloudformation = document.cloudformation;
        if let Some(value) = get("LOCALLYCLOUD_CLOUDFORMATION_OPERATION_CAPACITY") {
            cloudformation.operation_capacity = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| invalid("LOCALLYCLOUD_CLOUDFORMATION_OPERATION_CAPACITY"))?;
        }
        if let Some(value) = get("LOCALLYCLOUD_CLOUDFORMATION_CUSTOM_RESOURCE_POLL_INTERVAL_MS") {
            cloudformation.custom_resource_poll_interval_ms = value
                .to_str()
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| {
                    invalid("LOCALLYCLOUD_CLOUDFORMATION_CUSTOM_RESOURCE_POLL_INTERVAL_MS")
                })?;
        }
        cloudformation.validate().map_err(StartupError::Invalid)?;
        let cloudfront = document
            .cloudfront
            .resolve()
            .map_err(|error| StartupError::Invalid(error.into()))?;
        let mut apigateway = document.apigateway;
        for (name, target) in [
            (
                "LOCALLYCLOUD_APIGATEWAY_HTTP_CLIENT_CACHE_CAPACITY",
                &mut apigateway.http_client_cache_capacity,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_HTTP_MAX_IDLE_PER_HOST",
                &mut apigateway.http_max_idle_per_host,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_HTTP_IDLE_TIMEOUT_SECS",
                &mut apigateway.http_idle_timeout_secs,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_WEBSOCKET_SEND_TIMEOUT_MS",
                &mut apigateway.websocket_send_timeout_ms,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_WEBSOCKET_OUTBOUND_CHANNEL_CAPACITY",
                &mut apigateway.websocket_outbound_channel_capacity,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_WEBSOCKET_OUTBOUND_HISTORY_CAPACITY",
                &mut apigateway.websocket_outbound_history_capacity,
            ),
            (
                "LOCALLYCLOUD_APIGATEWAY_AUTHORIZER_CACHE_CAPACITY",
                &mut apigateway.authorizer_cache_capacity,
            ),
        ] {
            if let Some(value) = get(name) {
                *target = value
                    .to_str()
                    .and_then(|value| value.parse().ok())
                    .ok_or_else(|| invalid(name))?;
            }
        }
        if let Some(value) = get("LOCALLYCLOUD_HTTP_INTEGRATION_LOCAL_ORIGINS") {
            apigateway.http_local_origins = serde_json::from_str(
                value
                    .to_str()
                    .ok_or_else(|| invalid("LOCALLYCLOUD_HTTP_INTEGRATION_LOCAL_ORIGINS"))?,
            )
            .map_err(|_| invalid("LOCALLYCLOUD_HTTP_INTEGRATION_LOCAL_ORIGINS"))?;
        }
        apigateway.validate().map_err(StartupError::Invalid)?;
        Ok(Self {
            common,
            iam,
            iam_credentials,
            lambda,
            duckdb: document.duckdb.resolve(get)?,
            ec2,
            cloudformation,
            cloudfront,
            apigateway,
            state: StateConfig::resolve(document.state.path, get)?,
            logging,
            s3,
            s3_credential_sources,
            sqs,
            ses,
            ses_credentials,
            dynamodb,
            eventbridge,
            stepfunctions,
            sns,
            kinesis,
            firehose,
            ssm,
            secretsmanager,
            kms,
            monitoring,
            cognito,
            rds_data,
            cloudtrail,
            logs,
            rds,
            route53,
            ecr,
        })
    }
}

async fn read_file(path: PathBuf, explicit: bool) -> Result<FileConfig, StartupError> {
    let file = match tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .await
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(FileConfig::default())
        }
        Err(error) => return Err(error.into()),
    };
    if !file.metadata().await?.is_file() {
        return Err(StartupError::Invalid(
            "configuration must be a regular JSON file".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(StartupError::Invalid("configuration exceeds 64 KiB".into()));
    }
    serde_json::from_slice(&bytes).map_err(|error| StartupError::Document {
        line: error.line(),
        column: error.column(),
    })
}

fn resolve_common(
    values: CommonOverrides,
    get: &dyn Fn(&str) -> Option<OsString>,
) -> Result<LocallyCloudConfig, StartupError> {
    let bindings: &[(&[&str], Option<String>)] = &[
        (&["LOCALLYCLOUD_HOST", "LOCALSTACK_HOST"], values.host),
        (
            &["LOCALLYCLOUD_PORT", "LOCALSTACK_PORT"],
            values.port.map(|v| v.to_string()),
        ),
        (
            &[
                "LOCALLYCLOUD_DEFAULT_REGION",
                "AWS_REGION",
                "AWS_DEFAULT_REGION",
                "LOCALSTACK_DEFAULT_REGION",
            ],
            values.region,
        ),
        (
            &["LOCALLYCLOUD_ACCOUNT_ID", "LOCALSTACK_ACCOUNT_ID"],
            values.account_id,
        ),
        (
            &["LOCALLYCLOUD_ALLOW_HTTP"],
            values.allow_http.map(|v| v.to_string()),
        ),
        (
            &["LOCALLYCLOUD_UI"],
            values
                .ui_enabled
                .map(|v| if v { "on" } else { "off" }.into()),
        ),
        (
            &[
                "LOCALLYCLOUD_UPSTREAM_TIMEOUT_SECS",
                "LOCALSTACK_UPSTREAM_TIMEOUT_SECS",
            ],
            values.upstream_timeout_secs.map(|v| v.to_string()),
        ),
        (
            &[
                "LOCALLYCLOUD_MAX_REQUEST_BODY_BYTES",
                "LOCALSTACK_MAX_REQUEST_BODY_BYTES",
            ],
            values.max_request_body_bytes.map(|v| v.to_string()),
        ),
    ];
    let mut defaults = BTreeMap::new();
    for (names, value) in bindings {
        if let Some(value) = value {
            if value.is_empty() {
                return Err(invalid(names[0]));
            }
            if !names.iter().any(|name| get(name).is_some()) {
                defaults.insert(names[0], value.clone());
            }
        }
    }
    // Adapt Core's existing infallible lookup without treating invalid OS values as absent.
    let invalid_settings = RefCell::new(Vec::new());
    let config = LocallyCloudConfig::resolve(&|name| match get(name) {
        Some(value) => match value.into_string() {
            Ok(value) if !value.is_empty() => Some(value),
            _ => {
                invalid_settings.borrow_mut().push(name.to_owned());
                Some(String::new())
            }
        },
        None => defaults.get(name).cloned(),
    });
    let config = config.map_err(|error| StartupError::Invalid(error.to_string()))?;
    for setting in invalid_settings.into_inner() {
        if !config.ignored_settings.contains(&setting.as_str()) {
            return Err(invalid(&setting));
        }
    }
    if config.default_region.is_empty()
        || config.account_id.len() != 12
        || !config.account_id.bytes().all(|b| b.is_ascii_digit())
        || config.max_request_body_bytes == 0
        || config.upstream_timeout.is_zero()
    {
        return Err(StartupError::Invalid(
            "common requires a region, a 12-digit account, and positive request/timeout limits"
                .into(),
        ));
    }
    Ok(config)
}

#[cfg(test)]
#[path = "startup_config/tests.rs"]
mod tests;
