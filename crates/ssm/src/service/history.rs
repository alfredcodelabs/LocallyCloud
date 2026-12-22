use super::batch::query_name;
use super::*;
use crate::model::ParameterSnapshot;
use crate::store::{LabelAuthorization, LabelChange, MAX_VERSION_LABELS};

// https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetParameterHistory.html
const MAX_PAGE_SIZE: usize = 50;
const HISTORY_TOKEN_CONTEXT: &str = "ssm-parameter-history-v1";
const MAX_HISTORY_TOKEN_BYTES: usize = 128;
const MAX_LABEL_LENGTH: usize = 100;

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Request {
    name: String,
    with_decryption: Option<bool>,
    max_results: Option<usize>,
    next_token: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct LabelRequest {
    name: String,
    labels: Vec<String>,
    parameter_version: Option<i64>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct UnlabelRequest {
    name: String,
    labels: Vec<String>,
    parameter_version: i64,
}

fn label_request_target<'a>(name: &'a str, labels: &[String]) -> Result<&'a str, SsmError> {
    let name = name.trim();
    validate_name(name)?;
    if !(1..=MAX_VERSION_LABELS).contains(&labels.len())
        || labels
            .iter()
            .any(|label| !(1..=MAX_LABEL_LENGTH).contains(&label.chars().count()))
    {
        return Err(SsmError::Validation);
    }
    Ok(name)
}

fn valid_label(label: &str) -> bool {
    !label.starts_with(|character: char| character.is_ascii_digit())
        && !label.get(..3).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("aws") || prefix.eq_ignore_ascii_case("ssm")
        })
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn requested_version(version: i64) -> Result<u64, SsmError> {
    u64::try_from(version)
        .ok()
        .filter(|version| *version != 0)
        .ok_or(SsmError::ParameterVersionNotFound)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Cursor {
    after: u64,
    through: u64,
}

impl SsmHandler {
    pub(super) async fn parameter_version(
        &self,
        owner: &Scope,
        mut current: ParameterSnapshot,
        selector: Option<&str>,
    ) -> Result<ParameterSnapshot, SsmError> {
        let Some(selector) = selector else {
            return Ok(current);
        };
        let selector = selector.strip_prefix(':').ok_or(SsmError::Validation)?;
        let version = selector
            .parse::<u64>()
            .ok()
            .or_else(|| {
                self.store
                    .version_for_label(owner, &current.name, &current.generation, selector)
            })
            .ok_or(SsmError::ParameterNotFound)?;
        if version == current.version {
            return Ok(current);
        }
        if version > current.version {
            return Err(SsmError::ParameterVersionNotFound);
        }
        let store = self.store.clone();
        let owner = owner.clone();
        let name = current.name.clone();
        let generation = current.generation.clone();
        let version = tokio::task::spawn_blocking(move || {
            store.version_history(&owner, &name, &generation, version, version, 1)
        })
        .await
        .map_err(|_| SsmError::Internal)??
        .pop()
        .ok_or(SsmError::ParameterVersionNotFound)?;
        current.version = version.version;
        current.last_modified_date = version.last_modified_date;
        current.value = (&version.value).into();
        Ok(current)
    }

    pub(super) async fn get_parameter_history(
        &self,
        input: Request,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        const ACTION: &str = "ssm:GetParameterHistory";
        let (owner, name, selector) = query_name(&input.name, scope)?;
        let limit = input.max_results.unwrap_or(MAX_PAGE_SIZE);
        if selector.is_some() || !(1..=MAX_PAGE_SIZE).contains(&limit) {
            return Err(SsmError::Validation);
        }
        let name = if input.name.trim().starts_with("arn:") {
            self.store.canonical_name(&owner, &name).unwrap_or(name)
        } else {
            name
        };
        let current = self.store.get(&owner, &name);
        self.authorize_parameter_read(request, ACTION, &owner, &name, current.as_ref().ok())?;
        let current = current?;
        if owner.account_id != scope.account_id && current.tier != ParameterTier::Advanced {
            return Err(SsmError::AccessDenied);
        }
        let decrypt = input.with_decryption.unwrap_or_default();
        let mode = if decrypt { "decrypt" } else { "encrypted" };
        let context = [
            HISTORY_TOKEN_CONTEXT,
            scope.account_id.as_str(),
            owner.account_id.as_str(),
            owner.region.as_str(),
            name.as_str(),
            current.generation.as_str(),
            mode,
        ];
        let cursor = match input.next_token {
            None => Cursor {
                after: 0,
                through: current.version,
            },
            Some(token) if token.len() <= MAX_HISTORY_TOKEN_BYTES => {
                let bytes = STANDARD
                    .decode(token)
                    .map_err(|_| SsmError::InvalidNextToken)?;
                let payload = self
                    .path_tokens
                    .open(&context, &bytes)
                    .map_err(|_| SsmError::InvalidNextToken)?;
                serde_json::from_slice(&payload).map_err(|_| SsmError::InvalidNextToken)?
            }
            Some(_) => return Err(SsmError::InvalidNextToken),
        };
        if cursor.after >= cursor.through || cursor.through > current.version {
            return Err(SsmError::InvalidNextToken);
        }

        let store = self.store.clone();
        let read_owner = owner.clone();
        let read_name = name.clone();
        let generation = current.generation.clone();
        let mut page = tokio::task::spawn_blocking(move || {
            store.version_history(
                &read_owner,
                &read_name,
                &generation,
                cursor.after + 1,
                cursor.through,
                limit + 1,
            )
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        let next_token = if page.len() > limit {
            page.truncate(limit);
            let last = page.last().ok_or(SsmError::Internal)?.version;
            let next = Cursor {
                after: last,
                through: cursor.through,
            };
            let payload = serde_json::to_vec(&next).map_err(|_| SsmError::Internal)?;
            Some(
                STANDARD.encode(
                    self.path_tokens
                        .seal(&context, &payload)
                        .map_err(|_| SsmError::Internal)?,
                ),
            )
        } else {
            None
        };

        let mut entries = Vec::with_capacity(page.len());
        for version in page {
            let (parameter_type, value) = self
                .parameter_value(&owner, &name, (&version.value).into(), decrypt, request)
                .await?;
            let mut entry = json!({
                "Name":name,
                "Type":parameter_type,
                "Value":value,
                "Version":version.version,
                "LastModifiedDate":version.last_modified_date,
                "Tier":version.tier.as_str(),
                "DataType":"text",
                "Labels":version.labels,
                "Policies":[],
            });
            if let Some(description) = version.description {
                entry["Description"] = description.into();
            }
            if let Some(key_id) = version.value.key_id() {
                entry["KeyId"] = key_id.into();
            }
            entries.push(entry);
        }
        let mut output = json!({"Parameters":entries});
        if let Some(next) = next_token {
            output["NextToken"] = next.into();
        }
        Ok(output)
    }

    fn authorize_label_change(
        &self,
        scope: &Scope,
        name: &str,
        request: &ServiceRequest,
        action: &str,
    ) -> Result<LabelAuthorization, SsmError> {
        let authorization = self.store.label_authorization(scope, name);
        Self::authorize_with_tags(
            &self.registry,
            request,
            action,
            &scope.parameter_arn(name),
            BTreeMap::new(),
            || {
                authorization
                    .as_ref()
                    .map_or_else(BTreeMap::new, |snapshot| snapshot.tags.clone())
            },
        )?;
        authorization.ok_or(SsmError::ParameterNotFound)
    }

    pub(super) async fn label_parameter_version(
        &self,
        input: LabelRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        let name = label_request_target(&input.name, &input.labels)?.to_owned();
        let authorization =
            self.authorize_label_change(scope, &name, request, "ssm:LabelParameterVersion")?;
        let version = input.parameter_version.map(requested_version).transpose()?;
        let (labels, invalid): (Vec<_>, Vec<_>) = input
            .labels
            .into_iter()
            .partition(|label| valid_label(label));
        let owner = scope.clone();
        let store = self.store.clone();
        let (version, _) = tokio::task::spawn_blocking(move || {
            store.change_labels(
                &owner,
                &name,
                &authorization,
                LabelChange::Attach { version, labels },
            )
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        Ok(json!({"ParameterVersion":version, "InvalidLabels":invalid}))
    }

    pub(super) async fn unlabel_parameter_version(
        &self,
        input: UnlabelRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        let name = label_request_target(&input.name, &input.labels)?.to_owned();
        let authorization =
            self.authorize_label_change(scope, &name, request, "ssm:UnlabelParameterVersion")?;
        let version = requested_version(input.parameter_version)?;
        let (owner, store) = (scope.clone(), self.store.clone());
        let labels = input.labels.clone();
        let (_, removed) = tokio::task::spawn_blocking(move || {
            store.change_labels(
                &owner,
                &name,
                &authorization,
                LabelChange::Remove { version, labels },
            )
        })
        .await
        .map_err(|_| SsmError::Internal)??;
        let invalid: Vec<_> = input
            .labels
            .into_iter()
            .filter(|label| !removed.contains(label))
            .collect();
        Ok(json!({"RemovedLabels":removed, "InvalidLabels":invalid}))
    }

    pub(super) async fn parameter_value(
        &self,
        owner: &Scope,
        name: &str,
        value: ParameterValueSnapshot,
        with_decryption: bool,
        request: &ServiceRequest,
    ) -> Result<(&'static str, String), SsmError> {
        Ok(match value {
            ParameterValueSnapshot::Plain(value) => ("String", value),
            ParameterValueSnapshot::StringList(value) => ("StringList", value),
            ParameterValueSnapshot::Encrypted {
                ciphertext,
                key_arn,
            } if with_decryption => {
                let dispatcher = self.dispatcher()?;
                let context = encryption_context(owner, name);
                let (call, canonical_key) = dispatcher
                    .kms_call_context(
                        request,
                        "ssm",
                        "kms:Decrypt",
                        &key_arn,
                        &context,
                        self.config.kms_timeout(),
                    )
                    .await
                    .map_err(map_kms_error)?;
                let result = dispatcher
                    .kms_decrypt_bounded(
                        KmsDecryptRequest {
                            call,
                            key_id: Some(canonical_key),
                            ciphertext: SensitiveBytes::new(ciphertext),
                            encryption_context: context,
                        },
                        self.config.kms_timeout(),
                    )
                    .await
                    .map_err(map_kms_error)?;
                let plaintext = String::from_utf8(result.plaintext.into_vec())
                    .map_err(|_| SsmError::Internal)?;
                ("SecureString", plaintext)
            }
            ParameterValueSnapshot::Encrypted { ciphertext, .. } => {
                ("SecureString", STANDARD.encode(ciphertext))
            }
        })
    }
}
