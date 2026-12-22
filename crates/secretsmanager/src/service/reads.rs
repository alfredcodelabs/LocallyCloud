use super::*;

impl SecretsManagerHandler {
    pub(super) async fn get_secret_value(
        &self,
        input: GetSecretValueRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        serialize(self.read_secret_value(input, scope, request).await?)
    }

    pub(super) async fn read_secret_value(
        &self,
        input: GetSecretValueRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<GetSecretValueOutput, SecretsError> {
        validate_optional_token(input.version_id.as_deref())?;
        if let Some(stage) = input.version_stage.as_deref() {
            validate_stage(stage)?;
        }
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "GetSecretValue")?;
        let (arn, name, version_id, stages, created_date, kind, ciphertext, key_arn, last_accessed) = {
            let guard = lock(&slot)?;
            let record = active_record(&guard)?;
            let selected = match (input.version_id.as_deref(), input.version_stage.as_deref()) {
                (Some(id), Some(stage)) => {
                    let stage_id = record
                        .stage_index
                        .get(stage)
                        .ok_or(SecretsError::ResourceNotFound)?;
                    if id != stage_id {
                        return Err(SecretsError::InvalidRequest);
                    }
                    id
                }
                (Some(id), None) => id,
                (None, Some(stage)) => record
                    .stage_index
                    .get(stage)
                    .map(String::as_str)
                    .ok_or(SecretsError::ResourceNotFound)?,
                (None, None) => record
                    .stage_index
                    .get("AWSCURRENT")
                    .map(String::as_str)
                    .ok_or(SecretsError::ResourceNotFound)?,
            };
            let version = record
                .versions
                .get(selected)
                .ok_or(SecretsError::ResourceNotFound)?;
            (
                record.arn.clone(),
                record.name.clone(),
                version.id.clone(),
                version.stages.clone(),
                version.created_date,
                version.kind,
                SensitiveBytes::new(version.ciphertext.as_slice().to_vec()),
                version.key_arn.clone(),
                version.last_accessed_date,
            )
        };
        let plaintext = self
            .decrypt_value(request, &arn, &version_id, &key_arn, ciphertext)
            .await?;
        // AWS exposes a date, rounded to midnight UTC, rather than the time of the read.
        // https://docs.aws.amazon.com/sdk-for-ruby/v2/api/Aws/SecretsManager/Types/SecretListEntry.html
        const SECONDS_PER_DAY: u64 = 24 * 60 * 60;
        let epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SecretsError::Internal)?
            .as_secs();
        let access_date = epoch - (epoch % SECONDS_PER_DAY);
        if last_accessed < Some(access_date) {
            self.store
                .record_access(
                    scope.clone(),
                    slot,
                    arn.clone(),
                    version_id.clone(),
                    access_date,
                )
                .await?;
        }
        let (secret_string, secret_binary) = match kind {
            ValueKind::String => (Some(plaintext), None),
            ValueKind::Binary => (None, Some(plaintext)),
        };
        Ok(GetSecretValueOutput {
            arn,
            name,
            version_id,
            secret_string,
            secret_binary,
            version_stages: stages,
            created_date,
        })
    }

    pub(super) fn list_secret_version_ids(
        &self,
        input: ListSecretVersionIdsRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        const OPERATION: &str = "ListSecretVersionIds";
        let max = validate_max_results(input.max_results)?;
        let include_deprecated = input.include_deprecated.unwrap_or(false);
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, OPERATION)?;
        let guard = lock(&slot)?;
        let record = active_record(&guard)?;
        let ids: Vec<String> = record
            .versions
            .values()
            .filter(|version| include_deprecated || !version.stages.is_empty())
            .map(|version| version.id.clone())
            .collect();
        let query = format!("{}:{include_deprecated}:{max}", record.arn);
        let page = self.store.paginate(
            scope,
            OPERATION,
            query,
            ids,
            max,
            input.next_token.as_deref(),
        )?;
        let versions: Vec<Value> = page
            .ids
            .iter()
            .filter_map(|id| record.versions.get(id))
            .map(|version| {
                let mut entry = json!({
                    "VersionId": version.id,
                    "VersionStages": version.stages,
                    "CreatedDate": version.created_date,
                    "KmsKeyIds": [version.key_arn]
                });
                if let Some(date) = version.last_accessed_date {
                    entry["LastAccessedDate"] = date.into();
                }
                entry
            })
            .collect();
        let mut response = json!({
            "ARN": record.arn,
            "Name": record.name,
            "Versions": versions
        });
        if let Some(next_token) = page.next_token {
            response["NextToken"] = next_token.into();
        }
        serialize(response)
    }

    pub(super) fn describe_secret(
        &self,
        input: SecretIdRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "DescribeSecret")?;
        let guard = lock(&slot)?;
        let record = guard.as_ref().ok_or(SecretsError::ResourceNotFound)?;
        serialize(describe_value(record))
    }

    pub(super) fn list_secrets(
        &self,
        input: ListSecretsRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let sort_by = protocol::SortBy::parse(input.sort_by.as_deref())?;
        let sort_order = protocol::SortOrder::parse(input.sort_order.as_deref())?;
        let filters = crate::filters::Filters::compile(input.filters.unwrap_or_default())?;
        let max = validate_max_results(input.max_results)?;
        let include_deleted = input.include_planned_deletion.unwrap_or(false);
        self.authorize(request, "ListSecrets", "*")?;
        let identity = Self::authorization_request(request, "ListSecrets", "*");
        let query = String::from_utf8(serialize((
            identity.request_identity.access_key_id,
            identity
                .delegated_identity
                .map(|identity| identity.principal()),
            include_deleted,
            &filters,
            sort_by,
            sort_order,
        ))?)
        .map_err(|_| SecretsError::Internal)?;
        let names = if input.next_token.is_some() {
            Vec::new()
        } else {
            self.store
                .list_filtered_names(scope, include_deleted, sort_by, sort_order, |record| {
                    filters.matches(record)
                })
        };
        let page = self.store.paginate(
            scope,
            "ListSecrets",
            query,
            names,
            max,
            input.next_token.as_deref(),
        )?;
        let secrets = self.store.records_for_names(scope, &page.ids)?;
        let mut response = json!({"SecretList": secrets});
        if let Some(next_token) = page.next_token {
            response
                .as_object_mut()
                .ok_or(SecretsError::Internal)?
                .insert("NextToken".to_owned(), next_token.into());
        }
        serialize(response)
    }

    pub(super) fn get_resource_policy(
        &self,
        input: SecretIdRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "GetResourcePolicy")?;
        let guard = lock(&slot)?;
        let record = active_record(&guard)?;
        let mut response = json!({"ARN": record.arn, "Name": record.name});
        if let Some(policy) = &record.resource_policy {
            response
                .as_object_mut()
                .ok_or(SecretsError::Internal)?
                .insert("ResourcePolicy".to_owned(), policy.clone().into());
        }
        serialize(response)
    }
}
