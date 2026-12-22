use super::*;
use crate::model::SecretOwner;

pub(super) struct CreateRecord<'a> {
    pub name: String,
    pub description: Option<String>,
    pub kms_key_id: Option<String>,
    pub client_request_token: Option<&'a str>,
    pub tags: BTreeMap<String, String>,
    pub value: Option<PlainValue>,
    pub owner: Option<SecretOwner>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub(super) struct CreatedRecord {
    #[serde(rename = "ARN")]
    pub arn: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version_id: Option<String>,
    #[serde(skip)]
    pub key_arn: Option<String>,
}

impl CreatedRecord {
    fn new(record: &SecretRecord, version_id: Option<&str>) -> Self {
        Self {
            arn: record.arn.clone(),
            name: record.name.clone(),
            version_id: version_id.map(str::to_owned),
            key_arn: version_id
                .and_then(|id| record.versions.get(id))
                .map(|version| version.key_arn.clone()),
        }
    }
}

impl SecretsManagerHandler {
    pub(super) async fn create_secret(
        &self,
        input: CreateSecretRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        validate_name(&input.name)?;
        validate_description(input.description.as_deref())?;
        if input.add_replica_regions.is_some()
            || input.force_overwrite_replica_secret.unwrap_or(false)
            || input.secret_type.is_some()
        {
            return Err(SecretsError::UnsupportedOperation);
        }
        let tags = validate_tags(input.tags.unwrap_or_default())?;
        let value = optional_value(input.secret_string, input.secret_binary)?;
        serialize(
            self.create_record(
                CreateRecord {
                    name: input.name,
                    description: input.description,
                    kms_key_id: input.kms_key_id,
                    client_request_token: input.client_request_token.as_deref(),
                    tags,
                    owner: None,
                    value,
                },
                scope,
                request,
            )
            .await?,
        )
    }

    pub(super) async fn create_record(
        &self,
        input: CreateRecord<'_>,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<CreatedRecord, SecretsError> {
        let value = input.value;
        let version_id = value
            .as_ref()
            .map(|_| version_id(input.client_request_token))
            .transpose()?;
        let slot = self.store.slot_for_name(scope, &input.name);
        let arn = {
            let guard = lock(&slot)?;
            guard.as_ref().map_or_else(
                || {
                    let suffix = Uuid::new_v4().simple().to_string()[..6].to_owned();
                    scope.secret_arn(&input.name, &suffix)
                },
                |record| record.arn.clone(),
            )
        };
        if input.owner.is_some() {
            for operation in ["CreateSecret", "TagResource"] {
                let mut authorization = Self::authorization_request(request, operation, &arn);
                authorization.context.insert(
                    "aws:TagKeys".to_owned(),
                    input.tags.keys().cloned().collect(),
                );
                authorization.context.extend(
                    input
                        .tags
                        .iter()
                        .map(|(key, value)| (format!("aws:RequestTag/{key}"), vec![value.clone()])),
                );
                self.dispatcher()?
                    .authorize_explained(authorization)
                    .map_err(SecretsError::from_refusal)?;
            }
        } else {
            self.authorize(request, "CreateSecret", &arn)?;
        }
        if let Some(existing) = lock(&slot)?.as_ref() {
            if let (Some(value), Some(version_id)) = (value.as_ref(), version_id.as_deref()) {
                if version_matches(
                    existing,
                    version_id,
                    value,
                    VersionOperation::Create,
                    &BTreeSet::from(["AWSCURRENT".to_owned()]),
                ) && existing.owner == input.owner
                {
                    return Ok(CreatedRecord::new(existing, Some(version_id)));
                }
            }
            return Err(SecretsError::ResourceExists);
        }

        let now = now_epoch()?;
        let mut record = SecretRecord {
            arn: arn.clone(),
            name: input.name,
            owner: input.owner,
            description: input.description,
            kms_key_id: input.kms_key_id.clone(),
            created_date: now,
            last_changed_date: now,
            last_accessed_date: None,
            deleted_date: None,
            tags: input.tags,
            resource_policy: None,
            rotation: None,
            versions: BTreeMap::new(),
            stage_index: BTreeMap::new(),
        };
        if let (Some(value), Some(version_id)) = (value, version_id.as_deref()) {
            let stages = BTreeSet::from(["AWSCURRENT".to_owned()]);
            let version = self
                .encrypt_version(
                    request,
                    &arn,
                    version_id,
                    value,
                    input.kms_key_id.as_deref(),
                    VersionOperation::Create,
                    stages.clone(),
                    now,
                )
                .await?;
            if record.owner.is_some() {
                self.authorize_describe_key(request, &version.key_arn)?;
            }
            if input.kms_key_id.is_some() {
                record.kms_key_id = Some(version.key_arn.clone());
            }
            record.versions.insert(version_id.to_owned(), version);
            apply_stages(&mut record, version_id, &stages)?;
        }
        self.store
            .update(scope.clone(), slot, move |guard| {
                if let Some(existing) = guard.as_ref() {
                    if existing.owner == record.owner
                        && version_id.as_deref().is_some_and(|id| {
                            record.versions.get(id).is_some_and(|prepared| {
                                prepared_version_matches(existing, id, prepared)
                            })
                        })
                    {
                        return Ok(CreatedRecord::new(existing, version_id.as_deref()));
                    }
                    return Err(SecretsError::ResourceExists);
                }
                let response = CreatedRecord::new(&record, version_id.as_deref());
                *guard = Some(record);
                Ok(response)
            })
            .await
    }

    pub(super) async fn put_secret_value(
        &self,
        input: PutSecretValueRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        if input.rotation_token.is_some() {
            return Err(SecretsError::UnsupportedOperation);
        }
        let value = required_value(input.secret_string, input.secret_binary)?;
        validate_value(&value)?;
        let version_id = version_id(input.client_request_token.as_deref())?;
        let stages = validate_stages(input.version_stages, true)?;
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "PutSecretValue")?;
        let (arn, key_id) = {
            let guard = lock(&slot)?;
            let record = active_record(&guard)?;
            record.require_customer_managed()?;
            if version_matches(record, &version_id, &value, VersionOperation::Put, &stages) {
                return serialize(json!({
                    "ARN": record.arn,
                    "Name": record.name,
                    "VersionId": version_id,
                    "VersionStages": record.versions.get(&version_id).ok_or(SecretsError::Internal)?.stages
                }));
            }
            if record.versions.contains_key(&version_id) {
                return Err(SecretsError::ResourceExists);
            }
            (record.arn.clone(), record.kms_key_id.clone())
        };
        let now = now_epoch()?;
        let version = self
            .encrypt_version(
                request,
                &arn,
                &version_id,
                value,
                key_id.as_deref(),
                VersionOperation::Put,
                stages.clone(),
                now,
            )
            .await?;
        self.store.update(scope.clone(), slot, move |guard| {
        let record = active_record_mut(guard)?;
                record.require_customer_managed()?;
        if record.arn != arn || record.kms_key_id != key_id {
            return Err(SecretsError::InvalidRequest);
        }
        if prepared_version_matches(record, &version_id, &version) {
            return serialize(json!({
                "ARN": record.arn,
                "Name": record.name,
                "VersionId": version_id,
                "VersionStages": record.versions.get(&version_id).ok_or(SecretsError::Internal)?.stages
            }));
        }
        if record.versions.contains_key(&version_id) {
            return Err(SecretsError::ResourceExists);
        }
        record.versions.insert(version_id.clone(), version);
        apply_stages(record, &version_id, &stages)?;
        record.last_changed_date = now;
        serialize(json!({
            "ARN": record.arn,
            "Name": record.name,
            "VersionId": version_id,
            "VersionStages": record.versions.get(&version_id).ok_or(SecretsError::Internal)?.stages
        }))
        }).await
    }

    pub(super) async fn update_secret(
        &self,
        input: UpdateSecretRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        validate_description(input.description.as_deref())?;
        let value = optional_value(input.secret_string, input.secret_binary)?;
        if value.is_none() && input.description.is_none() && input.kms_key_id.is_none() {
            return Err(SecretsError::InvalidParameter);
        }
        let version_id = value
            .as_ref()
            .map(|_| version_id(input.client_request_token.as_deref()))
            .transpose()?;
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, "UpdateSecret")?;
        let stages = BTreeSet::from(["AWSCURRENT".to_owned()]);
        let (arn, current_key_id) = {
            let guard = lock(&slot)?;
            let record = active_record(&guard)?;
            record.require_customer_managed()?;
            if let (Some(value), Some(version_id)) = (value.as_ref(), version_id.as_deref()) {
                if version_matches(record, version_id, value, VersionOperation::Update, &stages) {
                    return serialize(json!({
                        "ARN": record.arn,
                        "Name": record.name,
                        "VersionId": version_id
                    }));
                }
                if record.versions.contains_key(version_id) {
                    return Err(SecretsError::ResourceExists);
                }
            }
            (record.arn.clone(), record.kms_key_id.clone())
        };
        let now = now_epoch()?;
        let version = if let (Some(value), Some(version_id)) = (value, version_id.as_deref()) {
            let key = input.kms_key_id.as_deref().or(current_key_id.as_deref());
            Some(
                self.encrypt_version(
                    request,
                    &arn,
                    version_id,
                    value,
                    key,
                    VersionOperation::Update,
                    stages.clone(),
                    now,
                )
                .await?,
            )
        } else {
            None
        };
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                record.require_customer_managed()?;
                if record.arn != arn || record.kms_key_id != current_key_id {
                    return Err(SecretsError::InvalidRequest);
                }
                if let (Some(prepared), Some(id)) = (version.as_ref(), version_id.as_deref()) {
                    if prepared_version_matches(record, id, prepared) {
                        return serialize(json!({
                            "ARN": record.arn,
                            "Name": record.name,
                            "VersionId": id
                        }));
                    }
                    if record.versions.contains_key(id) {
                        return Err(SecretsError::ResourceExists);
                    }
                }
                if let (Some(version), Some(version_id)) = (version, version_id.as_deref()) {
                    if input.kms_key_id.is_some() {
                        record.kms_key_id = Some(version.key_arn.clone());
                    }
                    record.versions.insert(version_id.to_owned(), version);
                    apply_stages(record, version_id, &stages)?;
                } else if let Some(key_id) = input.kms_key_id {
                    record.kms_key_id = Some(key_id);
                }
                if let Some(description) = input.description {
                    record.description = Some(description);
                }
                record.last_changed_date = now;
                let mut response = json!({"ARN": record.arn, "Name": record.name});
                if let Some(version_id) = version_id {
                    response
                        .as_object_mut()
                        .ok_or(SecretsError::Internal)?
                        .insert("VersionId".to_owned(), version_id.into());
                }
                serialize(response)
            })
            .await
    }

    pub(super) async fn update_secret_version_stage(
        &self,
        input: UpdateSecretVersionStageRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        validate_stage(&input.version_stage)?;
        validate_optional_token(input.move_to_version_id.as_deref())?;
        validate_optional_token(input.remove_from_version_id.as_deref())?;
        if input.move_to_version_id.is_none() && input.remove_from_version_id.is_none() {
            return Err(SecretsError::InvalidParameter);
        }
        let slot = self.resolve_and_authorize(
            scope,
            &input.secret_id,
            request,
            "UpdateSecretVersionStage",
        )?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                record.require_customer_managed()?;
                if let Some(id) = input.move_to_version_id.as_deref() {
                    if !record.versions.contains_key(id) {
                        return Err(SecretsError::ResourceNotFound);
                    }
                }
                if let Some(id) = input.remove_from_version_id.as_deref() {
                    if !record.versions.contains_key(id) {
                        return Err(SecretsError::ResourceNotFound);
                    }
                }
                let owner = record.stage_index.get(&input.version_stage).cloned();
                if let Some(remove) = input.remove_from_version_id.as_deref() {
                    if owner.as_deref() != Some(remove) {
                        return Err(SecretsError::InvalidRequest);
                    }
                }
                match input.move_to_version_id.as_deref() {
                    Some(destination) => {
                        if owner.as_deref() != Some(destination)
                            && owner.is_some()
                            && input.remove_from_version_id.is_none()
                        {
                            return Err(SecretsError::InvalidRequest);
                        }
                        if input.version_stage == "AWSCURRENT" {
                            promote_current(record, destination)?;
                        } else {
                            move_stage(record, &input.version_stage, destination)?;
                        }
                    }
                    None => {
                        let owner = owner.ok_or(SecretsError::InvalidRequest)?;
                        remove_stage(record, &input.version_stage, &owner)?;
                    }
                }
                record.last_changed_date = now_epoch()?;
                serialize(json!({"ARN": record.arn, "Name": record.name}))
            })
            .await
    }

    pub(super) async fn delete_secret(
        &self,
        input: DeleteSecretRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let force = input.force_delete_without_recovery.unwrap_or(false);
        if force && input.recovery_window_in_days.is_some() {
            return Err(SecretsError::InvalidParameter);
        }
        let days = input.recovery_window_in_days.unwrap_or(30);
        if !force && !(7..=30).contains(&days) {
            return Err(SecretsError::InvalidParameter);
        }
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, "DeleteSecret")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = guard.as_mut().ok_or(SecretsError::ResourceNotFound)?;
                record.require_customer_managed()?;
                if record.deleted_date.is_some() {
                    return Err(SecretsError::InvalidRequest);
                }
                let deletion_date = if force {
                    now_epoch()?
                } else {
                    now_epoch()? + f64::from(days) * 86_400.0
                };
                let arn = record.arn.clone();
                let name = record.name.clone();
                if force {
                    *guard = None;
                } else {
                    record.deleted_date = Some(deletion_date);
                    record.last_changed_date = now_epoch()?;
                }
                serialize(json!({
                    "ARN": arn,
                    "Name": name,
                    "DeletionDate": deletion_date
                }))
            })
            .await
    }

    pub(super) async fn restore_secret(
        &self,
        input: SecretIdRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, "RestoreSecret")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = guard.as_mut().ok_or(SecretsError::ResourceNotFound)?;
                record.require_customer_managed()?;
                if record.deleted_date.is_none() {
                    return Err(SecretsError::InvalidRequest);
                }
                record.deleted_date = None;
                record.last_changed_date = now_epoch()?;
                serialize(json!({"ARN": record.arn, "Name": record.name}))
            })
            .await
    }

    pub(super) async fn tag_resource(
        &self,
        input: TagResourceRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let additions = validate_tags(input.tags)?;
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, "TagResource")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                let mut tags = record.tags.clone();
                tags.extend(additions);
                if tags.keys().filter(|key| !key.starts_with("aws:")).count() > 50 {
                    return Err(SecretsError::InvalidParameter);
                }
                record.tags = tags;
                record.last_changed_date = now_epoch()?;
                serialize(json!({}))
            })
            .await
    }

    pub(super) async fn untag_resource(
        &self,
        input: UntagResourceRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        if input.tag_keys.is_empty() {
            return Err(SecretsError::InvalidParameter);
        }
        for key in &input.tag_keys {
            validate_tag_key(key)?;
        }
        let slot = self.resolve_and_authorize(scope, &input.secret_id, request, "UntagResource")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                for key in input.tag_keys {
                    record.tags.remove(&key);
                }
                record.last_changed_date = now_epoch()?;
                serialize(json!({}))
            })
            .await
    }

    pub(super) async fn put_resource_policy(
        &self,
        input: PutResourcePolicyRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let policy: Value = serde_json::from_str(&input.resource_policy)
            .map_err(|_| SecretsError::InvalidParameter)?;
        if !policy.is_object() || input.resource_policy.len() > 20_480 {
            return Err(SecretsError::InvalidParameter);
        }
        if input.block_public_policy.unwrap_or(false) && policy_is_public(&policy) {
            return Err(SecretsError::InvalidRequest);
        }
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "PutResourcePolicy")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                record.resource_policy = Some(input.resource_policy);
                record.last_changed_date = now_epoch()?;
                serialize(json!({"ARN": record.arn, "Name": record.name}))
            })
            .await
    }

    pub(super) async fn delete_resource_policy(
        &self,
        input: SecretIdRequest,
        scope: &Scope,
        request: &ServiceRequest,
    ) -> Result<Vec<u8>, SecretsError> {
        let slot =
            self.resolve_and_authorize(scope, &input.secret_id, request, "DeleteResourcePolicy")?;
        self.store
            .update(scope.clone(), slot, move |guard| {
                let record = active_record_mut(guard)?;
                record.resource_policy = None;
                record.last_changed_date = now_epoch()?;
                serialize(json!({"ARN": record.arn, "Name": record.name}))
            })
            .await
    }
}
