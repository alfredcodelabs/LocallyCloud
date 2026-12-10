//! RAM grants are read-only and bound to the current parameter incarnation.
//! https://docs.aws.amazon.com/systems-manager/latest/userguide/parameter-store-shared-parameters.html
use super::*;
use crate::model::{ParameterMetadataSnapshot, ParameterSnapshot};
use locallycloud_core::integration::sharing::{
    ParameterInventory, ParameterShareGrant, ShareableParameter, SharingError,
};
use locallycloud_core::registry::ServiceName;
use serde::{Deserialize, Serialize};

const RESOURCE_TYPE: &str = "ssm:Parameter";
const DESCRIBE_PAGE_MAX: u32 = 50;
const DESCRIBE_TOKEN_BYTES: usize = 4096;
const DESCRIBE_TOKEN_CONTEXT: &str = "ssm-describe-parameters-v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    shared: bool,
    name: Option<String>,
    after: String,
}

impl ParameterInventory for SsmHandler {
    fn parameter(
        &self,
        owner: &str,
        region: &str,
        name: &str,
    ) -> Result<Option<ShareableParameter>, SharingError> {
        if owner.len() != 12
            || !owner.bytes().all(|byte| byte.is_ascii_digit())
            || region.is_empty()
        {
            return Err(SharingError::InvalidRequest);
        }
        validate_name(name).map_err(|_| SharingError::InvalidRequest)?;
        if self.persistence_failed.load(Ordering::Acquire) {
            return Err(SharingError::Unavailable);
        }
        let scope = Scope::new(owner, region);
        let Some(name) = self.store.canonical_name(&scope, name).or_else(|| {
            (!name.starts_with('/'))
                .then(|| format!("/{name}"))
                .and_then(|name| self.store.canonical_name(&scope, &name))
        }) else {
            return Ok(None);
        };
        Ok(self
            .store
            .metadata(&scope, &name)
            .map(|metadata| ShareableParameter {
                arn: scope.parameter_arn(&metadata.name),
                owner_account_id: owner.into(),
                region: region.into(),
                name: metadata.name,
                generation: metadata.generation,
                advanced: metadata.tier == ParameterTier::Advanced,
            }))
    }
}

impl SsmHandler {
    pub(super) fn ram_parameter_grant(
        &self,
        owner: &Scope,
        name: &str,
        generation: &str,
        participant: &str,
    ) -> Result<Option<ParameterShareGrant>, SsmError> {
        if owner.account_id == participant {
            return Ok(None);
        }
        let Some(api) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.resource_sharing_api(&ServiceName::new("ram")))
        else {
            return Ok(None);
        };
        api.parameter_grant(
            &owner.parameter_arn(name),
            &owner.account_id,
            participant,
            generation,
        )
        .map_err(|_| SsmError::Internal)
    }

    pub(super) fn ram_read_grant(
        &self,
        request: &ServiceRequest,
        owner: &Scope,
        name: &str,
        parameter: Option<&ParameterSnapshot>,
    ) -> Result<Option<ParameterShareGrant>, SsmError> {
        match parameter {
            Some(parameter) if parameter.tier == ParameterTier::Advanced => {
                self.ram_parameter_grant(owner, name, &parameter.generation, &request.account_id)
            }
            _ => Ok(None),
        }
    }

    pub(super) fn describe_parameters(
        &self,
        request: DescribeParametersRequest,
        scope: &Scope,
        service_request: &ServiceRequest,
    ) -> Result<Value, SsmError> {
        self.authorize(service_request, "ssm:DescribeParameters", "*")?;
        let shared = request.shared.unwrap_or(false);
        let limit = request.max_results.unwrap_or(DESCRIBE_PAGE_MAX);
        if !(1..=DESCRIBE_PAGE_MAX).contains(&limit) {
            return Err(SsmError::Validation);
        }
        let name = exact_name(&request)?;
        let context = [
            DESCRIBE_TOKEN_CONTEXT,
            scope.account_id.as_str(),
            scope.region.as_str(),
        ];
        let after = if let Some(token) = request.next_token {
            if token.len() > DESCRIBE_TOKEN_BYTES {
                return Err(SsmError::InvalidNextToken);
            }
            let bytes = STANDARD
                .decode(token)
                .map_err(|_| SsmError::InvalidNextToken)?;
            let bytes = self
                .path_tokens
                .open(&context, &bytes)
                .map_err(|_| SsmError::InvalidNextToken)?;
            let cursor: Cursor =
                serde_json::from_slice(&bytes).map_err(|_| SsmError::InvalidNextToken)?;
            if cursor.shared != shared || cursor.name != name {
                return Err(SsmError::InvalidNextToken);
            }
            cursor.after
        } else {
            String::new()
        };
        let maximum = limit as usize + 1;
        let mut page = if shared {
            self.shared_metadata(scope, name.as_deref(), &after, maximum)?
        } else {
            self.store
                .page_names(scope, &after, maximum, |record| {
                    name.as_deref().is_none_or(|name| name == record.name)
                })
                .into_iter()
                .filter_map(|name| {
                    self.store
                        .metadata(scope, &name)
                        .map(|metadata| (name, scope.clone(), metadata))
                })
                .collect()
        };
        let more = page.len() > limit as usize;
        page.truncate(limit as usize);
        let next_token = if more {
            let cursor = Cursor {
                shared,
                name,
                after: page.last().ok_or(SsmError::Internal)?.0.clone(),
            };
            let bytes = serde_json::to_vec(&cursor).map_err(|_| SsmError::Internal)?;
            Some(
                STANDARD.encode(
                    self.path_tokens
                        .seal(&context, &bytes)
                        .map_err(|_| SsmError::Internal)?,
                ),
            )
        } else {
            None
        };
        let parameters = page
            .into_iter()
            .map(|(_, owner, parameter)| ParameterMetadataOutput {
                arn: owner.parameter_arn(&parameter.name),
                name: parameter.name,
                parameter_type: parameter.parameter_type,
                description: parameter.description,
                key_id: parameter.key_id,
                last_modified_date: parameter.last_modified_date,
                version: parameter.version,
                tier: parameter.tier.as_str(),
                data_type: "text",
            })
            .collect();
        serialize(DescribeParametersResponse {
            parameters,
            next_token,
        })
    }

    fn shared_metadata(
        &self,
        scope: &Scope,
        name: Option<&str>,
        after: &str,
        maximum: usize,
    ) -> Result<Vec<(String, Scope, ParameterMetadataSnapshot)>, SsmError> {
        let Some(api) = self
            .registry
            .upgrade()
            .and_then(|registry| registry.resource_sharing_api(&ServiceName::new("ram")))
        else {
            return Ok(Vec::new());
        };
        let resources = api
            .shared_resources(&scope.account_id, &scope.region, RESOURCE_TYPE)
            .map_err(|_| SsmError::Internal)?;
        let mut page = BTreeMap::new();
        for resource in resources {
            if resource.arn.as_str() <= after {
                continue;
            }
            let (owner, resource_name, selector) = batch::query_name(&resource.arn, scope)?;
            if selector.is_some()
                || owner.account_id != resource.owner_account_id
                || owner.account_id == scope.account_id
            {
                return Err(SsmError::Internal);
            }
            let Some(canonical) = self.store.canonical_name(&owner, &resource_name) else {
                continue;
            };
            let Some(metadata) = self.store.metadata(&owner, &canonical) else {
                continue;
            };
            if metadata.tier != ParameterTier::Advanced
                || name.is_some_and(|name| metadata.name != name)
                || self
                    .ram_parameter_grant(
                        &owner,
                        &metadata.name,
                        &metadata.generation,
                        &scope.account_id,
                    )?
                    .is_none()
            {
                continue;
            }
            page.insert(resource.arn, (owner, metadata));
            if page.len() > maximum {
                page.pop_last();
            }
        }
        Ok(page
            .into_iter()
            .map(|(arn, (owner, metadata))| (arn, owner, metadata))
            .collect())
    }
}

fn exact_name(request: &DescribeParametersRequest) -> Result<Option<String>, SsmError> {
    let name = match (
        request.filters.as_deref(),
        request.parameter_filters.as_deref(),
    ) {
        (None, None) | (Some([]), None) | (None, Some([])) => None,
        (Some([filter]), None) if filter.key == "Name" && filter.values.len() == 1 => {
            Some(filter.values[0].clone())
        }
        (None, Some([filter]))
            if filter.key == "Name"
                && filter.option.as_deref().unwrap_or("Equals") == "Equals"
                && filter.values.len() == 1 =>
        {
            Some(filter.values[0].clone())
        }
        _ => return Err(SsmError::Validation),
    };
    if let Some(name) = &name {
        validate_name(name)?;
    }
    Ok(name)
}
