//! `dynamodb:LeadingKeys`: the partition key values a request names. The Service
//! Authorization Reference lists the key for item reads and writes, Query, the batch and
//! transaction actions and PartiQL. Scan names no partition key, so AWS supplies none.

use async_trait::async_trait;
use base64::Engine;
use locallycloud_core::handler::ServiceRequest;
use serde_json::Value;

use crate::error::DdbError;
use crate::store::{KeyType, TableStore};
use crate::value::AttributeValue;

pub(crate) const CONTEXT_KEY: &str = "dynamodb:leadingkeys";
const SCHEMA_MISMATCH: &str = "The provided key element does not match the schema";

/// Partition key attribute of a table, or of the index a Query reads.
#[async_trait]
pub(crate) trait PartitionKeys: Send + Sync {
    async fn global_member(
        &self,
        _request: &ServiceRequest,
        _table: &str,
    ) -> Result<bool, DdbError> {
        Ok(false)
    }

    async fn resource_policy(
        &self,
        _request: &ServiceRequest,
        _table: &str,
    ) -> Result<Option<String>, DdbError> {
        Ok(None)
    }

    async fn partition_key(
        &self,
        request: &ServiceRequest,
        table: &str,
        index: Option<&str>,
    ) -> Result<String, DdbError>;
}

#[async_trait]
impl PartitionKeys for TableStore {
    async fn global_member(&self, request: &ServiceRequest, table: &str) -> Result<bool, DdbError> {
        let Some(table) = self.get(&request.account_id, &request.region, table) else {
            return Ok(false);
        };
        let member = !table.read().await.def.replica_members.is_empty();
        Ok(member)
    }

    async fn resource_policy(
        &self,
        request: &ServiceRequest,
        table: &str,
    ) -> Result<Option<String>, DdbError> {
        let prefix = format!(
            "arn:aws:dynamodb:{}:{}:table/",
            request.region, request.account_id
        );
        let table = if table.starts_with("arn:") {
            table.strip_prefix(&prefix).ok_or_else(|| {
                DdbError::UnsupportedOperation(
                    "Cross-account or cross-Region table access is not supported".into(),
                )
            })?
        } else {
            table
        };
        let table = table.split('/').next().unwrap_or(table);
        let Some(stored) = self.get(&request.account_id, &request.region, table) else {
            return Ok(None);
        };
        let policy = stored.read().await.resource_policy.clone();
        Ok(policy)
    }

    async fn partition_key(
        &self,
        request: &ServiceRequest,
        table: &str,
        index: Option<&str>,
    ) -> Result<String, DdbError> {
        let stored = self
            .get(&request.account_id, &request.region, table)
            .ok_or_else(|| {
                DdbError::ResourceNotFound(format!(
                    "Requested resource not found: Table: {table} not found"
                ))
            })?;
        let guard = stored.read().await;
        let Some(name) = index else {
            return Ok(guard.def.hash_key().to_string());
        };
        guard
            .def
            .index(name)
            .and_then(|index| {
                index
                    .key_schema
                    .iter()
                    .find(|k| k.key_type == KeyType::Hash)
            })
            .map(|key| key.name.clone())
            .ok_or_else(|| DdbError::Validation(format!("index {name} does not exist")))
    }
}

/// Where an operation names its partition key values.
enum Source {
    /// The request itself carries `Key` or `Item`.
    Single,
    Query,
    BatchGet,
    BatchWrite,
    Transact,
    PartiQl,
}

fn source(op: &str) -> Option<Source> {
    match op {
        "GetItem" | "PutItem" | "UpdateItem" | "DeleteItem" => Some(Source::Single),
        "Query" => Some(Source::Query),
        "BatchGetItem" => Some(Source::BatchGet),
        "BatchWriteItem" => Some(Source::BatchWrite),
        "TransactGetItems" | "TransactWriteItems" => Some(Source::Transact),
        "ExecuteStatement" | "ExecuteTransaction" | "BatchExecuteStatement" => {
            Some(Source::PartiQl)
        }
        _ => None,
    }
}

/// Leading keys for one `(action, table)` authorization target; empty when AWS supplies
/// none. An error means AWS would supply the key but this request does not determine it.
pub(crate) async fn values(
    keys: &dyn PartitionKeys,
    request: &ServiceRequest,
    op: &str,
    body: &Value,
    action: &str,
    table: &str,
    parsed: Option<&crate::partiql::Authorization>,
) -> Result<Vec<String>, DdbError> {
    let Some(source) = source(op) else {
        return Ok(Vec::new());
    };
    let index = match source {
        Source::Query => body.get("IndexName").and_then(Value::as_str),
        _ => None,
    };
    let partition = keys.partition_key(request, table, index).await?;
    let values = match source {
        Source::Query => vec![crate::ops::query_partition_value(body, &partition)?],
        Source::PartiQl => parsed
            .ok_or_else(|| DdbError::Internal("PartiQL authorization was not prepared".into()))?
            .leading_key_values(action, table, &partition)?,
        Source::Single => vec![key_value(body, key_member(op), &partition)?],
        Source::BatchGet => field(body, "RequestItems")?
            .get(table)
            .and_then(|entry| entry.get("Keys"))
            .and_then(Value::as_array)
            .ok_or_else(|| DdbError::Validation("Keys is required".into()))?
            .iter()
            .map(|key| attribute(key, &partition))
            .collect::<Result<_, _>>()?,
        Source::BatchWrite => field(body, "RequestItems")?
            .get(table)
            .and_then(Value::as_array)
            .ok_or_else(|| DdbError::Validation("RequestItems is required".into()))?
            .iter()
            .map(|write| {
                let (request, member) = match (write.get("PutRequest"), write.get("DeleteRequest"))
                {
                    (Some(put), None) => (put, "Item"),
                    (None, Some(delete)) => (delete, "Key"),
                    _ => return Err(DdbError::Validation("invalid write request".into())),
                };
                key_value(request, member, &partition)
            })
            .collect::<Result<_, _>>()?,
        Source::Transact => {
            let mut values = Vec::new();
            for item in field(body, "TransactItems")?
                .as_array()
                .ok_or_else(|| DdbError::Validation("TransactItems is required".into()))?
            {
                let (inner, item_action) = crate::service::transact_entry(op, item)?;
                if item_action == action
                    && inner.get("TableName").and_then(Value::as_str) == Some(table)
                {
                    values.push(key_value(inner, key_member(item_action), &partition)?);
                }
            }
            values
        }
    };
    values.iter().map(key_text).collect()
}

fn field<'a>(body: &'a Value, name: &str) -> Result<&'a Value, DdbError> {
    body.get(name)
        .ok_or_else(|| DdbError::Validation(format!("{name} is required")))
}

/// Puts write `Item`; every other item action addresses `Key`. Reading only the member the
/// operation executes keeps a decoy member from steering IAM.
fn key_member(action: &str) -> &'static str {
    if action == "PutItem" {
        "Item"
    } else {
        "Key"
    }
}

fn key_value(request: &Value, member: &str, partition: &str) -> Result<AttributeValue, DdbError> {
    let key = request
        .get(member)
        .ok_or_else(|| DdbError::Validation(format!("{member} is required")))?;
    attribute(key, partition)
}

fn attribute(key: &Value, partition: &str) -> Result<AttributeValue, DdbError> {
    AttributeValue::from_json(
        key.get(partition)
            .ok_or_else(|| DdbError::Validation(SCHEMA_MISMATCH.into()))?,
    )
}

fn key_text(value: &AttributeValue) -> Result<String, DdbError> {
    match value {
        AttributeValue::S(text) | AttributeValue::N(text) => Ok(text.clone()),
        AttributeValue::B(bytes) => Ok(base64::engine::general_purpose::STANDARD.encode(bytes)),
        _ => Err(DdbError::Validation(SCHEMA_MISMATCH.into())),
    }
}
