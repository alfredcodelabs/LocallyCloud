//! Shared DynamoDB resource and stream contracts for native integrations.
use async_trait::async_trait;

pub const DYNAMODB_STREAMS_API_VERSION: u16 = 1;

/// Service-linked identity used by same-account DynamoDB global table replication.
pub const REPLICATION_SERVICE_PRINCIPAL: &str = "replication.dynamodb.amazonaws.com";
pub const REPLICATION_ROLE_NAME: &str = "AWSServiceRoleForDynamoDBReplication";

pub fn replication_role_arn(account: &str) -> String {
    format!("arn:aws:iam::{account}:role/aws-service-role/{REPLICATION_SERVICE_PRINCIPAL}/{REPLICATION_ROLE_NAME}")
}

/// Maximum size of the UTF-8 attribute name in TimeToLiveSpecification.
pub const TTL_ATTRIBUTE_NAME_MAX_BYTES: usize = 255;

/// Resolve the resource of a table operation for IAM. A supplied table ARN
/// already carries the resource's region and account.
pub fn table_operation_resource(
    operation: &str,
    table: &str,
    index: Option<&str>,
    region: &str,
    account: &str,
) -> String {
    let table_arn = if table.starts_with("arn:") {
        table.to_owned()
    } else {
        format!("arn:aws:dynamodb:{region}:{account}:table/{table}")
    };
    match (operation, index) {
        ("Query" | "Scan" | "SearchVectors", Some(index)) => format!("{table_arn}/index/{index}"),
        _ => table_arn,
    }
}

#[async_trait]
pub trait DynamoDbStreamsApi: Send + Sync {
    fn version(&self) -> u16 {
        DYNAMODB_STREAMS_API_VERSION
    }

    /// Resolve the last sequence before an authorized shard iterator. An empty
    /// sequence denotes an empty frontier, so future reads use TRIM_HORIZON.
    /// Reading records and authorizing the stream still use the AWS dispatcher.
    async fn sequence_after_iterator(
        &self,
        account: &str,
        region: &str,
        iterator: &str,
    ) -> Result<String, String>;
}
