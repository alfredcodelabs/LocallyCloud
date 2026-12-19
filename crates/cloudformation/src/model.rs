//! Stack domain model.

use std::collections::BTreeMap;

/// Lifecycle status of a stack (subset of the AWS status set that this engine drives).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackStatus {
    ReviewInProgress,
    CreateInProgress,
    UpdateInProgress,
    DeleteInProgress,
    CreateComplete,
    UpdateComplete,
    UpdateCompleteCleanupInProgress,
    DeleteComplete,
    CreateFailed,
    UpdateFailed,
    DeleteFailed,
    RollbackInProgress,
    RollbackComplete,
    RollbackFailed,
    UpdateRollbackInProgress,
    UpdateRollbackComplete,
    UpdateRollbackFailed,
}

impl StackStatus {
    pub fn is_in_progress(self) -> bool {
        self.interrupted_failure().is_some()
    }

    pub(crate) fn interrupted_failure(self) -> Option<Self> {
        match self {
            Self::CreateInProgress => Some(Self::CreateFailed),
            Self::UpdateInProgress => Some(Self::UpdateFailed),
            Self::DeleteInProgress => Some(Self::DeleteFailed),
            Self::RollbackInProgress => Some(Self::RollbackFailed),
            Self::UpdateRollbackInProgress => Some(Self::UpdateRollbackFailed),
            Self::ReviewInProgress
            | Self::CreateComplete
            | Self::UpdateComplete
            | Self::UpdateCompleteCleanupInProgress
            | Self::DeleteComplete
            | Self::CreateFailed
            | Self::UpdateFailed
            | Self::DeleteFailed
            | Self::RollbackComplete
            | Self::RollbackFailed
            | Self::UpdateRollbackComplete
            | Self::UpdateRollbackFailed => None,
        }
    }

    pub(crate) fn can_update(self) -> bool {
        matches!(
            self,
            Self::CreateComplete
                | Self::UpdateComplete
                | Self::UpdateCompleteCleanupInProgress
                | Self::UpdateRollbackComplete
                | Self::CreateFailed
                | Self::UpdateFailed
        )
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            StackStatus::ReviewInProgress => "REVIEW_IN_PROGRESS",
            StackStatus::CreateInProgress => "CREATE_IN_PROGRESS",
            StackStatus::UpdateInProgress => "UPDATE_IN_PROGRESS",
            StackStatus::DeleteInProgress => "DELETE_IN_PROGRESS",
            StackStatus::CreateComplete => "CREATE_COMPLETE",
            StackStatus::UpdateComplete => "UPDATE_COMPLETE",
            StackStatus::UpdateCompleteCleanupInProgress => "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
            StackStatus::DeleteComplete => "DELETE_COMPLETE",
            StackStatus::CreateFailed => "CREATE_FAILED",
            StackStatus::UpdateFailed => "UPDATE_FAILED",
            StackStatus::DeleteFailed => "DELETE_FAILED",
            StackStatus::RollbackInProgress => "ROLLBACK_IN_PROGRESS",
            StackStatus::RollbackComplete => "ROLLBACK_COMPLETE",
            StackStatus::RollbackFailed => "ROLLBACK_FAILED",
            StackStatus::UpdateRollbackInProgress => "UPDATE_ROLLBACK_IN_PROGRESS",
            StackStatus::UpdateRollbackComplete => "UPDATE_ROLLBACK_COMPLETE",
            StackStatus::UpdateRollbackFailed => "UPDATE_ROLLBACK_FAILED",
        }
    }
}

/// A retired physical network resource awaiting replacement cleanup.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct ReplacementCleanup {
    pub physical_id: String,
    pub properties: serde_json::Value,
}

/// Resolved lifecycle facts retained for cleanup after an interrupted update.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq)]
pub struct ResourceLifecycle {
    pub properties: serde_json::Value,
    pub depends_on: Vec<String>,
    pub retain_on_delete: bool,
}

/// Durable compensation recorded before a resource update.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub enum ReconcileAction {
    Created {
        logical_id: String,
        resource_type: String,
        properties: serde_json::Value,
        retain: bool,
    },
    Updated {
        logical_id: String,
        resource_type: String,
        applied_properties: serde_json::Value,
        previous_properties: serde_json::Value,
        previous_lifecycle: Option<Box<ResourceLifecycle>>,
        deferred_previous: Option<crate::template::ResolvedResource>,
    },
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct PendingRollback {
    pub sequence: usize,
    pub action: ReconcileAction,
}

/// A provisioned stack resource.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StackResource {
    pub logical_id: String,
    #[serde(default)]
    pub rollback: Option<PendingRollback>,
    pub physical_id: String,
    pub resource_type: String,
    pub status: String,
    /// `Fn::GetAtt`-resolvable attributes (e.g. `Arn`).
    pub attributes: BTreeMap<String, String>,
    pub pending_cleanup: Vec<ReplacementCleanup>,
    #[serde(default)]
    pub lifecycle: Option<ResourceLifecycle>,
}

/// A recorded stack event (surfaced by `DescribeStackEvents`).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct StackEvent {
    #[serde(default)]
    pub client_request_token: Option<String>,
    pub event_id: String,
    pub logical_id: String,
    pub resource_type: String,
    pub status: String,
    pub reason: Option<String>,
    pub timestamp: String,
}

/// A resolved stack output.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Output {
    pub key: String,
    pub value: String,
    pub export_name: Option<String>,
}

/// Persisted cross-stack references, including reservations during admitted operations.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct StackLinks {
    pub exports: std::collections::BTreeSet<String>,
    pub imports: std::collections::BTreeSet<String>,
}

/// Receipt for an admitted public lifecycle request; fingerprints never retain request secrets.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct RequestReceipt {
    pub operation: String,
    pub fingerprint: String,
    pub response: String,
    pub start_event_id: String,
}

/// A CloudFormation stack.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Stack {
    #[serde(default)]
    pub request_tokens: BTreeMap<String, RequestReceipt>,
    #[serde(default)]
    pub current_token: Option<String>,
    #[serde(default)]
    pub links: StackLinks,
    #[serde(default)]
    pub termination_protection: bool,
    #[serde(default)]
    pub stack_policy: Option<serde_json::Value>,
    #[serde(default)]
    pub rollback_token: Option<String>,
    #[serde(default)]
    pub role_arn: Option<String>,
    pub stack_id: String,
    pub stack_name: String,
    pub status: StackStatus,
    pub template_body: String,
    pub parameters: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) ssm_keys: BTreeMap<String, String>,
    pub resources: Vec<StackResource>,
    pub outputs: Vec<Output>,
    pub events: Vec<StackEvent>,
    pub tags: Vec<(String, String)>,
    pub creation_time: String,
    pub last_updated_time: Option<String>,
    #[serde(default)]
    pub disable_rollback: bool,
    /// Lifecycle operations admitted so far; owned by store admission.
    #[serde(default)]
    pub revision: u64,
    /// Template and parameters to return to after an update failed without rollback.
    #[serde(default)]
    pub last_stable: Option<StableTemplate>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StableTemplate {
    pub template_body: String,
    pub parameters: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) ssm_keys: BTreeMap<String, String>,
}

impl Stack {
    pub(crate) fn label_events(&mut self) {
        let Some(token) = &self.current_token else {
            return;
        };
        let Some(receipt) = self.request_tokens.get(token) else {
            return;
        };
        let Some(start) = self
            .events
            .iter()
            .position(|event| event.event_id == receipt.start_event_id)
        else {
            return;
        };
        for event in &mut self.events[start..] {
            if event.client_request_token.is_none() {
                event.client_request_token = Some(token.clone());
            }
        }
    }

    pub fn resource(&self, logical_id: &str) -> Option<&StackResource> {
        self.resources.iter().find(|r| r.logical_id == logical_id)
    }
}

#[cfg(test)]
mod role_persistence_tests {
    #[test]
    fn stacks_written_before_execution_roles_restore_without_a_role() {
        let legacy = serde_json::json!({
            "stack_id":"arn:aws:cloudformation:us-east-1:000000000000:stack/old/id",
            "stack_name":"old", "status":"CreateComplete", "template_body":"{}",
            "parameters":{}, "resources":[], "outputs":[], "events":[], "tags":[],
            "creation_time":"2026-01-01T00:00:00Z", "last_updated_time":null
        });
        let stack: super::Stack = serde_json::from_value(legacy).unwrap();
        assert!(stack.role_arn.is_none());
    }
}
