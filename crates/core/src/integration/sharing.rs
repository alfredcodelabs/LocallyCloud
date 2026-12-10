//! Verified organization membership and resource grants used by shared VPCs.
//!
//! These capabilities are available only from registered native handlers. Client
//! headers and resource names never attest membership or a resource owner's identity.

use std::sync::Arc;

use super::authorization::AuthorizationRequest;

pub const SHARING_INTERNAL_API_VERSION: u16 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrganizationFeatureSet {
    All,
    ConsolidatedBilling,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationMembership {
    pub organization_id: String,
    pub organization_arn: String,
    pub management_account_id: String,
    pub feature_set: OrganizationFeatureSet,
}

/// One committed organization snapshot, ordered from root to the member account.
/// Documents at one level form a union; every level must allow the operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceControlPolicySet {
    pub organization_id: String,
    /// None for management accounts or disabled SCPs; Some must contain the
    /// complete applicable hierarchy. Membership and policies share one snapshot.
    pub levels: Option<Vec<Vec<String>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SharingError {
    #[error("resource sharing authorization denied")]
    Denied,
    #[error("invalid resource sharing request")]
    InvalidRequest,
    #[error("resource sharing capability unavailable")]
    Unavailable,
    #[error("resource sharing capability unsupported")]
    Unsupported,
}

pub trait OrganizationsApi: Send + Sync {
    fn version(&self) -> u16 {
        SHARING_INTERNAL_API_VERSION
    }

    fn organization_for_account(
        &self,
        account: &str,
    ) -> Result<Option<OrganizationMembership>, SharingError>;

    /// None means non-member. Management/disabled scopes retain their verified
    /// organization ID with levels=None. Unavailable state must fail closed.
    fn service_control_policies(
        &self,
        _account: &str,
    ) -> Result<Option<ServiceControlPolicySet>, SharingError> {
        Err(SharingError::Unsupported)
    }

    fn service_access_enabled(
        &self,
        organization_id: &str,
        service_principal: &str,
    ) -> Result<bool, SharingError>;

    /// Authorize the original caller and persist trusted service access. This
    /// method can perform blocking state I/O; async callers use spawn_blocking.
    fn enable_service_access(
        &self,
        caller: AuthorizationRequest,
        service_principal: &str,
    ) -> Result<(), SharingError>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedResource {
    pub arn: String,
    pub owner_account_id: String,
}

pub trait ResourceSharingApi: Send + Sync {
    fn version(&self) -> u16 {
        SHARING_INTERNAL_API_VERSION
    }

    /// Check only current grants and verified membership. Never call the
    /// resource inventory here: its caller may already hold the topology lock.
    fn is_shared(
        &self,
        resource_arn: &str,
        owner_account: &str,
        participant: &str,
    ) -> Result<bool, SharingError>;

    /// Enumerate grants without calling the resource inventory. The topology
    /// caller checks that each referenced resource still exists.
    fn shared_resources(
        &self,
        participant: &str,
        region: &str,
        resource_type: &str,
    ) -> Result<Vec<SharedResource>, SharingError>;
}

pub struct ShareableSubnet {
    pub arn: String,
    pub owner_account_id: String,
    pub region: String,
    pub subnet_id: String,
    pub vpc_id: String,
    pub is_default_vpc: bool,
    /// Retain the actual topology dependency through validation and share commit.
    pub guard: Arc<dyn Send + Sync>,
}

pub trait SubnetInventory: Send + Sync {
    fn version(&self) -> u16 {
        SHARING_INTERNAL_API_VERSION
    }

    /// Exact owner-scoped lookup; a participant's grant is insufficient to share
    /// the resource again. No request-time scan across account stores is allowed.
    fn subnet(
        &self,
        owner: &str,
        region: &str,
        subnet_id: &str,
    ) -> Result<Option<ShareableSubnet>, SharingError>;
}
