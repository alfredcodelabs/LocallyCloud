//! Native MRAP records, independent of the regional bucket's authenticated caller.
use crate::store::PublicAccessBlock;
use serde::{Deserialize, Serialize};

pub(super) const CONTROL_REGION: &str = "us-west-2";
pub(super) const MAX_MEMBERS: usize = 17;
pub(super) const MIN_NAME_LENGTH: usize = 3;
pub(super) const ACCOUNT_ID_LENGTH: usize = 12;
pub(super) const MAX_NAME_LENGTH: usize = 50;
pub(super) const MAX_TOKEN_LENGTH: usize = 64;
pub(super) const MAX_POLICY_BYTES: usize = 20 * 1024;
pub(super) const MAX_PAGE_SIZE: usize = 1000;
// Local memory safeguards, not AWS resource quotas.
pub(super) const MAX_NATIVE_POINTS: usize = 100;
pub(super) const MAX_NATIVE_OPERATIONS: usize = 10_000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Member {
    pub bucket: String,
    pub region: String,
    pub account: String,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct AccessPoint {
    pub account: String,
    pub name: String,
    pub alias: String,
    pub created_at: String,
    pub public_access_block: PublicAccessBlock,
    pub members: Vec<Member>,
    pub policy: Option<String>,
}

impl AccessPoint {
    pub fn arn(&self) -> String {
        format!("arn:aws:s3::{}:accesspoint/{}", self.account, self.alias)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum AsyncAction {
    Create,
    Delete,
    PutPolicy,
}
impl AsyncAction {
    pub(super) fn api(self) -> &'static str {
        match self {
            Self::Create => "CreateMultiRegionAccessPoint",
            Self::Delete => "DeleteMultiRegionAccessPoint",
            Self::PutPolicy => "PutMultiRegionAccessPointPolicy",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Operation {
    pub account: String,
    pub client_token: String,
    pub token_arn: String,
    pub created_at: String,
    pub action: AsyncAction,
    pub fingerprint: String,
    pub parameters_xml: String,
    pub result: OperationResult,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) enum OperationResult {
    Succeeded { regions: Vec<String> },
    Failed(AsyncFailure),
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(super) enum AsyncFailure {
    AlreadyOwned,
    SameRegion,
    NoSuchBucket,
    NoSuchPoint,
    MalformedPolicy,
    AccessDenied,
}

impl AsyncFailure {
    pub(super) fn code(self) -> &'static str {
        match self {
            Self::AlreadyOwned => "MultiRegionAccessPointAlreadyOwnedByYou",
            Self::SameRegion => "MultiRegionAccessPointSameBucketRegion",
            Self::NoSuchBucket => "NoSuchBucket",
            Self::NoSuchPoint => "NoSuchMultiRegionAccessPoint",
            Self::MalformedPolicy => "MalformedPolicy",
            Self::AccessDenied => "AccessDenied",
        }
    }
}
