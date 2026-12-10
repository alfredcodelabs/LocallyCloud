use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html
pub(crate) const INVITATION_LIFETIME_SECONDS: u64 = 15 * 24 * 60 * 60;
pub(crate) const COMPLETED_HANDSHAKE_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
pub(crate) const LIST_MAX_RESULTS: usize = 20;
pub(crate) const MAX_ACCOUNT_ID_LENGTH: usize = 12;
pub(crate) const MAX_NOTES_LENGTH: usize = 1024;
pub(crate) const MAX_SERVICE_PRINCIPAL_LENGTH: usize = 128;
pub(crate) const MAX_PAGE_TOKEN_LENGTH: usize = 100_000;
pub(crate) const ORG_ID_RANDOM_LENGTH: usize = 12;
pub(crate) const ROOT_ID_RANDOM_LENGTH: usize = 8;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Organization {
    pub(crate) id: String,
    pub(crate) management_account: String,
    pub(crate) root_id: String,
    pub(crate) created_at: f64,
    #[serde(default)]
    pub(crate) trusted_services: BTreeMap<String, f64>,
}
impl Organization {
    pub(crate) fn arn(&self) -> String {
        format!(
            "arn:aws:organizations::{}:organization/{}",
            self.management_account, self.id
        )
    }
    pub(crate) fn account_arn(&self, account: &str) -> String {
        format!(
            "arn:aws:organizations::{}:account/{}/{account}",
            self.management_account, self.id
        )
    }
    pub(crate) fn root_arn(&self) -> String {
        format!(
            "arn:aws:organizations::{}:root/{}/{}",
            self.management_account, self.id, self.root_id
        )
    }
    pub(crate) fn output(&self) -> Value {
        json!({"Id":self.id,"Arn":self.arn(),"FeatureSet":"ALL",
            "MasterAccountId":self.management_account,"MasterAccountArn":self.account_arn(&self.management_account),
            "AvailablePolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"}]})
    }
    pub(crate) fn root_output(&self) -> Value {
        json!({"Id":self.root_id,"Arn":self.root_arn(),"Name":"Root",
            "PolicyTypes":[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"}]})
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum JoinedMethod {
    Created,
    Invited,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Member {
    pub(crate) account_id: String,
    pub(crate) organization_id: String,
    pub(crate) joined_method: JoinedMethod,
    pub(crate) joined_at: f64,
}
impl Member {
    pub(crate) fn output(&self, org: &Organization) -> Value {
        json!({"Id":self.account_id,"Arn":org.account_arn(&self.account_id),
            "JoinedMethod":self.joined_method,"JoinedTimestamp":self.joined_at,"State":"ACTIVE","Status":"ACTIVE"})
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum HandshakeState {
    Open,
    Accepted,
    Declined,
    Canceled,
    Expired,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Handshake {
    pub(crate) id: String,
    pub(crate) organization_id: String,
    pub(crate) management_account: String,
    pub(crate) invited_account: String,
    pub(crate) state: HandshakeState,
    pub(crate) requested_at: f64,
    pub(crate) expires_at: f64,
    pub(crate) completed_at: Option<f64>,
    pub(crate) notes: Option<String>,
}
impl Handshake {
    pub(crate) fn current_state(&self, now: f64) -> HandshakeState {
        if self.state == HandshakeState::Open && self.expires_at <= now {
            HandshakeState::Expired
        } else {
            self.state
        }
    }
    pub(crate) fn retention_deadline(&self) -> f64 {
        self.completed_at.unwrap_or(self.expires_at) + COMPLETED_HANDSHAKE_RETENTION_SECONDS as f64
    }
    pub(crate) fn visible(&self, now: f64) -> bool {
        now < self.retention_deadline()
    }
    pub(crate) fn output(&self, now: f64) -> Value {
        let mut resources = vec![json!({"Type":"ORGANIZATION","Value":self.organization_id})];
        if let Some(notes) = &self.notes {
            resources.push(json!({"Type":"NOTES","Value":notes}));
        }
        json!({"Id":self.id,
            "Arn":format!("arn:aws:organizations::{}:handshake/{}/invite/{}",self.management_account,self.organization_id,self.id),
            "Action":"INVITE","State":self.current_state(now),"RequestedTimestamp":self.requested_at,"ExpirationTimestamp":self.expires_at,
            "Parties":[{"Id":self.organization_id,"Type":"ORGANIZATION"},{"Id":self.invited_account,"Type":"ACCOUNT"}],"Resources":resources})
    }
}
