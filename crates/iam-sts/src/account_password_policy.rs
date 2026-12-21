//! IAM account password policy metadata. Console login is outside the emulator.

use serde::{Deserialize, Serialize};

use crate::error::IamStsError;
use crate::iam::OpResult;
use crate::query::{text_el, QueryRequest};
use crate::store::IamStore;

pub(crate) const RESOURCE_KIND: &str = "account-password-policy";
const MIN_LENGTH: u16 = 6;
const MAX_LENGTH: u16 = 128;
const MIN_AGE: u16 = 1;
const MAX_AGE: u16 = 1095;
const MIN_REUSE: u16 = 1;
const MAX_REUSE: u16 = 24;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct AccountPasswordPolicy {
    minimum_length: u16,
    require_symbols: bool,
    require_numbers: bool,
    require_uppercase: bool,
    require_lowercase: bool,
    allow_user_changes: bool,
    maximum_age: Option<u16>,
    reuse_prevention: Option<u16>,
    hard_expiry: bool,
}

pub(crate) fn resource_key(account: &str) -> (String, String) {
    (account.into(), RESOURCE_KIND.into())
}

// https://docs.aws.amazon.com/IAM/latest/APIReference/API_UpdateAccountPasswordPolicy.html
fn parse(q: &QueryRequest) -> Result<AccountPasswordPolicy, IamStsError> {
    let boolean = |field| match q.get_raw(field) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(IamStsError::ValidationError(format!(
            "{field} must be a boolean"
        ))),
    };
    let number = |field, min, max| {
        q.get_raw(field)
            .map(|raw| {
                raw.parse::<u16>()
                    .ok()
                    .filter(|value| (min..=max).contains(value))
                    .ok_or_else(|| {
                        IamStsError::ValidationError(format!(
                            "{field} must be between {min} and {max}"
                        ))
                    })
            })
            .transpose()
    };
    Ok(AccountPasswordPolicy {
        minimum_length: number("MinimumPasswordLength", MIN_LENGTH, MAX_LENGTH)?
            .unwrap_or(MIN_LENGTH),
        require_symbols: boolean("RequireSymbols")?,
        require_numbers: boolean("RequireNumbers")?,
        require_uppercase: boolean("RequireUppercaseCharacters")?,
        require_lowercase: boolean("RequireLowercaseCharacters")?,
        allow_user_changes: boolean("AllowUsersToChangePassword")?,
        maximum_age: number("MaxPasswordAge", MIN_AGE, MAX_AGE)?,
        reuse_prevention: number("PasswordReusePrevention", MIN_REUSE, MAX_REUSE)?,
        hard_expiry: boolean("HardExpiry")?,
    })
}

fn unavailable() -> IamStsError {
    IamStsError::InternalFailure("IAM account password policy is unavailable".into())
}

fn missing() -> IamStsError {
    IamStsError::NoSuchEntity("The account does not have a password policy.".into())
}

pub(crate) fn get(store: &IamStore, account: &str) -> OpResult {
    let records = store.records.read().map_err(|_| unavailable())?;
    let policy = records
        .account_password_policies
        .get(&resource_key(account))
        .ok_or_else(missing)?;
    let mut xml = String::from("<PasswordPolicy>");
    xml.push_str(&text_el(
        "MinimumPasswordLength",
        &policy.minimum_length.to_string(),
    ));
    for (field, value) in [
        ("RequireSymbols", policy.require_symbols),
        ("RequireNumbers", policy.require_numbers),
        ("RequireUppercaseCharacters", policy.require_uppercase),
        ("RequireLowercaseCharacters", policy.require_lowercase),
        ("AllowUsersToChangePassword", policy.allow_user_changes),
        ("ExpirePasswords", policy.maximum_age.is_some()),
        ("HardExpiry", policy.hard_expiry),
    ] {
        xml.push_str(&text_el(field, if value { "true" } else { "false" }));
    }
    for (field, value) in [
        ("MaxPasswordAge", policy.maximum_age),
        ("PasswordReusePrevention", policy.reuse_prevention),
    ] {
        if let Some(value) = value {
            xml.push_str(&text_el(field, &value.to_string()));
        }
    }
    xml.push_str("</PasswordPolicy>");
    Ok(xml)
}

pub(crate) fn update(store: &IamStore, account: &str, q: &QueryRequest) -> OpResult {
    let policy = parse(q)?;
    store
        .records
        .write()
        .map_err(|_| unavailable())?
        .account_password_policies
        .insert(resource_key(account), policy);
    Ok(String::new())
}

pub(crate) fn delete(store: &IamStore, account: &str) -> OpResult {
    store
        .records
        .write()
        .map_err(|_| unavailable())?
        .account_password_policies
        .remove(&resource_key(account))
        .ok_or_else(missing)?;
    Ok(String::new())
}
