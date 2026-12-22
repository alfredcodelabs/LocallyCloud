//! Authorize and bind an EC2 launch to one immutable instance profile and role.

use super::*;
use locallycloud_core::integration::authorization::AuthorizationError;

pub(super) const PROFILE_ARN: &str = "IamInstanceProfile.Arn";
pub(super) const PROFILE_NAME: &str = "IamInstanceProfile.Name";
pub(super) const SERVICE_PRINCIPAL: &str = "ec2.amazonaws.com";

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct InstanceProfileBinding {
    pub arn: String,
    pub id: String,
    role_arn: String,
    role_id: String,
}

impl From<&Ec2InstanceProfile> for InstanceProfileBinding {
    fn from(profile: &Ec2InstanceProfile) -> Self {
        Self {
            arn: profile.arn.clone(),
            id: profile.id.clone(),
            role_arn: profile.role_arn.clone(),
            role_id: profile.role_id.clone(),
        }
    }
}

impl Input {
    pub(super) fn instance_profile_selector(&self) -> Result<Option<&str>, Ec2Error> {
        match (self.one(PROFILE_NAME)?, self.one(PROFILE_ARN)?) {
            (None, None) => Ok(None),
            (Some(name), None) if !name.is_empty() && !name.starts_with("arn:") => Ok(Some(name)),
            (None, Some(arn)) if arn.starts_with("arn:") => Ok(Some(arn)),
            _ => Err(Ec2Error::new(
                "InvalidParameterValue",
                "Specify one IAM instance profile name or ARN",
            )),
        }
    }
}

impl Ec2Handler {
    pub(super) fn restore_instance_profile(
        &self,
        instance: &Instance,
    ) -> Result<Option<Ec2InstanceProfile>, Ec2Error> {
        let Some(binding) = &instance.profile else {
            return Ok(None);
        };
        let registry = self.registry.as_ref().and_then(Weak::upgrade);
        let evaluator = registry
            .and_then(|registry| registry.authorization_evaluator(&ServiceName::new("iam")))
            .ok_or_else(profile_unavailable)?;
        let profile = evaluator
            .resolve_ec2_instance_profile(&instance.owner, &binding.arn)
            .map_err(profile_lookup_error)?;
        if InstanceProfileBinding::from(&profile) != *binding {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "The instance profile or role binding has changed",
            ));
        }
        Ok(Some(profile))
    }
}

pub(super) fn profile_unavailable() -> Ec2Error {
    Ec2Error::new(
        "InternalError",
        "IAM instance profile resolution unavailable",
    )
}

pub(super) fn profile_lookup_error(error: AuthorizationError) -> Ec2Error {
    match error {
        AuthorizationError::InvalidRequest | AuthorizationError::Denied => Ec2Error::new(
            "InvalidParameterValue",
            "The IAM instance profile or its role is invalid",
        ),
        AuthorizationError::Internal | AuthorizationError::Unavailable => profile_unavailable(),
    }
}
