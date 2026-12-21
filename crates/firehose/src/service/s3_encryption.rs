use super::{FirehoseError, Scope};
use locallycloud_core::integration::arn::Arn;
use serde::Deserialize;

// https://docs.aws.amazon.com/firehose/latest/APIReference/API_KMSEncryptionConfig.html
const MAX_KMS_ARN_BYTES: usize = 512;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct S3EncryptionConfiguration {
    #[serde(rename = "KMSEncryptionConfig")]
    kms: Option<S3KmsEncryption>,
    no_encryption_config: Option<NoS3Encryption>,
}

#[derive(Deserialize)]
enum NoS3Encryption {
    NoEncryption,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3KmsEncryption {
    #[serde(rename = "AWSKMSKeyARN")]
    key_arn: String,
}

impl S3EncryptionConfiguration {
    pub(super) fn apply_to(
        self,
        scope: &Scope,
        key: &mut Option<String>,
    ) -> Result<(), FirehoseError> {
        match (self.kms, self.no_encryption_config) {
            (None, None) => {}
            (None, Some(NoS3Encryption::NoEncryption)) => *key = None,
            (Some(kms), None) => *key = Some(validate_key(kms.key_arn, scope)?),
            (Some(_), Some(_)) => {
                return Err(FirehoseError::InvalidArgument(
                    "EncryptionConfiguration must select one encryption mode".into(),
                ));
            }
        }
        Ok(())
    }
}

fn validate_key(key_arn: String, scope: &Scope) -> Result<String, FirehoseError> {
    let invalid = || {
        FirehoseError::InvalidArgument(
        "EncryptionConfiguration.KMSEncryptionConfig.AWSKMSKeyARN must be a KMS key ARN in the delivery stream Region".into(),
    )
    };
    if key_arn.len() > MAX_KMS_ARN_BYTES {
        return Err(invalid());
    }
    let arn = Arn::parse(&key_arn).map_err(|_| invalid())?;
    let resource = arn
        .resource
        .strip_prefix("key/")
        .or_else(|| arn.resource.strip_prefix("alias/"));
    if arn.partition != "aws"
        || arn.service != "kms"
        || arn.region != scope.region
        || !arn.has_valid_account()
        || !resource.is_some_and(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_+=,.@-/".contains(&byte))
        })
    {
        return Err(invalid());
    }
    Ok(key_arn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encryption_accepts_one_mode_and_checks_the_key_region() {
        let scope = Scope {
            account_id: "000000000000".into(),
            region: "us-east-1".into(),
        };
        let key = "arn:aws:kms:us-east-1:000000000000:alias/firehose";
        let select = |request| {
            let mut configured = None;
            serde_json::from_value::<S3EncryptionConfiguration>(request)
                .unwrap()
                .apply_to(&scope, &mut configured)?;
            Ok::<_, FirehoseError>(configured)
        };
        assert_eq!(
            select(json!({"KMSEncryptionConfig":{"AWSKMSKeyARN":key}})).unwrap(),
            Some(key.into())
        );
        assert!(select(
            json!({"KMSEncryptionConfig":{"AWSKMSKeyARN":key},"NoEncryptionConfig":"NoEncryption"})
        )
        .is_err());
        assert!(select(json!({"KMSEncryptionConfig":{"AWSKMSKeyARN":"arn:aws:kms:us-west-2:000000000000:key/remote"}})).is_err());
    }
}
