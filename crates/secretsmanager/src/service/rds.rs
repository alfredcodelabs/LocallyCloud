use locallycloud_core::integration::secretsmanager::{
    RdsCreatedSecret, RdsManagedSecretError, RdsManagedSecrets,
};

use super::mutations::CreateRecord;
use super::*;
use crate::model::SecretOwner;

const RDS_SECRET_NAME_PREFIX: &str = "rds!";
const OWNING_SERVICE_TAG: &str = "aws:secretsmanager:owningService";

#[derive(Serialize)]
struct RdsCredentials<'a> {
    username: &'a str,
    password: &'a str,
}

fn rds_secret_name(dbi_resource_id: &str) -> String {
    format!("{RDS_SECRET_NAME_PREFIX}{dbi_resource_id}")
}

fn map_error(error: SecretsError) -> RdsManagedSecretError {
    match error {
        SecretsError::AccessDenied | SecretsError::AccessDeniedExplained(_) => {
            RdsManagedSecretError::AccessDenied
        }
        SecretsError::EncryptionFailure => RdsManagedSecretError::KmsKeyNotAccessible,
        _ => RdsManagedSecretError::Internal,
    }
}

impl SecretsManagerHandler {
    pub(super) fn authorize_describe_key(
        &self,
        request: &ServiceRequest,
        key_arn: &str,
    ) -> Result<(), SecretsError> {
        let mut authorization = Self::authorization_request(request, "DescribeKey", key_arn);
        authorization.source_service = "kms".to_owned();
        authorization.action = "kms:DescribeKey".to_owned();
        self.dispatcher()?
            .authorize_explained(authorization)
            .map_err(SecretsError::from_refusal)
    }
}

#[async_trait]
impl RdsManagedSecrets for SecretsManagerHandler {
    async fn create(
        &self,
        request: &ServiceRequest,
        dbi_resource_id: &str,
        ownership_token: &str,
        username: &str,
    ) -> Result<RdsCreatedSecret, RdsManagedSecretError> {
        if self.persistence_failed.load(Ordering::Acquire) {
            return Err(RdsManagedSecretError::Internal);
        }
        let scope = Scope::new(&request.account_id, &request.region);
        let password = password::generate_rds().map_err(map_error)?;
        let value = serialize(RdsCredentials {
            username,
            password: &password,
        })
        .map_err(map_error)?;
        let owner = SecretOwner::Rds {
            ownership_token: ownership_token.to_owned(),
        };
        let created = self
            .create_record(
                CreateRecord {
                    name: rds_secret_name(dbi_resource_id),
                    description: None,
                    kms_key_id: None,
                    client_request_token: None,
                    tags: BTreeMap::from([(
                        OWNING_SERVICE_TAG.to_owned(),
                        owner.service().to_owned(),
                    )]),
                    owner: Some(owner),
                    value: Some(PlainValue::new(ValueKind::String, value)),
                },
                &scope,
                request,
            )
            .await
            .map_err(map_error)?;
        Ok(RdsCreatedSecret {
            arn: created.arn,
            kms_key_id: created.key_arn,
            password: password.to_string(),
        })
    }

    async fn delete(
        &self,
        account: &str,
        region: &str,
        dbi_resource_id: &str,
        ownership_token: &str,
    ) -> Result<(), RdsManagedSecretError> {
        let scope = Scope::new(account, region);
        let name = rds_secret_name(dbi_resource_id);
        let slot = match self.store.resolve(&scope, &name) {
            Ok(slot) => slot,
            Err(SecretsError::ResourceNotFound) => return Ok(()),
            Err(error) => return Err(map_error(error)),
        };
        let owner = SecretOwner::Rds {
            ownership_token: ownership_token.to_owned(),
        };
        self.store
            .update_if(
                scope,
                slot,
                move |record| {
                    record.is_some_and(|record| {
                        record.owner.as_ref() == Some(&owner) && record.name == name
                    })
                },
                |record| {
                    *record = None;
                    Ok(())
                },
            )
            .await
            .map(|_| ())
            .map_err(map_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::kms_boundary_tests::{request, setup};

    #[tokio::test]
    async fn rds_credential_ownership_survives_restart_and_blocks_external_writes() {
        let (_, _, registry) = setup();
        let directory =
            std::env::temp_dir().join(format!("locallycloud-sm-rds-{}", Uuid::new_v4()));
        let state = Arc::new(StateDb::open(directory.join("state.sqlite3")).unwrap());
        let handler =
            SecretsManagerHandler::with_state(Arc::downgrade(&registry), state.clone()).unwrap();
        let original = request(
            "CreateSecret",
            json!({"Name":"unrelated","SecretString":"keep"}),
        );
        handler.process(&original).await.unwrap();

        // https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html
        let dbi = "db-resource";
        let ownership_token = "create-db-resource";
        let created = handler
            .create(&original, dbi, ownership_token, "admin")
            .await
            .unwrap();
        let arn = created.arn;
        let password = zeroize::Zeroizing::new(created.password);
        drop(handler);

        let handler = SecretsManagerHandler::with_state(Arc::downgrade(&registry), state).unwrap();
        let value = handler
            .process(&request("GetSecretValue", json!({"SecretId":arn})))
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&value).unwrap();
        let credentials: Value =
            serde_json::from_str(value["SecretString"].as_str().unwrap()).unwrap();
        assert_eq!(credentials["username"], "admin");
        assert!(credentials["password"].as_str() == Some(password.as_str()));

        let listing = handler
            .process(&request(
                "ListSecrets",
                json!({"Filters":[{"Key":"owning-service","Values":["rds"]}]}),
            ))
            .await
            .unwrap();
        let listing: Value = serde_json::from_slice(&listing).unwrap();
        let owned = listing["SecretList"].as_array().unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0]["ARN"], arn);
        assert_eq!(owned[0]["OwningService"], "rds");

        for (operation, input) in [
            (
                "PutSecretValue",
                json!({"SecretId":arn,"SecretString":"replace"}),
            ),
            (
                "DeleteSecret",
                json!({"SecretId":arn,"ForceDeleteWithoutRecovery":true}),
            ),
        ] {
            assert!(matches!(
                handler.process(&request(operation, input)).await,
                Err(SecretsError::ServiceManaged)
            ));
        }
        handler
            .delete(&original.account_id, "us-west-2", dbi, ownership_token)
            .await
            .unwrap();
        assert!(handler
            .process(&request("DescribeSecret", json!({"SecretId":arn})))
            .await
            .is_ok());

        let other_token = "conflicting-origin";
        assert!(matches!(
            handler.create(&original, dbi, other_token, "admin").await,
            Err(RdsManagedSecretError::Internal)
        ));
        handler
            .delete(&original.account_id, &original.region, dbi, other_token)
            .await
            .unwrap();
        assert!(handler
            .process(&request("DescribeSecret", json!({"SecretId":arn})))
            .await
            .is_ok());

        for _ in 0..2 {
            handler
                .delete(&original.account_id, &original.region, dbi, ownership_token)
                .await
                .unwrap();
        }
        assert!(matches!(
            handler
                .process(&request("DescribeSecret", json!({"SecretId":arn})))
                .await,
            Err(SecretsError::ResourceNotFound)
        ));
        assert!(handler
            .process(&request("DescribeSecret", json!({"SecretId":"unrelated"})))
            .await
            .is_ok());
        drop(handler);
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
}
