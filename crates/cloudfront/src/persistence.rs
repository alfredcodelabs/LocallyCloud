//! Incremental, encrypted storage for CloudFront control-plane records.

use super::{
    restore_config, vpc_origin::VpcOrigin, Config, Distribution, Invalidation, OriginAccessControl,
    State, Tags,
};
use locallycloud_state::{StateCipher, StateCipherError, StateDb, StateError};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum CloudFrontPersistenceError {
    #[error(transparent)]
    State(#[from] StateError),
    #[error(transparent)]
    Sql(#[from] rusqlite::Error),
    #[error(transparent)]
    Cipher(#[from] StateCipherError),
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    #[error("invalid CloudFront state record")]
    InvalidRecord,
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Distribution,
    OriginAccessControl,
    VpcOrigin,
    Invalidation,
}

impl Kind {
    fn key(self) -> &'static str {
        match self {
            Self::Distribution => "distribution",
            Self::OriginAccessControl => "origin-access-control",
            Self::VpcOrigin => "vpc-origin",
            Self::Invalidation => "invalidation",
        }
    }
}

#[derive(Deserialize)]
struct StoredDistribution {
    config: String,
    etag: u64,
    updated_at: String,
    tags: Tags,
}

pub(super) struct Persistence {
    database: Arc<StateDb>,
    cipher: StateCipher,
}

impl Persistence {
    pub(super) fn new(
        database: Arc<StateDb>,
        cipher: StateCipher,
    ) -> Result<Self, CloudFrontPersistenceError> {
        database.connection()?.execute_batch(
            "CREATE TABLE IF NOT EXISTS cloudfront_entities (
                account TEXT NOT NULL, kind TEXT NOT NULL, parent TEXT NOT NULL,
                id TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(account, kind, parent, id)
            );
            CREATE INDEX IF NOT EXISTS cloudfront_entities_by_kind ON cloudfront_entities(kind);",
        )?;
        Ok(Self { database, cipher })
    }

    pub(super) fn restore(&self) -> Result<State, CloudFrontPersistenceError> {
        let connection = self.database.connection()?;
        let mut query = connection.prepare(
            "SELECT account, parent, id, payload FROM cloudfront_entities
             WHERE kind = ?1 ORDER BY rowid DESC",
        )?;
        let mut state = State::default();
        // Build referenced resources and indexes before restoring their children.
        for kind in [
            Kind::OriginAccessControl,
            Kind::VpcOrigin,
            Kind::Distribution,
            Kind::Invalidation,
        ] {
            let mut rows = query.query([kind.key()])?;
            while let Some(row) = rows.next()? {
                let account: String = row.get(0)?;
                let parent: String = row.get(1)?;
                let id: String = row.get(2)?;
                let payload: Vec<u8> = row.get(3)?;
                let decoded = self.cipher.open(
                    &["cloudfront", &account, kind.key(), &parent, &id],
                    &payload,
                )?;
                match kind {
                    Kind::VpcOrigin => {
                        state
                            .vpc_origins
                            .entry(account)
                            .or_default()
                            .insert(id, serde_json::from_slice(&decoded)?);
                    }
                    Kind::OriginAccessControl => {
                        state
                            .origin_access_controls
                            .entry(account)
                            .or_default()
                            .insert(id, serde_json::from_slice(&decoded)?);
                    }
                    Kind::Distribution => {
                        let saved: StoredDistribution = serde_json::from_slice(&decoded)?;
                        let config = restore_config(saved.config.as_bytes())
                            .map_err(|_| CloudFrontPersistenceError::InvalidRecord)?;
                        if !state.accepts_origin_access_control(&account, &config)
                            || !state.accepts_vpc_origin(&account, &config)
                            || state.distributions.contains_key(&id)
                            || state
                                .caller_refs
                                .insert(
                                    (account.clone(), config.caller_reference.clone()),
                                    id.clone(),
                                )
                                .is_some()
                        {
                            return Err(CloudFrontPersistenceError::InvalidRecord);
                        }
                        state.distributions.insert(
                            id.clone(),
                            Distribution {
                                id,
                                account,
                                config,
                                etag: saved.etag,
                                updated_at: saved.updated_at,
                                tags: saved.tags,
                                invalidations: Vec::new(),
                                cache_generation: 0,
                                cache: HashMap::new(),
                                cache_bytes: 0,
                            },
                        );
                    }
                    Kind::Invalidation => {
                        let dist = state
                            .distributions
                            .get_mut(&parent)
                            .filter(|dist| dist.account == account)
                            .ok_or(CloudFrontPersistenceError::InvalidRecord)?;
                        let invalidation: Invalidation = serde_json::from_slice(&decoded)?;
                        if invalidation.id != id {
                            return Err(CloudFrontPersistenceError::InvalidRecord);
                        }
                        dist.invalidations.push(invalidation);
                    }
                }
            }
        }
        Ok(state)
    }

    pub(super) fn save_distribution(
        &self,
        distribution: &Distribution,
        config: &Config,
        etag: u64,
        updated_at: &str,
    ) -> Result<(), CloudFrontPersistenceError> {
        #[derive(Serialize)]
        struct Record<'a> {
            config: &'a str,
            etag: u64,
            updated_at: &'a str,
            tags: &'a Tags,
        }
        self.save(
            &distribution.account,
            Kind::Distribution,
            "",
            &distribution.id,
            &Record {
                config: &config.xml,
                etag,
                updated_at,
                tags: &distribution.tags,
            },
        )
    }

    pub(super) fn save_origin_access_control(
        &self,
        account: &str,
        id: &str,
        control: &OriginAccessControl,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.save(account, Kind::OriginAccessControl, "", id, control)
    }

    pub(super) fn save_vpc_origin(
        &self,
        account: &str,
        id: &str,
        origin: &VpcOrigin,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.save(account, Kind::VpcOrigin, "", id, origin)
    }

    pub(super) fn save_invalidation(
        &self,
        account: &str,
        distribution: &str,
        invalidation: &Invalidation,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.save(
            account,
            Kind::Invalidation,
            distribution,
            &invalidation.id,
            invalidation,
        )
    }

    fn save(
        &self,
        account: &str,
        kind: Kind,
        parent: &str,
        id: &str,
        record: &impl Serialize,
    ) -> Result<(), CloudFrontPersistenceError> {
        let payload = self.cipher.seal(
            &["cloudfront", account, kind.key(), parent, id],
            &serde_json::to_vec(record)?,
        )?;
        self.database.connection()?.execute(
            "INSERT INTO cloudfront_entities(account, kind, parent, id, payload) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(account, kind, parent, id) DO UPDATE SET payload = excluded.payload",
            params![account, kind.key(), parent, id, payload],
        )?;
        Ok(())
    }

    pub(super) fn delete_distribution(
        &self,
        account: &str,
        id: &str,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.database.connection()?.execute(
            "DELETE FROM cloudfront_entities WHERE account = ?1
             AND ((kind = ?2 AND parent = '' AND id = ?3) OR (kind = ?4 AND parent = ?3))",
            params![
                account,
                Kind::Distribution.key(),
                id,
                Kind::Invalidation.key()
            ],
        )?;
        Ok(())
    }

    pub(super) fn delete_origin_access_control(
        &self,
        account: &str,
        id: &str,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.delete_origin(account, id, Kind::OriginAccessControl)
    }

    pub(super) fn delete_vpc_origin(
        &self,
        account: &str,
        id: &str,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.delete_origin(account, id, Kind::VpcOrigin)
    }

    fn delete_origin(
        &self,
        account: &str,
        id: &str,
        kind: Kind,
    ) -> Result<(), CloudFrontPersistenceError> {
        self.database.connection()?.execute(
            "DELETE FROM cloudfront_entities WHERE account = ?1 AND kind = ?2 AND parent = '' AND id = ?3",
            params![account, kind.key(), id],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::request;
    use crate::{register_with_state, NativeHandler, ServiceName, ServiceRegistry, API};
    use axum::body::to_bytes;
    use http::{header, HeaderValue, Method, StatusCode};
    use std::path::PathBuf;
    use uuid::Uuid;

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn restart(database: Arc<StateDb>) -> (Arc<ServiceRegistry>, Arc<dyn NativeHandler>) {
        let registry = ServiceRegistry::with_known_services();
        register_with_state(&registry, database, StateCipher::with_key(&[5; 32])).unwrap();
        let handler = registry
            .native_handler(&ServiceName::new("cloudfront"))
            .unwrap();
        (registry, handler)
    }

    fn access_config(name: &str) -> String {
        format!("<OriginAccessControlConfig><Name>{name}</Name><Description>Origin &amp; control</Description><OriginAccessControlOriginType>s3</OriginAccessControlOriginType><SigningBehavior>always</SigningBehavior><SigningProtocol>sigv4</SigningProtocol></OriginAccessControlConfig>")
    }

    // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_CreateDistribution.html
    // https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_UpdateOriginAccessControl.html
    #[tokio::test]
    async fn control_plane_resources_and_etags_survive_restart_and_failed_write() {
        let scratch = Scratch(
            PathBuf::from(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../target/test-state"
            ))
            .join(format!("cloudfront-restart-{}", Uuid::new_v4())),
        );
        let database = Arc::new(StateDb::open(scratch.0.join("state.sqlite3")).unwrap());
        let (registry, handler) = restart(database.clone());
        let access_collection = format!("{API}/origin-access-control");
        let distributions = format!("{API}/distribution");
        let oac = handler
            .handle(request(
                Method::POST,
                &access_collection,
                access_config("before"),
                None,
            ))
            .await;
        assert_eq!(oac.status(), StatusCode::CREATED);
        let oac_path = oac.headers()[header::LOCATION].to_str().unwrap().to_owned();
        let oac_id = oac_path.rsplit('/').next().unwrap();
        let mut oac_update = request(
            Method::PUT,
            &format!("{oac_path}/config"),
            access_config("after"),
            None,
        );
        oac_update
            .headers
            .insert(header::IF_MATCH, oac.headers()[header::ETAG].clone());
        let oac = handler.handle(oac_update).await;
        assert_eq!(oac.status(), StatusCode::OK);
        let oac_etag = oac.headers()[header::ETAG].clone();

        let config = |enabled| {
            format!(
                r#"<DistributionConfig><CallerReference>restart</CallerReference><Comment>cache "read" test</Comment><Enabled>{enabled}</Enabled><Origins><Quantity>1</Quantity><Items><Origin><Id>s3</Id><DomainName>bucket.s3.us-east-1.amazonaws.com</DomainName><S3OriginConfig/><OriginAccessControlId>{oac_id}</OriginAccessControlId></Origin></Items></Origins><DefaultCacheBehavior><TargetOriginId>s3</TargetOriginId><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior></DistributionConfig>"#
            )
        };
        let tagged = format!("<DistributionConfigWithTags>{}<Tags><Items><Tag><Key>Team</Key><Value>Ops</Value></Tag></Items></Tags></DistributionConfigWithTags>", config(true));
        let dist = handler
            .handle(request(
                Method::POST,
                &format!("{distributions}?WithTags"),
                tagged,
                None,
            ))
            .await;
        assert_eq!(dist.status(), StatusCode::CREATED);
        let dist_path = dist.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let dist_etag = dist.headers()[header::ETAG].clone();
        let dist_id = dist_path.rsplit('/').next().unwrap();
        let tags_path = format!("{API}/tagging?Resource=arn%3Aaws%3Acloudfront%3A%3A000000000000%3Adistribution%2F{dist_id}");
        let batch = "<InvalidationBatch><CallerReference>restart-batch</CallerReference><Paths><Quantity>1</Quantity><Items><Path>/*</Path></Items></Paths></InvalidationBatch>";
        let invalidations = format!("{dist_path}/invalidation");
        let invalidation = handler
            .handle(request(Method::POST, &invalidations, batch, None))
            .await;
        assert_eq!(invalidation.status(), StatusCode::CREATED);
        let invalidation_path = invalidation.headers()[header::LOCATION].clone();

        let update = || {
            let mut req = request(
                Method::PUT,
                &format!("{dist_path}/config"),
                config(false),
                None,
            );
            req.headers.insert(header::IF_MATCH, dist_etag.clone());
            req
        };
        database
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER fail_cloudfront_update BEFORE UPDATE ON cloudfront_entities
             WHEN OLD.kind = 'distribution' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
            )
            .unwrap();
        assert_eq!(
            handler.handle(update()).await.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        let dist = handler
            .handle(request(Method::GET, &dist_path, "", None))
            .await;
        assert_eq!(dist.headers()[header::ETAG], dist_etag);
        database
            .connection()
            .unwrap()
            .execute_batch("DROP TRIGGER fail_cloudfront_update")
            .unwrap();
        drop(handler);
        drop(registry);

        let (registry, handler) = restart(database.clone());
        let dist = handler
            .handle(request(Method::GET, &dist_path, "", None))
            .await;
        assert_eq!(dist.status(), StatusCode::OK);
        assert_eq!(dist.headers()[header::ETAG], dist_etag);
        let body = to_bytes(dist.into_body(), 8192).await.unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("<Enabled>true</Enabled>"));
        assert!(body.contains("<Comment>cache &quot;read&quot; test</Comment>"));
        assert_eq!(
            handler
                .handle(request(Method::POST, &distributions, config(true), None))
                .await
                .status(),
            StatusCode::CONFLICT
        );
        let tags = handler
            .handle(request(Method::GET, &tags_path, "", None))
            .await;
        assert_eq!(tags.status(), StatusCode::OK);
        let body = to_bytes(tags.into_body(), 8192).await.unwrap();
        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("<Key>Team</Key><Value>Ops</Value>"));
        let replay = handler
            .handle(request(Method::POST, &invalidations, batch, None))
            .await;
        assert_eq!(replay.headers()[header::LOCATION], invalidation_path);
        let oac = handler
            .handle(request(Method::GET, &oac_path, "", None))
            .await;
        assert_eq!(oac.headers()[header::ETAG], oac_etag);
        let body = to_bytes(oac.into_body(), 8192).await.unwrap();
        assert!(std::str::from_utf8(&body)
            .unwrap()
            .contains("<Name>after</Name>"));

        let delete = |path: &str, etag: &HeaderValue| {
            let mut req = request(Method::DELETE, path, "", None);
            req.headers.insert(header::IF_MATCH, etag.clone());
            req
        };
        assert_eq!(
            handler.handle(delete(&oac_path, &oac_etag)).await.status(),
            StatusCode::CONFLICT
        );
        let disabled = handler.handle(update()).await;
        assert_eq!(disabled.status(), StatusCode::OK);
        assert_eq!(
            handler
                .handle(delete(&dist_path, &disabled.headers()[header::ETAG]))
                .await
                .status(),
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            handler.handle(delete(&oac_path, &oac_etag)).await.status(),
            StatusCode::NO_CONTENT
        );
        drop(handler);
        drop(registry);

        let (_registry, handler) = restart(database);
        assert_eq!(
            handler
                .handle(request(Method::GET, &dist_path, "", None))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            handler
                .handle(request(Method::GET, &oac_path, "", None))
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
    }
}
