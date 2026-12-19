use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use locallycloud_state::{StateCipher, StateDb};
use sha2::{Digest, Sha256};

use super::*;
use crate::gen3::tests::zip;

#[tokio::test]
async fn publishes_the_accepted_archive_after_source_upload_deletion() {
    let sandbox = tempfile::tempdir().unwrap();
    let db = Arc::new(StateDb::open(sandbox.path().join("private/state.sqlite3")).unwrap());
    let store = Arc::new(Store::open(db, StateCipher::with_key(&[17; 32])).unwrap());
    store
        .run(true, |store, db| {
            let target = Target {
                account: "111111111111".into(),
                region: "us-east-1".into(),
                app: "backend-test".into(),
                environment: "preview".into(),
            };
            let port = NonZeroU16::MIN;
            let started_at = crate::timestamp();
            store.create(
                db,
                &target.app(),
                &json!({"Backend":{"MigrationsDirectory":"original"}}),
            )?;
            store.create(
                db,
                &target,
                &json!({"CreatedAt":started_at,"Type":"PREVIEW"}),
            )?;
            let backend_id = uuid::Uuid::new_v4();
            store.publish_backend(db, &target, backend_id, started_at)?;

            let bytes = zip(&[("index.html", b"site")]);
            let checksum = source::Checksum::parse(&STANDARD.encode(Sha256::digest(&bytes)))?;
            let source = source::reserve(store, db, &target, checksum, port)?;
            let url = source["ZipUpload"]["UploadUrl"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let hash = upload_token_hash(&url).unwrap();
            assert_eq!(source::put(store, db, &hash, &bytes)?, StatusCode::OK);
            let id = source["SourceUploadId"].as_str().unwrap();
            let prepared = Prepared::read(store, db, &target, id, port)?;
            assert!(source::is_available(db, &target, id)?);

            source::delete(db, &target, id)?;
            store.update(
                db,
                &target.app(),
                &json!({"Backend":{"MigrationsDirectory":"updated"}}),
            )?;
            assert!(!source::is_available(db, &target, id)?);

            let deployed = publish(
                store,
                db,
                &target,
                Create {
                    upload: id.into(),
                    description: None,
                },
                prepared,
                None,
                started_at,
            )?;
            assert_eq!(deployed["Status"], SUCCEEDED);
            let details = get(
                store,
                db,
                &target,
                deployed["DeploymentId"].as_str().unwrap(),
                Some(port),
            )?;
            assert_eq!(details["Backend"]["MigrationsDirectory"], "original");
            assert_eq!(
                details["SourceConfig"]["ManualUploadSource"]["SourceUploadId"],
                id
            );
            let origin = release_origin(db, &target, &deployed)?;
            assert!(is_trusted_release(store, db, backend_id, &origin)?);

            let other_environment = target.environment("other-preview");
            let other_backend = uuid::Uuid::new_v4();
            store.create(db, &other_environment, &json!({"CreatedAt": started_at}))?;
            store.publish_backend(db, &other_environment, other_backend, started_at)?;
            assert!(!is_trusted_release(store, db, other_backend, &origin)?);

            store.delete_backend_members(db, &target)?;
            let replacement = uuid::Uuid::new_v4();
            store.publish_backend(db, &target, replacement, started_at)?;
            assert!(!is_trusted_release(store, db, backend_id, &origin)?);
            assert!(!is_trusted_release(store, db, replacement, &origin)?);
            Ok(())
        })
        .await
        .unwrap();
}

fn release_origin(
    db: &Transaction<'_>,
    target: &Target,
    deployment: &Value,
) -> Result<String, Error> {
    Ok(db.query_row(
        "SELECT origin FROM amplifygen3_deployments WHERE account=?1 AND region=?2 AND app=?3 AND environment=?4 AND id=?5",
        params![target.account,target.region,target.app,target.environment,deployment["DeploymentId"].as_str()],
        |row| row.get(0),
    )?)
}

#[tokio::test]
async fn trusted_origins_are_limited_to_recent_successful_releases() {
    let sandbox = tempfile::tempdir().unwrap();
    let db = Arc::new(StateDb::open(sandbox.path().join("private/state.sqlite3")).unwrap());
    let store = Arc::new(Store::open(db, StateCipher::with_key(&[17; 32])).unwrap());
    store
        .run(true, |store, db| {
            let target = Target {
                account: "111111111111".into(),
                region: "us-east-1".into(),
                app: "trusted-origins".into(),
                environment: "preview".into(),
            };
            let environment = json!({"CreatedAt": 1.0, "Type": "PREVIEW"});
            let backend_id = uuid::Uuid::new_v4();
            store.create(db, &target.app(), &json!({}))?;
            store.create(db, &target, &environment)?;
            store.publish_backend(db, &target, backend_id, 1.0)?;
            let deploy = |created: i64, artifact| {
                let backend = DeploymentBackend::load(store, db, &target)?.unwrap();
                let branch = backend.branch_metadata(NonZeroU16::MIN, &target, &environment);
                let deployment = publish(
                    store,
                    db,
                    &target,
                    Create {
                        upload: "accepted".into(),
                        description: None,
                    },
                    Prepared {
                        environment_created_at: environment["CreatedAt"].clone(),
                        backend: Some(backend),
                        branch: Some(branch),
                        artifact,
                        migrations: None,
                        zip: Zeroizing::new(Vec::new()),
                    },
                    None,
                    created as f64,
                )?;
                release_origin(db, &target, &deployment)
            };
            let successful =
                || artifact::from_files([("index.html".into(), b"site".to_vec())].into());
            let first = deploy(2, successful())?;
            let second = deploy(3, successful())?;
            for created in 4..=MAX_TRUSTED_RELEASE_ORIGINS + 2 {
                deploy(created, successful())?;
            }
            let failed = deploy(MAX_TRUSTED_RELEASE_ORIGINS + 3, Err("Invalid ZIP archive"))?;
            assert!(!is_trusted_release(store, db, backend_id, &first)?);
            assert!(is_trusted_release(store, db, backend_id, &second)?);
            assert!(!is_trusted_release(store, db, backend_id, &failed)?);

            for offset in 0..RECENT_DEPLOYMENT_LOOKUP_LIMIT {
                deploy(
                    MAX_TRUSTED_RELEASE_ORIGINS + 4 + offset,
                    Err("Invalid ZIP archive"),
                )?;
            }
            assert!(!is_trusted_release(store, db, backend_id, &second)?);
            Ok(())
        })
        .await
        .unwrap();
}
