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
            store.publish_backend(db, &target, uuid::Uuid::new_v4(), started_at)?;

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
            Ok(())
        })
        .await
        .unwrap();
}
