//! Incremental encrypted ECR records; callers serialize mutations with registry locks.
use std::collections::HashSet;
use std::sync::Arc;

use locallycloud_state::{StateCipher, StateDb};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::blob_store::{BlobStore, FileId};
use crate::registry_v2::{Blob, BlobStorage, RepoKey, DOCKER_MANIFEST, MAX_MANIFEST, OCI_MANIFEST};
use crate::{EcrHandler, Repository};

/// Version 1 blobs were single encrypted rows capped at 64 MiB.
const LEGACY_MAX_BLOB: usize = 64 * 1024 * 1024;
const LEGACY_BLOB_INDEX: u32 = 1;
const FILE_BLOB_INDEX: u32 = 2;
const MANIFEST_WITH_TIMESTAMP: u32 = 2;
const TIMESTAMP_BYTES: usize = std::mem::size_of::<f64>();

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBlobIndex {
    size: u64,
    file: String,
}

pub type EcrStateError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) struct Persistence {
    pub(crate) database: Arc<StateDb>,
    cipher: Arc<StateCipher>,
    blobs: Arc<BlobStore>,
}

fn invalid() -> EcrStateError {
    std::io::Error::other("invalid persisted ECR state").into()
}

impl Persistence {
    pub(crate) fn new(database: Arc<StateDb>, cipher: StateCipher) -> Result<Self, EcrStateError> {
        database.connection()?.execute_batch(
            "CREATE TABLE IF NOT EXISTS ecr_records (
                account TEXT NOT NULL, region TEXT NOT NULL, repository TEXT NOT NULL,
                kind TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL,
                payload BLOB NOT NULL, PRIMARY KEY(account,region,repository,kind,id)
            );",
        )?;
        let cipher = Arc::new(cipher);
        let blobs = Arc::new(BlobStore::beside(database.path(), cipher.clone())?);
        Ok(Self {
            database,
            cipher,
            blobs,
        })
    }

    pub(crate) fn blobs(&self) -> Arc<BlobStore> {
        self.blobs.clone()
    }

    fn seal(
        &self,
        key: &RepoKey,
        kind: &str,
        id: &str,
        value: &[u8],
    ) -> Result<Vec<u8>, EcrStateError> {
        Ok(self.cipher.seal(
            &["ecr", &key.account, &key.region, &key.name, kind, id],
            value,
        )?)
    }

    fn open(
        &self,
        key: &RepoKey,
        kind: &str,
        id: &str,
        value: &[u8],
    ) -> Result<Vec<u8>, EcrStateError> {
        Ok(self
            .cipher
            .open(
                &["ecr", &key.account, &key.region, &key.name, kind, id],
                value,
            )?
            .to_vec())
    }

    pub(crate) fn create_repository(
        &self,
        key: &RepoKey,
        value: &[u8],
    ) -> Result<(), EcrStateError> {
        let payload = self.cipher.seal(
            &[
                "ecr",
                &key.account,
                &key.region,
                &key.name,
                "repository",
                "",
                "v2",
            ],
            value,
        )?;
        self.database.connection()?.execute("INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES (?1,?2,?3,'repository','',2,?4)",params![key.account,key.region,key.name,payload])?;
        Ok(())
    }

    pub(crate) fn update_repository(
        &self,
        key: &RepoKey,
        value: &[u8],
    ) -> Result<(), EcrStateError> {
        let payload = self.cipher.seal(
            &[
                "ecr",
                &key.account,
                &key.region,
                &key.name,
                "repository",
                "",
                "v2",
            ],
            value,
        )?;
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        let changed = transaction.execute(
            "UPDATE ecr_records SET version=2,payload=?4 WHERE account=?1 AND region=?2 AND repository=?3 AND kind='repository' AND id='' AND version IN (1,2)",
            params![key.account, key.region, key.name, payload],
        )?;
        if changed != 1 {
            return Err(invalid());
        }
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn delete_repository(&self, key: &RepoKey) -> Result<(), EcrStateError> {
        self.database.connection()?.execute(
            "DELETE FROM ecr_records WHERE account=?1 AND region=?2 AND repository=?3",
            params![key.account, key.region, key.name],
        )?;
        self.blobs.remove_repository(key);
        Ok(())
    }

    /// Index a published blob file; the content itself never enters SQLite.
    pub(crate) fn save_blob_index(
        &self,
        key: &RepoKey,
        digest: &str,
        size: u64,
        file: FileId,
    ) -> Result<(), EcrStateError> {
        let index = self.seal(
            key,
            "blob-index",
            digest,
            &serde_json::to_vec(&FileBlobIndex {
                size,
                file: file.hex(),
            })?,
        )?;
        self.database.connection()?.execute("INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES (?1,?2,?3,'blob-index',?4,?5,?6) ON CONFLICT(account,region,repository,kind,id) DO UPDATE SET version=excluded.version,payload=excluded.payload",params![key.account,key.region,key.name,digest,FILE_BLOB_INDEX,index])?;
        Ok(())
    }

    pub(crate) fn load_legacy_blob(
        &self,
        key: &RepoKey,
        digest: &str,
        size: u64,
    ) -> Result<bytes::Bytes, EcrStateError> {
        let size = usize::try_from(size)?;
        if size > LEGACY_MAX_BLOB || !crate::registry_v2::valid_digest(digest) {
            return Err(invalid());
        }
        let payload: Vec<u8> = self.database.connection()?.query_row("SELECT payload FROM ecr_records WHERE account=?1 AND region=?2 AND repository=?3 AND kind='blob' AND id=?4 AND version=1 AND length(payload)<=?5",params![key.account,key.region,key.name,digest,i64::try_from(LEGACY_MAX_BLOB+64)?],|row| row.get(0))?;
        let clear = self.open(key, "blob", digest, &payload)?;
        if clear.len() != size || crate::registry_v2::sha256(&clear) != digest {
            return Err(invalid());
        }
        Ok(bytes::Bytes::from(clear))
    }

    pub(crate) fn save_manifest(
        &self,
        key: &RepoKey,
        digest: &str,
        body: &[u8],
        tag: Option<&str>,
        pushed_at: f64,
    ) -> Result<(), EcrStateError> {
        let mut record = Vec::with_capacity(body.len() + TIMESTAMP_BYTES);
        record.extend_from_slice(&pushed_at.to_le_bytes());
        record.extend_from_slice(body);
        let manifest = self.seal(key, "manifest", digest, &record)?;
        let tag_payload = tag
            .map(|tag| self.seal(key, "tag", tag, digest.as_bytes()))
            .transpose()?;
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        transaction.execute("INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES (?1,?2,?3,'manifest',?4,?5,?6) ON CONFLICT(account,region,repository,kind,id) DO UPDATE SET version=excluded.version,payload=excluded.payload",params![key.account,key.region,key.name,digest,MANIFEST_WITH_TIMESTAMP,manifest])?;
        if let (Some(tag), Some(payload)) = (tag, tag_payload) {
            transaction.execute("INSERT INTO ecr_records(account,region,repository,kind,id,version,payload) VALUES (?1,?2,?3,'tag',?4,1,?5) ON CONFLICT(account,region,repository,kind,id) DO UPDATE SET payload=excluded.payload",params![key.account,key.region,key.name,tag,payload])?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn delete_images(
        &self,
        key: &RepoKey,
        removals: &[crate::registry_v2::ImageRemoval],
    ) -> Result<(), EcrStateError> {
        let mut connection = self.database.connection()?;
        let transaction = connection.transaction()?;
        for removal in removals {
            for tag in &removal.tags {
                transaction.execute("DELETE FROM ecr_records WHERE account=?1 AND region=?2 AND repository=?3 AND kind='tag' AND id=?4",params![key.account,key.region,key.name,tag])?;
            }
            if removal.remove_manifest {
                transaction.execute("DELETE FROM ecr_records WHERE account=?1 AND region=?2 AND repository=?3 AND kind='manifest' AND id=?4",params![key.account,key.region,key.name,removal.digest])?;
            }
        }
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn restore(&self, handler: &EcrHandler) -> Result<(), EcrStateError> {
        let connection = self.database.connection()?;
        // Read metadata one entity at a time; never SELECT encrypted blob payloads at startup.
        let unknown: Option<u8> = connection.query_row("SELECT 1 FROM ecr_records WHERE kind NOT IN ('repository','blob-index','blob','manifest','tag') LIMIT 1", [], |row| row.get(0)).optional()?;
        if unknown.is_some() {
            return Err(invalid());
        }
        let mut referenced = HashSet::new();
        // Separate scans avoid sorting/materializing every encrypted manifest payload.
        for restore_kind in ["repository", "blob-index", "manifest", "tag"] {
            let mut statement = connection.prepare("SELECT account,region,repository,kind,id,version,CASE WHEN length(payload)<=?1 THEN payload ELSE NULL END FROM ecr_records WHERE kind=?2")?;
            let mut rows =
                statement.query(params![i64::try_from(MAX_MANIFEST + 64)?, restore_kind])?;
            while let Some(row) = rows.next()? {
                let key = RepoKey {
                    account: row.get(0)?,
                    region: row.get(1)?,
                    name: row.get(2)?,
                };
                let kind: String = row.get(3)?;
                let id: String = row.get(4)?;
                let version: u32 = row.get(5)?;
                let payload: Vec<u8> = row.get(6)?;
                if !matches!(
                    (kind.as_str(), version),
                    ("repository", 1 | 2)
                        | ("blob-index", LEGACY_BLOB_INDEX | FILE_BLOB_INDEX)
                        | ("manifest", 1 | MANIFEST_WITH_TIMESTAMP)
                        | ("tag", 1)
                ) || crate::validate_repository_name(&key.name).is_err()
                    || payload.len() > MAX_MANIFEST + 64
                {
                    return Err(invalid());
                }
                let clear = if kind == "repository" && version == 2 {
                    self.cipher
                        .open(
                            &[
                                "ecr",
                                &key.account,
                                &key.region,
                                &key.name,
                                "repository",
                                "",
                                "v2",
                            ],
                            &payload,
                        )?
                        .to_vec()
                } else {
                    self.open(&key, &kind, &id, &payload)?
                };
                match kind.as_str() {
                    "repository" => {
                        let mut repo: Repository = serde_json::from_slice(&clear)?;
                        if version == 1 && repo.policy.is_some() {
                            return Err(invalid());
                        }
                        repo.effective_policy = repo
                            .policy
                            .as_deref()
                            .map(crate::authorization::normalized_repository_policy)
                            .transpose()
                            .map_err(|_| invalid())?;
                        if !id.is_empty()
                            || repo.name != key.name
                            || !repo.created_at.is_finite()
                            || repo.created_at < 0.0
                            || !matches!(
                                repo.image_tag_mutability.as_str(),
                                "MUTABLE" | "IMMUTABLE"
                            )
                            || repo.encryption_type != "AES256"
                            || repo.kms_key.is_some()
                        {
                            return Err(invalid());
                        }
                        if !handler.registry_v2.provision_restored_repository(
                            &key,
                            repo.image_tag_mutability == "IMMUTABLE",
                        ) {
                            return Err(invalid());
                        }
                        handler
                            .repos
                            .insert(EcrHandler::key(&key.account, &key.region, &key.name), repo);
                    }
                    "blob-index" => {
                        if !crate::registry_v2::valid_digest(&id) {
                            return Err(invalid());
                        }
                        let blob = if version == FILE_BLOB_INDEX {
                            let index: FileBlobIndex = serde_json::from_slice(&clear)?;
                            let file = FileId::parse(&index.file).ok_or_else(invalid)?;
                            if index.size > crate::blob_store::MAX_LAYER_BYTES
                                || !self.blobs.verify_present(&key, file, index.size)
                            {
                                return Err(invalid());
                            }
                            referenced.insert((key.clone(), index.file));
                            Blob {
                                size: index.size,
                                storage: BlobStorage::File(file),
                            }
                        } else {
                            let size: usize = serde_json::from_slice(&clear)?;
                            if size > LEGACY_MAX_BLOB {
                                return Err(invalid());
                            }
                            let exists:Option<i64>=connection.query_row("SELECT length(payload) FROM ecr_records WHERE account=?1 AND region=?2 AND repository=?3 AND kind='blob' AND id=?4 AND version=1",params![key.account,key.region,key.name,id],|row|row.get(0)).optional()?;
                            if exists != Some(i64::try_from(size + 29)?) {
                                return Err(invalid());
                            }
                            Blob {
                                size: u64::try_from(size)?,
                                storage: BlobStorage::LegacyRow,
                            }
                        };
                        handler.registry_v2.restore_blob(&key, id, blob)?;
                    }
                    "manifest" => {
                        let clear = bytes::Bytes::from(clear);
                        let (body, pushed_at) = if version == MANIFEST_WITH_TIMESTAMP {
                            let prefix =
                                clear.first_chunk::<TIMESTAMP_BYTES>().ok_or_else(invalid)?;
                            let timestamp = f64::from_le_bytes(*prefix);
                            if !timestamp.is_finite() || timestamp < 0.0 {
                                return Err(invalid());
                            }
                            (clear.slice(TIMESTAMP_BYTES..), Some(timestamp))
                        } else {
                            (clear, None)
                        };
                        if body.len() > MAX_MANIFEST || crate::registry_v2::sha256(&body) != id {
                            return Err(invalid());
                        }
                        let value: serde_json::Value = serde_json::from_slice(&body)?;
                        let media = match value["mediaType"].as_str() {
                            Some(OCI_MANIFEST) => OCI_MANIFEST,
                            Some(DOCKER_MANIFEST) => DOCKER_MANIFEST,
                            _ => return Err(invalid()),
                        };
                        handler
                            .registry_v2
                            .restore_manifest(&key, id, body, media, pushed_at)?;
                    }
                    "tag" => {
                        let digest = String::from_utf8(clear)?;
                        if !crate::registry_v2::valid_reference(&id)
                            || id.starts_with("sha256:")
                            || !crate::registry_v2::valid_digest(&digest)
                        {
                            return Err(invalid());
                        }
                        handler.registry_v2.restore_tag(&key, id, digest)?;
                    }
                    _ => return Err(invalid()),
                }
            }
        }
        self.blobs.remove_unreferenced(&referenced)?;
        Ok(())
    }
}
