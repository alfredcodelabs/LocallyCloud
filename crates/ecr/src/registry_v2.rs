//! OCI Distribution storage behind ECR's authenticated Registry v2 entrypoint.
//!
//! The control plane shares this repository state. Only EcrHandler may pass external
//! requests here after validating a scoped, unexpired Basic token.
use crate::blob_store::{BlobReader, BlobStore, FileId, SealError, Spool};
use crate::persistence::{EcrStateError, Persistence};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{Method, StatusCode};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::ecr::{
    EcrImage, EcrImageError, EcrImageLayer, EcrImageReference,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const MAX_UPLOADS: usize = 32;
/// Streamed blob responses keep at most this many decrypted chunks in flight.
const STREAM_CHUNKS_IN_FLIGHT: usize = 2;
pub(super) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
pub(super) const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
const OCI_IMAGE_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
const DOCKER_IMAGE_CONFIG: &str = "application/vnd.docker.container.image.v1+json";
const MAX_IMAGE_CONFIG_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct RepoKey {
    pub(crate) account: String,
    pub(crate) region: String,
    pub(crate) name: String,
}
impl RepoKey {
    fn new(request: &ServiceRequest, name: &str) -> Self {
        Self {
            account: request.account_id.clone(),
            region: request.region.clone(),
            name: name.into(),
        }
    }
}
/// Where a committed blob's content lives.
#[derive(Clone, Copy)]
pub(super) enum BlobStorage {
    /// Version 1: one encrypted SQLite row, at most 64 MiB.
    LegacyRow,
    File(FileId),
}
#[derive(Clone, Copy)]
pub(super) struct Blob {
    pub(super) size: u64,
    pub(super) storage: BlobStorage,
}

/// `Read` over a sealed blob; the final read fails if the content does not match its digest.
struct BlobRead {
    reader: Box<BlobReader>,
    chunk: Zeroizing<Vec<u8>>,
    offset: usize,
}

impl std::io::Read for BlobRead {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.offset == self.chunk.len() {
            match self.reader.next_chunk()? {
                Some(chunk) => {
                    self.chunk = chunk;
                    self.offset = 0;
                }
                None => return Ok(0),
            }
        }
        let count = buffer.len().min(self.chunk.len() - self.offset);
        buffer[..count].copy_from_slice(&self.chunk[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

/// Open handle on one committed blob, readable outside the registry lock.
pub(crate) enum BlobSource {
    Legacy(Bytes),
    File(Box<BlobReader>),
}
impl BlobSource {
    pub(crate) fn read_all(self) -> std::io::Result<Vec<u8>> {
        match self {
            Self::Legacy(bytes) => Ok(bytes.to_vec()),
            Self::File(reader) => reader.read_all(),
        }
    }
}
#[derive(Default)]
struct Repository {
    blobs: BTreeMap<String, Blob>,
    manifests: BTreeMap<String, (Bytes, &'static str)>,
    tags: BTreeMap<String, String>,
    uploads: BTreeMap<String, Arc<Mutex<Option<Spool>>>>,
    immutable_tags: bool,
}
#[derive(Clone, Default)]
pub(crate) struct RegistryV2Handler {
    repos: Arc<Mutex<BTreeMap<RepoKey, Repository>>>,
    persistence: Option<Arc<Persistence>>,
    /// Durable stores come from persistence; registries without state create one lazily.
    blobs: Arc<Mutex<Option<Arc<BlobStore>>>>,
}
impl RegistryV2Handler {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(super) fn with_persistence(persistence: Arc<Persistence>) -> Self {
        Self {
            blobs: Arc::new(Mutex::new(Some(persistence.blobs()))),
            persistence: Some(persistence),
            ..Self::default()
        }
    }

    fn blob_store(&self) -> std::io::Result<Arc<BlobStore>> {
        let mut blobs = self
            .blobs
            .lock()
            .map_err(|_| std::io::Error::other("ECR blob store unavailable"))?;
        if let Some(store) = blobs.as_ref() {
            return Ok(store.clone());
        }
        let store = Arc::new(BlobStore::ephemeral()?);
        *blobs = Some(store.clone());
        Ok(store)
    }

    /// Open a committed blob; the caller reads it without holding the registry lock.
    fn open_blob(&self, key: &RepoKey, digest: &str, blob: Blob) -> std::io::Result<BlobSource> {
        match blob.storage {
            BlobStorage::LegacyRow => self
                .persistence
                .as_ref()
                .ok_or_else(|| std::io::Error::other("legacy blob without persistence"))?
                .load_legacy_blob(key, digest, blob.size)
                .map(BlobSource::Legacy)
                .map_err(std::io::Error::other),
            BlobStorage::File(id) => self
                .blob_store()?
                .open(key, id, blob.size, digest)
                .map(|reader| BlobSource::File(Box::new(reader))),
        }
    }

    pub(super) fn provision_restored_repository(
        &self,
        key: &RepoKey,
        immutable_tags: bool,
    ) -> bool {
        let Ok(mut repos) = self.repos.lock() else {
            return false;
        };
        if repos.contains_key(key) {
            return false;
        }
        repos.insert(
            key.clone(),
            Repository {
                immutable_tags,
                ..Repository::default()
            },
        );
        true
    }

    pub(super) fn restore_blob(
        &self,
        key: &RepoKey,
        digest: String,
        blob: Blob,
    ) -> Result<(), EcrStateError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        let repo = repos
            .get_mut(key)
            .ok_or_else(|| std::io::Error::other("ECR blob repository missing"))?;
        repo.blobs.insert(digest, blob);
        Ok(())
    }

    pub(super) fn restore_manifest(
        &self,
        key: &RepoKey,
        digest: String,
        body: Bytes,
        media: &'static str,
    ) -> Result<(), EcrStateError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        let repo = repos
            .get_mut(key)
            .ok_or_else(|| std::io::Error::other("ECR manifest repository missing"))?;
        let value: Value = serde_json::from_slice(&body)?;
        if !valid_manifest(&value, media, &repo.blobs) {
            return Err(std::io::Error::other("ECR manifest references invalid blob").into());
        }
        repo.manifests.insert(digest, (body, media));
        Ok(())
    }

    pub(super) fn restore_tag(
        &self,
        key: &RepoKey,
        tag: String,
        digest: String,
    ) -> Result<(), EcrStateError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        let repo = repos
            .get_mut(key)
            .ok_or_else(|| std::io::Error::other("ECR tag repository missing"))?;
        if !repo.manifests.contains_key(&digest) {
            return Err(std::io::Error::other("ECR tag references missing manifest").into());
        }
        repo.tags.insert(tag, digest);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn provision_repository(
        &self,
        account: &str,
        region: &str,
        name: &str,
        immutable_tags: bool,
    ) -> bool {
        self.provision_repository_with_metadata(account, region, name, immutable_tags, None)
            .unwrap_or(false)
    }
    pub(crate) fn provision_repository_with_metadata(
        &self,
        account: &str,
        region: &str,
        name: &str,
        immutable_tags: bool,
        metadata: Option<&[u8]>,
    ) -> Result<bool, EcrStateError> {
        if !valid_repo(name) {
            return Ok(false);
        }
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        if repos.contains_key(&key) {
            return Ok(false);
        }
        if let Some(persistence) = &self.persistence {
            persistence.create_repository(
                &key,
                metadata
                    .ok_or_else(|| std::io::Error::other("ECR repository metadata required"))?,
            )?;
        }
        repos.insert(
            key,
            Repository {
                immutable_tags,
                ..Repository::default()
            },
        );
        Ok(true)
    }
    pub(crate) fn delete_repository(
        &self,
        account: &str,
        region: &str,
        name: &str,
        force: bool,
    ) -> Result<(), DeleteRepositoryError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| DeleteRepositoryError::Unavailable)?;
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        let repo = repos.get(&key).ok_or(DeleteRepositoryError::Missing)?;
        if !force && !repo.manifests.is_empty() {
            return Err(DeleteRepositoryError::NotEmpty);
        }
        if let Some(persistence) = &self.persistence {
            persistence
                .delete_repository(&key)
                .map_err(|_| DeleteRepositoryError::Unavailable)?;
        }
        repos.remove(&key);
        Ok(())
    }

    pub(super) fn save_repository_metadata(
        &self,
        account: &str,
        region: &str,
        name: &str,
        metadata: &[u8],
    ) -> Result<(), EcrStateError> {
        let repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry state unavailable"))?;
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        if !repos.contains_key(&key) {
            return Err(std::io::Error::other("ECR repository missing").into());
        }
        if let Some(persistence) = &self.persistence {
            persistence.update_repository(&key, metadata)?;
        }
        Ok(())
    }
    pub(crate) fn image_ids(&self, account: &str, region: &str, name: &str) -> Option<Vec<Value>> {
        let repos = self.repos.lock().ok()?;
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        let repo = repos.get(&key)?;
        let mut ids = Vec::new();
        for digest in repo.manifests.keys() {
            let tags = repo
                .tags
                .iter()
                .filter(|(_, tagged)| *tagged == digest)
                .map(|(tag, _)| tag);
            let mut tagged = false;
            for tag in tags {
                ids.push(json!({"imageDigest": digest, "imageTag": tag}));
                tagged = true;
            }
            if !tagged {
                ids.push(json!({"imageDigest": digest}));
            }
        }
        Some(ids)
    }
    pub(crate) fn image_blobs(
        &self,
        account: &str,
        region: &str,
        name: &str,
        reference: &str,
    ) -> Option<(Bytes, Vec<(Bytes, bool)>)> {
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        // Resolve under the lock, then decrypt and verify outside it.
        let (config_entry, layer_entries) = {
            let repos = self.repos.lock().ok()?;
            let repo = repos.get(&key)?;
            let digest = if reference.starts_with("sha256:") {
                reference
            } else {
                repo.tags.get(reference)?
            };
            let (manifest, _) = repo.manifests.get(digest)?;
            let value: Value = serde_json::from_slice(manifest).ok()?;
            if !execution_blob_budget(&value) {
                return None;
            }
            if !matches!(
                value["config"]["mediaType"].as_str()?,
                OCI_IMAGE_CONFIG | DOCKER_IMAGE_CONFIG
            ) {
                return None;
            }
            let entry = |entry: &Value| -> Option<(String, Blob)> {
                let digest = entry["digest"].as_str()?;
                let blob = *repo.blobs.get(digest)?;
                (blob.size == entry["size"].as_u64()?).then(|| (digest.to_owned(), blob))
            };
            let config = entry(&value["config"])?;
            let layers = value["layers"]
                .as_array()?
                .iter()
                .map(|layer| {
                    let compressed = match layer["mediaType"].as_str()? {
                        "application/vnd.oci.image.layer.v1.tar" => false,
                        "application/vnd.oci.image.layer.v1.tar+gzip"
                        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => true,
                        _ => return None,
                    };
                    Some((entry(layer)?, compressed))
                })
                .collect::<Option<Vec<_>>>()?;
            (config, layers)
        };
        let read = |(digest, blob): (String, Blob)| -> Option<Bytes> {
            self.open_blob(&key, &digest, blob)
                .and_then(BlobSource::read_all)
                .ok()
                .map(Bytes::from)
        };
        let config = read(config_entry)?;
        let layers = layer_entries
            .into_iter()
            .map(|(entry, compressed)| Some((read(entry)?, compressed)))
            .collect::<Option<Vec<_>>>()?;
        Some((config, layers))
    }
    /// Resolve a tag or digest to its manifest, image configuration and layer descriptors.
    pub(crate) fn resolve_image(
        &self,
        key: &RepoKey,
        reference: &EcrImageReference,
    ) -> Result<EcrImage, EcrImageError> {
        let corrupt = || EcrImageError::Unavailable;
        let (manifest_digest, config, layers) = {
            let repos = self.repos.lock().map_err(|_| EcrImageError::Unavailable)?;
            let repo = repos.get(key).ok_or(EcrImageError::RepositoryNotFound)?;
            let digest = match reference {
                EcrImageReference::Tag(tag) => repo.tags.get(tag),
                EcrImageReference::Digest(digest) => Some(digest),
            }
            .ok_or(EcrImageError::ImageNotFound)?;
            let (manifest, _) = repo
                .manifests
                .get(digest)
                .ok_or(EcrImageError::ImageNotFound)?;
            let value: Value = serde_json::from_slice(manifest).map_err(|_| corrupt())?;
            let config_type = value["config"]["mediaType"].as_str().unwrap_or_default();
            if !matches!(config_type, OCI_IMAGE_CONFIG | DOCKER_IMAGE_CONFIG) {
                return Err(EcrImageError::UnsupportedManifest(config_type.to_owned()));
            }
            let descriptor = |entry: &Value| -> Result<(String, Blob), EcrImageError> {
                let digest = entry["digest"].as_str().ok_or_else(corrupt)?;
                let blob = *repo.blobs.get(digest).ok_or_else(corrupt)?;
                (Some(blob.size) == entry["size"].as_u64())
                    .then(|| (digest.to_owned(), blob))
                    .ok_or_else(corrupt)
            };
            let config = descriptor(&value["config"])?;
            if config.1.size > MAX_IMAGE_CONFIG_BYTES {
                return Err(EcrImageError::UnsupportedManifest(
                    "image configuration exceeds 8 MiB".into(),
                ));
            }
            let layers = value["layers"]
                .as_array()
                .ok_or_else(corrupt)?
                .iter()
                .map(|layer| {
                    let (digest, blob) = descriptor(layer)?;
                    Ok(EcrImageLayer {
                        digest,
                        media_type: layer["mediaType"].as_str().ok_or_else(corrupt)?.to_owned(),
                        size: blob.size,
                    })
                })
                .collect::<Result<Vec<_>, EcrImageError>>()?;
            (digest.clone(), config, layers)
        };
        let (config_digest, config_blob) = config;
        let config = self
            .open_blob(key, &config_digest, config_blob)
            .and_then(BlobSource::read_all)
            .map_err(|_| corrupt())?;
        Ok(EcrImage {
            manifest_digest,
            config: Bytes::from(config),
            layers,
        })
    }

    /// Sequential reader over one committed blob, outside the registry lock.
    pub(crate) fn blob_reader(
        &self,
        key: &RepoKey,
        digest: &str,
    ) -> Result<Box<dyn std::io::Read + Send>, EcrImageError> {
        let blob = {
            let repos = self.repos.lock().map_err(|_| EcrImageError::Unavailable)?;
            repos
                .get(key)
                .ok_or(EcrImageError::RepositoryNotFound)?
                .blobs
                .get(digest)
                .copied()
                .ok_or(EcrImageError::ImageNotFound)?
        };
        match self
            .open_blob(key, digest, blob)
            .map_err(|_| EcrImageError::Unavailable)?
        {
            BlobSource::Legacy(bytes) => Ok(Box::new(std::io::Cursor::new(bytes))),
            BlobSource::File(reader) => Ok(Box::new(BlobRead {
                reader,
                chunk: Zeroizing::new(Vec::new()),
                offset: 0,
            })),
        }
    }

    fn upload(&self, key: &RepoKey, id: &str) -> Result<Arc<Mutex<Option<Spool>>>, BlobFailure> {
        let repos = self.repos.lock().map_err(|_| BlobFailure::Unavailable)?;
        let repo = repos.get(key).ok_or(BlobFailure::RepositoryUnknown)?;
        repo.uploads
            .get(id)
            .cloned()
            .ok_or(BlobFailure::UploadUnknown)
    }

    fn forget_upload(&self, key: &RepoKey, id: &str) {
        if let Ok(mut repos) = self.repos.lock() {
            if let Some(repo) = repos.get_mut(key) {
                repo.uploads.remove(id);
            }
        }
    }

    fn append_upload(&self, request: &ServiceRequest, key: &RepoKey, id: &str) -> Response {
        if !request.uri.query().is_none_or(str::is_empty) {
            return error(
                StatusCode::BAD_REQUEST,
                "UNSUPPORTED",
                "Upload query is unsupported",
            );
        }
        let upload = match self.upload(key, id) {
            Ok(upload) => upload,
            Err(failure) => return failure.into_response(),
        };
        let Ok(mut spool) = upload.lock() else {
            return unavailable();
        };
        let Some(active) = spool.as_mut() else {
            return upload_unknown();
        };
        if let Err(failure) = active.append(&request.body) {
            // A partially written chunk cannot be resumed; the session ends here.
            *spool = None;
            drop(spool);
            self.forget_upload(key, id);
            return append_failure(&failure);
        }
        let mut result = response(
            StatusCode::ACCEPTED,
            Bytes::new(),
            None,
            Some(&format!("/v2/{}/blobs/uploads/{id}", key.name)),
            Some(id),
        );
        if let Some(last) = active.size().checked_sub(1) {
            if let Ok(range) = format!("0-{last}").parse() {
                result.headers_mut().insert(http::header::RANGE, range);
            }
        }
        result
    }

    fn complete_upload(&self, request: &ServiceRequest, key: &RepoKey, id: &str) -> Response {
        let Some(digest) = request
            .uri
            .query()
            .and_then(|query| query.strip_prefix("digest="))
        else {
            return error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "digest is required",
            );
        };
        if !valid_digest(digest) {
            return error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Only sha256 digest is supported",
            );
        }
        let upload = match self.upload(key, id) {
            Ok(upload) => upload,
            Err(failure) => return failure.into_response(),
        };
        let Ok(mut session) = upload.lock() else {
            return unavailable();
        };
        let Some(spool) = session.as_mut() else {
            return upload_unknown();
        };
        let Ok(store) = self.blob_store() else {
            return unavailable();
        };
        let Ok(checkpoint) = spool.checkpoint() else {
            return unavailable();
        };
        // Every failure restores the checkpoint so the client can retry the completion.
        let failure = match spool.seal(&request.body, digest) {
            Ok(()) => self
                .commit_blob(&store, spool, key, digest)
                .err()
                .map(BlobFailure::into_response),
            Err(SealError::TooLarge) => Some(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "BLOB_UPLOAD_INVALID",
                "Blob size limit exceeded",
            )),
            Err(SealError::DigestMismatch) => Some(error(
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Blob digest mismatch",
            )),
            Err(SealError::Io(failure)) => {
                tracing::warn!(error = %failure, "ECR blob upload could not be sealed");
                Some(unavailable())
            }
        };
        if let Some(response) = failure {
            if spool.rollback(checkpoint).is_err() {
                *session = None;
                drop(session);
                self.forget_upload(key, id);
            }
            return response;
        }
        *session = None;
        drop(session);
        self.forget_upload(key, id);
        response(
            StatusCode::CREATED,
            Bytes::new(),
            Some(digest),
            Some(&format!("/v2/{}/blobs/{digest}", key.name)),
            None,
        )
    }

    /// Publish and index a sealed spool; on error nothing is committed.
    fn commit_blob(
        &self,
        store: &BlobStore,
        spool: &Spool,
        key: &RepoKey,
        digest: &str,
    ) -> Result<(), BlobFailure> {
        let mut repos = self.repos.lock().map_err(|_| BlobFailure::Unavailable)?;
        let repo = repos.get_mut(key).ok_or(BlobFailure::RepositoryUnknown)?;
        // Same digest means the same verified content: keep the committed file.
        if repo.blobs.contains_key(digest) {
            return Ok(());
        }
        store.publish(spool).map_err(|_| BlobFailure::Unavailable)?;
        if let Some(persistence) = &self.persistence {
            if persistence
                .save_blob_index(key, digest, spool.size(), spool.id())
                .is_err()
            {
                store.remove(key, spool.id());
                return Err(BlobFailure::PersistenceUnavailable);
            }
        }
        repo.blobs.insert(
            digest.into(),
            Blob {
                size: spool.size(),
                storage: BlobStorage::File(spool.id()),
            },
        );
        Ok(())
    }

    fn get_blob(&self, key: &RepoKey, digest: &str) -> Response {
        if !valid_digest(digest) {
            return error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "Invalid digest");
        }
        let blob = {
            let Ok(repos) = self.repos.lock() else {
                return unavailable();
            };
            let Some(repo) = repos.get(key) else {
                return error(
                    StatusCode::NOT_FOUND,
                    "NAME_UNKNOWN",
                    "Repository not found",
                );
            };
            let Some(blob) = repo.blobs.get(digest) else {
                return error(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "Blob not found");
            };
            *blob
        };
        let body = match self.open_blob(key, digest, blob) {
            Ok(BlobSource::Legacy(bytes)) => Body::from(bytes),
            Ok(BlobSource::File(mut reader)) => {
                // Authenticate the first chunk before committing to a success status.
                let Ok(Some(first)) = reader.next_chunk() else {
                    return blob_unavailable();
                };
                stream_chunks(Bytes::copy_from_slice(&first), reader)
            }
            Err(_) => return blob_unavailable(),
        };
        let mut result = response(StatusCode::OK, Bytes::new(), Some(digest), None, None);
        *result.body_mut() = body;
        result
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, blob.size.into());
        result
    }

    pub(super) fn process(&self, request: &ServiceRequest) -> Response {
        if request.uri.path() == "/v2/" && request.method == Method::GET {
            return response(StatusCode::OK, Bytes::new(), None, None, None);
        }
        let (name, action) = match route(request.uri.path()) {
            Ok(route) => route,
            Err(error) => return error.into_response(),
        };
        let key = RepoKey::new(request, name);
        // Blob content is written and read outside the registry lock.
        match (&action, &request.method) {
            (Action::Upload(id), &Method::PATCH) => return self.append_upload(request, &key, id),
            (Action::Upload(id), &Method::PUT) => return self.complete_upload(request, &key, id),
            (Action::Blob(digest), &Method::GET) => return self.get_blob(&key, digest),
            _ => {}
        }
        let Ok(mut repos) = self.repos.lock() else {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "Registry state unavailable",
            );
        };
        let Some(repo) = repos.get_mut(&key) else {
            return error(
                StatusCode::NOT_FOUND,
                "NAME_UNKNOWN",
                "Repository not found",
            );
        };
        match action {
            Action::Upload("") if request.method == Method::POST => {
                if repo.uploads.len() >= MAX_UPLOADS {
                    return error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "TOOMANYREQUESTS",
                        "Too many uploads",
                    );
                }
                let spool = match self.blob_store().and_then(|store| store.begin(&key)) {
                    Ok(spool) => spool,
                    Err(_) => return unavailable(),
                };
                let id = Uuid::new_v4().to_string();
                repo.uploads
                    .insert(id.clone(), Arc::new(Mutex::new(Some(spool))));
                let location = format!("/v2/{name}/blobs/uploads/{id}");
                response(
                    StatusCode::ACCEPTED,
                    Bytes::new(),
                    None,
                    Some(&location),
                    Some(&id),
                )
            }
            Action::Upload(id) if request.method == Method::DELETE => {
                if repo.uploads.remove(id).is_none() {
                    return error(
                        StatusCode::NOT_FOUND,
                        "BLOB_UPLOAD_UNKNOWN",
                        "Upload not found",
                    );
                }
                response(StatusCode::NO_CONTENT, Bytes::new(), None, None, None)
            }
            Action::Blob(digest) if request.method == Method::HEAD => {
                if !valid_digest(digest) {
                    return error(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "Invalid digest");
                }
                let Some(blob) = repo.blobs.get(digest) else {
                    return error(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "Blob not found");
                };
                let mut result = response(StatusCode::OK, Bytes::new(), Some(digest), None, None);
                result
                    .headers_mut()
                    .insert(http::header::CONTENT_LENGTH, blob.size.into());
                result
            }
            Action::Manifest(reference) if request.method == Method::PUT => {
                if !valid_reference(reference) {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "TAG_INVALID",
                        "Invalid manifest reference",
                    );
                }
                if request.body.len() > MAX_MANIFEST {
                    return error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "MANIFEST_INVALID",
                        "Manifest size limit exceeded",
                    );
                }
                let media_type = request
                    .headers
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let media_type = match media_type {
                    OCI_MANIFEST => OCI_MANIFEST,
                    DOCKER_MANIFEST => DOCKER_MANIFEST,
                    _ => {
                        return error(
                            StatusCode::BAD_REQUEST,
                            "MANIFEST_INVALID",
                            "Unsupported manifest media type",
                        )
                    }
                };
                let digest = sha256(&request.body);
                if reference.starts_with("sha256:") && reference != digest {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "DIGEST_INVALID",
                        "Manifest digest mismatch",
                    );
                }
                let Ok(manifest) = serde_json::from_slice::<Value>(&request.body) else {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_INVALID",
                        "Manifest JSON is invalid",
                    );
                };
                if !valid_manifest(&manifest, media_type, &repo.blobs) {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_BLOB_UNKNOWN",
                        "Manifest references missing or invalid blobs",
                    );
                }
                if !reference.starts_with("sha256:")
                    && repo.immutable_tags
                    && repo.tags.contains_key(reference)
                {
                    return error(
                        StatusCode::CONFLICT,
                        "TAG_INVALID",
                        "Repository tag is immutable",
                    );
                }
                if let Some(persistence) = &self.persistence {
                    let tag = (!reference.starts_with("sha256:")).then_some(reference);
                    if persistence
                        .save_manifest(&key, &digest, &request.body, tag)
                        .is_err()
                    {
                        return error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "UNKNOWN",
                            "Registry persistence unavailable",
                        );
                    }
                }
                repo.manifests
                    .insert(digest.clone(), (request.body.clone(), media_type));
                if !reference.starts_with("sha256:") {
                    repo.tags.insert(reference.into(), digest.clone());
                }
                let location = format!("/v2/{name}/manifests/{digest}");
                response(
                    StatusCode::CREATED,
                    Bytes::new(),
                    Some(&digest),
                    Some(&location),
                    None,
                )
            }
            Action::Manifest(reference)
                if request.method == Method::GET || request.method == Method::HEAD =>
            {
                let digest = if reference.starts_with("sha256:") {
                    reference
                } else {
                    repo.tags.get(reference).map(String::as_str).unwrap_or("")
                };
                let Some((body, media_type)) = repo.manifests.get(digest) else {
                    return error(
                        StatusCode::NOT_FOUND,
                        "MANIFEST_UNKNOWN",
                        "Manifest not found",
                    );
                };
                let mut result = response(
                    StatusCode::OK,
                    if request.method == Method::HEAD {
                        Bytes::new()
                    } else {
                        body.clone()
                    },
                    Some(digest),
                    None,
                    None,
                );
                result.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    (*media_type).parse().expect("static media type"),
                );
                if request.method == Method::HEAD {
                    result.headers_mut().insert(
                        http::header::CONTENT_LENGTH,
                        body.len()
                            .to_string()
                            .parse()
                            .expect("valid content length"),
                    );
                }
                result
            }
            _ => error(
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "Registry operation is unsupported",
            ),
        }
    }
}
pub(crate) enum DeleteRepositoryError {
    Missing,
    NotEmpty,
    Unavailable,
}

pub(super) enum RegistryError {
    Denied,
    UnsupportedPath,
    InvalidName,
    UnsupportedOperation,
    UnsupportedCancellation,
}

impl RegistryError {
    pub(super) fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Denied => (
                StatusCode::FORBIDDEN,
                "DENIED",
                "requested access to the resource is denied",
            ),
            Self::UnsupportedPath => (
                StatusCode::NOT_FOUND,
                "UNSUPPORTED",
                "Unsupported registry path",
            ),
            Self::InvalidName => (
                StatusCode::BAD_REQUEST,
                "NAME_INVALID",
                "Invalid repository name",
            ),
            Self::UnsupportedOperation => (
                StatusCode::METHOD_NOT_ALLOWED,
                "UNSUPPORTED",
                "Registry operation is unsupported",
            ),
            Self::UnsupportedCancellation => (
                StatusCode::NOT_IMPLEMENTED,
                "UNSUPPORTED",
                "upload cancellation is not implemented with strict IAM",
            ),
        };
        error(status, code, message)
    }
}

fn route(path: &str) -> Result<(&str, Action<'_>), RegistryError> {
    let Some(path) = path.strip_prefix("/v2/") else {
        return Err(RegistryError::UnsupportedPath);
    };
    let (name, action) = if let Some((name, rest)) = path.split_once("/blobs/uploads/") {
        (name, Action::Upload(rest))
    } else if let Some((name, digest)) = path.split_once("/blobs/") {
        (name, Action::Blob(digest))
    } else if let Some((name, reference)) = path.split_once("/manifests/") {
        (name, Action::Manifest(reference))
    } else {
        return Err(RegistryError::UnsupportedPath);
    };
    if !valid_repo(name) {
        return Err(RegistryError::InvalidName);
    }
    Ok((name, action))
}

enum Action<'a> {
    Upload(&'a str),
    Blob(&'a str),
    Manifest(&'a str),
}

pub(super) struct RegistryPermission<'a> {
    pub repository: &'a str,
    pub actions: &'static [&'static str],
}

pub(super) fn authorization(
    request: &ServiceRequest,
) -> Result<Option<RegistryPermission<'_>>, RegistryError> {
    if request.uri.path() == "/v2/" && request.method == Method::GET {
        return Ok(None);
    }
    let (repository, action) = route(request.uri.path())?;
    let actions: &'static [&'static str] = match (action, &request.method) {
        (Action::Upload(""), &Method::POST) => &["InitiateLayerUpload"],
        (Action::Upload(_), &Method::PATCH) => &["UploadLayerPart"],
        (Action::Upload(_), &Method::PUT) if request.body.is_empty() => &["CompleteLayerUpload"],
        (Action::Upload(_), &Method::PUT) => &["UploadLayerPart", "CompleteLayerUpload"],
        (Action::Upload(_), &Method::DELETE) => {
            return Err(RegistryError::UnsupportedCancellation);
        }
        (Action::Blob(_), &Method::HEAD) => &["BatchCheckLayerAvailability"],
        (Action::Blob(_), &Method::GET) => &["GetDownloadUrlForLayer"],
        (Action::Manifest(_), &Method::GET | &Method::HEAD) => &["BatchGetImage"],
        (Action::Manifest(_), &Method::PUT) => &["PutImage"],
        _ => {
            return Err(RegistryError::UnsupportedOperation);
        }
    };
    Ok(Some(RegistryPermission {
        repository,
        actions,
    }))
}

fn valid_repo(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('/')
        && !name.ends_with('/')
        && name.split('/').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                })
        })
}
pub(super) fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
pub(super) fn valid_reference(value: &str) -> bool {
    valid_digest(value)
        || (!value.is_empty()
            && value.len() <= 128
            && !value.contains('/')
            && !value.contains(':')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
}
pub(super) fn sha256(body: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(body))
}
// Execution admission is narrower than public Registry storage.
fn execution_blob_budget(manifest: &Value) -> bool {
    let Some(layers) = manifest["layers"]
        .as_array()
        .filter(|layers| layers.len() <= 32)
    else {
        return false;
    };
    std::iter::once(&manifest["config"])
        .chain(layers.iter())
        .try_fold(0u64, |total, entry| {
            total.checked_add(entry["size"].as_u64()?)
        })
        .is_some_and(|total| total <= 256 * 1024 * 1024)
}

fn unavailable() -> Response {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "UNKNOWN",
        "Registry state unavailable",
    )
}
fn blob_unavailable() -> Response {
    error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "UNKNOWN",
        "Registry blob unavailable",
    )
}
fn upload_unknown() -> Response {
    error(
        StatusCode::NOT_FOUND,
        "BLOB_UPLOAD_UNKNOWN",
        "Upload not found",
    )
}
/// Failures of the blob paths that run outside the registry lock.
enum BlobFailure {
    RepositoryUnknown,
    UploadUnknown,
    Unavailable,
    PersistenceUnavailable,
}
impl BlobFailure {
    fn into_response(self) -> Response {
        match self {
            Self::RepositoryUnknown => error(
                StatusCode::NOT_FOUND,
                "NAME_UNKNOWN",
                "Repository not found",
            ),
            Self::UploadUnknown => upload_unknown(),
            Self::Unavailable => unavailable(),
            Self::PersistenceUnavailable => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "Registry persistence unavailable",
            ),
        }
    }
}
fn append_failure(failure: &std::io::Error) -> Response {
    if failure.kind() == std::io::ErrorKind::FileTooLarge {
        error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "BLOB_UPLOAD_INVALID",
            "Blob size limit exceeded",
        )
    } else {
        unavailable()
    }
}
/// Decrypt the remaining chunks on a blocking worker, bounded by the channel capacity.
fn stream_chunks(first: Bytes, mut reader: Box<BlobReader>) -> Body {
    let (sender, receiver) = tokio::sync::mpsc::channel(STREAM_CHUNKS_IN_FLIGHT);
    tokio::task::spawn_blocking(move || loop {
        let next = match reader.next_chunk() {
            Ok(Some(chunk)) => Ok(Bytes::copy_from_slice(&chunk)),
            Ok(None) => return,
            Err(failure) => Err(failure),
        };
        let failed = next.is_err();
        if sender.blocking_send(next).is_err() || failed {
            return;
        }
    });
    let rest = futures_util::stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    });
    Body::from_stream(futures_util::StreamExt::chain(
        futures_util::stream::once(async move { Ok(first) }),
        rest,
    ))
}
fn valid_manifest(value: &Value, media_type: &str, blobs: &BTreeMap<String, Blob>) -> bool {
    if value.get("schemaVersion").and_then(Value::as_u64) != Some(2)
        || value.get("mediaType").and_then(Value::as_str) != Some(media_type)
    {
        return false;
    }
    let Some(config) = value.get("config") else {
        return false;
    };
    let Some(layers) = value.get("layers").and_then(Value::as_array) else {
        return false;
    };
    std::iter::once(config).chain(layers.iter()).all(|entry| {
        let Some(digest) = entry.get("digest").and_then(Value::as_str) else {
            return false;
        };
        let Some(size) = entry.get("size").and_then(Value::as_u64) else {
            return false;
        };
        valid_digest(digest) && blobs.get(digest).is_some_and(|blob| blob.size == size)
    })
}
fn response(
    status: StatusCode,
    body: Bytes,
    digest: Option<&str>,
    location: Option<&str>,
    upload_id: Option<&str>,
) -> Response {
    let mut builder = Response::builder()
        .status(status)
        .header("docker-distribution-api-version", "registry/2.0");
    if let Some(digest) = digest {
        builder = builder.header("docker-content-digest", digest);
    }
    if let Some(location) = location {
        builder = builder.header(http::header::LOCATION, location);
    }
    if let Some(id) = upload_id {
        builder = builder.header("docker-upload-uuid", id);
    }
    builder.body(Body::from(body)).expect("registry response")
}
pub(super) fn error(status: StatusCode, code: &str, message: &str) -> Response {
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("docker-distribution-api-version", "registry/2.0")
        .body(Body::from(
            json!({"errors":[{"code":code,"message":message}]}).to_string(),
        ))
        .expect("registry error")
}
#[async_trait]
impl NativeHandler for RegistryV2Handler {
    async fn handle(&self, request: ServiceRequest) -> Response {
        let handler = self.clone();
        match tokio::task::spawn_blocking(move || handler.process(&request)).await {
            Ok(response) => response,
            Err(_) => error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "Registry state unavailable",
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue};

    fn request(
        method: Method,
        path: &str,
        body: &[u8],
        account: &str,
        media_type: Option<&str>,
    ) -> ServiceRequest {
        let mut headers = HeaderMap::new();
        if let Some(media_type) = media_type {
            headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_str(media_type).unwrap(),
            );
        }
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers,
            body: Bytes::copy_from_slice(body),
            account_id: account.into(),
            region: "us-east-1".into(),
            request_id: "test".into(),
        }
    }
    async fn body(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec()
    }
    async fn push_blob(handler: &RegistryV2Handler, account: &str, content: &[u8]) -> String {
        let start = handler
            .handle(request(
                Method::POST,
                "/v2/team/app/blobs/uploads/",
                b"",
                account,
                None,
            ))
            .await;
        assert_eq!(start.status(), StatusCode::ACCEPTED);
        let location = start.headers()[http::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let digest = sha256(content);
        let finish = handler
            .handle(request(
                Method::PUT,
                &format!("{location}?digest={digest}"),
                content,
                account,
                None,
            ))
            .await;
        assert_eq!(finish.status(), StatusCode::CREATED);
        digest
    }
    #[test]
    fn execution_budget_rejects_layer_count_total_size_and_overflow_before_reads() {
        let entry = serde_json::json!({"size":1});
        let mut manifest = serde_json::json!({"config":{"size":1},"layers":vec![entry.clone();32]});
        assert!(execution_blob_budget(&manifest));
        manifest["layers"] = serde_json::json!(vec![entry; 33]);
        assert!(!execution_blob_budget(&manifest));
        manifest = serde_json::json!({"config":{"size":1},"layers":[{"size":256u64*1024*1024}]});
        assert!(!execution_blob_budget(&manifest));
        manifest["config"]["size"] = serde_json::json!(u64::MAX);
        assert!(!execution_blob_budget(&manifest));
        manifest["config"]["size"] = serde_json::Value::Null;
        assert!(!execution_blob_budget(&manifest));
    }

    #[tokio::test]
    async fn blob_digest_rejection_keeps_upload_and_scope() {
        let handler = RegistryV2Handler::new();
        assert!(handler.provision_repository("111111111111", "us-east-1", "team/app", false));
        assert!(!handler.provision_repository("111111111111", "us-east-1", "team/app", false));
        let start = handler
            .handle(request(
                Method::POST,
                "/v2/team/app/blobs/uploads/",
                b"",
                "111111111111",
                None,
            ))
            .await;
        let location = start.headers()[http::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let wrong = sha256(b"wrong");
        let rejected = handler
            .handle(request(
                Method::PUT,
                &format!("{location}?digest={wrong}"),
                b"right",
                "111111111111",
                None,
            ))
            .await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        let actual = sha256(b"right");
        let accepted = handler
            .handle(request(
                Method::PUT,
                &format!("{location}?digest={actual}"),
                b"right",
                "111111111111",
                None,
            ))
            .await;
        assert_eq!(accepted.status(), StatusCode::CREATED);
        let found = handler
            .handle(request(
                Method::GET,
                &format!("/v2/team/app/blobs/{actual}"),
                b"",
                "111111111111",
                None,
            ))
            .await;
        assert_eq!(body(found).await, b"right");
        let other = handler
            .handle(request(
                Method::GET,
                &format!("/v2/team/app/blobs/{actual}"),
                b"",
                "222222222222",
                None,
            ))
            .await;
        assert_eq!(other.status(), StatusCode::NOT_FOUND);
        let missing = handler
            .handle(request(
                Method::POST,
                "/v2/nope/blobs/uploads/",
                b"",
                "111111111111",
                None,
            ))
            .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
    #[tokio::test]
    async fn manifest_requires_blobs_and_immutable_tag_preserves_original() {
        let handler = RegistryV2Handler::new();
        let account = "111111111111";
        assert!(handler.provision_repository(account, "us-east-1", "team/app", true));
        let config = b"{}";
        let layer = b"layer data";
        let config_digest = sha256(config);
        let layer_digest = sha256(layer);
        let manifest = json!({"schemaVersion":2,"mediaType":OCI_MANIFEST,
            "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":config_digest,"size":config.len()},
            "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":layer_digest,"size":layer.len()}]}).to_string();
        let path = "/v2/team/app/manifests/latest";
        let rejected = handler
            .handle(request(
                Method::PUT,
                path,
                manifest.as_bytes(),
                account,
                Some(OCI_MANIFEST),
            ))
            .await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        let unknown = handler
            .handle(request(Method::GET, path, b"", account, None))
            .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        push_blob(&handler, account, config).await;
        push_blob(&handler, account, layer).await;
        let accepted = handler
            .handle(request(
                Method::PUT,
                path,
                manifest.as_bytes(),
                account,
                Some(OCI_MANIFEST),
            ))
            .await;
        assert_eq!(accepted.status(), StatusCode::CREATED);
        assert_eq!(
            accepted.headers()["docker-content-digest"],
            sha256(manifest.as_bytes())
        );
        let overwrite = handler
            .handle(request(
                Method::PUT,
                path,
                manifest.as_bytes(),
                account,
                Some(OCI_MANIFEST),
            ))
            .await;
        assert_eq!(overwrite.status(), StatusCode::CONFLICT);
        let fetched = handler
            .handle(request(Method::GET, path, b"", account, None))
            .await;
        assert_eq!(body(fetched).await, manifest.as_bytes());
        let head = handler
            .handle(request(Method::HEAD, path, b"", account, None))
            .await;
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers()[http::header::CONTENT_LENGTH],
            manifest.len().to_string()
        );
    }
}
