//! OCI Distribution storage behind ECR's authenticated Registry v2 entrypoint.
//!
//! The control plane shares this repository state. Only EcrHandler may pass external
//! requests here after validating a scoped, unexpired Basic token.
use crate::blob_store::{BlobReader, BlobStore, Checkpoint, FileId, SealError, Spool, CHUNK};
use crate::persistence::{EcrStateError, Persistence};
use crate::{ImageId, BATCH_CHECK_LAYER_AVAILABILITY};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use http::{Method, StatusCode};
use locallycloud_core::handler::{NativeHandler, ServiceRequest};
use locallycloud_core::integration::ecr::{
    EcrImage, EcrImageError, EcrImageLayer, EcrImageReference, ImagePlatform,
};
use locallycloud_core::integration::ecs::{
    execution_layer_compressed, DOCKER_IMAGE_CONFIG, MAX_EXECUTION_BLOB_BYTES,
    MAX_EXECUTION_LAYERS, MAX_IMAGE_CONFIG_BYTES, OCI_IMAGE_CONFIG,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub(super) const MAX_MANIFEST: usize = 4 * 1024 * 1024;
const MAX_UPLOADS: usize = 32;
/// Streamed blob responses keep at most this many decrypted chunks in flight.
const STREAM_CHUNKS_IN_FLIGHT: usize = 2;
pub(super) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";

pub(super) const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const DOCKER_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
const ATTESTATION_KIND: &str = "attestation-manifest";
const REFERENCE_TYPE_ANNOTATION: &str = "vnd.docker.reference.type";

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestMedia {
    OciImage,
    DockerImage,
    OciIndex,
    DockerList,
}

impl ManifestMedia {
    fn parse(value: &str) -> Option<Self> {
        match value {
            OCI_MANIFEST => Some(Self::OciImage),
            DOCKER_MANIFEST => Some(Self::DockerImage),
            OCI_INDEX => Some(Self::OciIndex),
            DOCKER_LIST => Some(Self::DockerList),
            _ => None,
        }
    }

    fn media_type(self) -> &'static str {
        match self {
            Self::OciImage => OCI_MANIFEST,
            Self::DockerImage => DOCKER_MANIFEST,
            Self::OciIndex => OCI_INDEX,
            Self::DockerList => DOCKER_LIST,
        }
    }

    fn is_index(self) -> bool {
        matches!(self, Self::OciIndex | Self::DockerList)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IndexEntry {
    digest: String,
    size: u64,
    media_type: String,
    platform: Option<ImagePlatform>,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

impl IndexEntry {
    fn is_native_image(&self) -> bool {
        self.platform
            .as_ref()
            .is_some_and(ImagePlatform::is_native_linux)
            && self
                .annotations
                .get(REFERENCE_TYPE_ANNOTATION)
                .map(String::as_str)
                != Some(ATTESTATION_KIND)
    }

    fn matches(&self, manifest: &Manifest) -> bool {
        !manifest.media.is_index()
            && self.media_type == manifest.media.media_type()
            && usize::try_from(self.size).ok() == Some(manifest.body.len())
    }
}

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
    manifests: BTreeMap<String, Manifest>,
    tags: BTreeMap<String, String>,
    uploads: BTreeMap<String, UploadSlot>,
    immutable_tags: bool,
}

struct Manifest {
    body: Bytes,
    media: ManifestMedia,
    children: Vec<IndexEntry>,
    pushed_at: Option<f64>,
    layer_size: u64,
    artifact_media_type: Option<String>,
}

impl Manifest {
    fn new(
        body: Bytes,
        media: ManifestMedia,
        pushed_at: Option<f64>,
        value: &Value,
        blobs: &BTreeMap<String, Blob>,
    ) -> Option<Self> {
        if value["schemaVersion"].as_u64() != Some(2)
            || value["mediaType"].as_str() != Some(media.media_type())
        {
            return None;
        }
        let (children, layer_size) = if media.is_index() {
            let children: Vec<IndexEntry> =
                Vec::<IndexEntry>::deserialize(value.get("manifests")?).ok()?;
            if children.iter().any(|entry| !valid_digest(&entry.digest)) {
                return None;
            }
            (children, 0)
        } else {
            if !valid_manifest(value, blobs) {
                return None;
            }
            let size = value["layers"]
                .as_array()?
                .iter()
                .try_fold(0u64, |size, layer| {
                    size.checked_add(layer["size"].as_u64()?)
                })?;
            (Vec::new(), size)
        };
        let artifact_media_type = value["artifactType"]
            .as_str()
            .or_else(|| value["config"]["mediaType"].as_str())
            .map(str::to_owned);
        Some(Self {
            body,
            media,
            children,
            pushed_at,
            layer_size,
            artifact_media_type,
        })
    }

    fn children_exist(&self, repo: &Repository) -> bool {
        self.children.iter().all(|entry| {
            repo.manifests
                .get(&entry.digest)
                .is_some_and(|manifest| entry.matches(manifest))
        })
    }

    fn image_size(&self, repo: &Repository) -> u64 {
        self.children
            .iter()
            .filter_map(|entry| repo.manifests.get(&entry.digest))
            .map(|manifest| manifest.layer_size)
            .max()
            .unwrap_or(self.layer_size)
    }
}

impl Repository {
    fn execution_manifest(&self, digest: &str) -> Option<(&str, &Manifest)> {
        let (stored_digest, manifest) = self.manifests.get_key_value(digest)?;
        if !manifest.media.is_index() {
            return Some((stored_digest, manifest));
        }
        let entry = manifest
            .children
            .iter()
            .find(|entry| entry.is_native_image())?;
        let child = self.manifests.get(&entry.digest)?;
        entry
            .matches(child)
            .then_some((entry.digest.as_str(), child))
    }
}

pub(crate) struct ImageDetailsQuery<'a> {
    pub(crate) identifiers: &'a [ImageId<'a>],
    pub(crate) tagged: Option<bool>,
    pub(crate) active: bool,
    pub(crate) after: Option<&'a str>,
    pub(crate) limit: usize,
}
#[derive(Clone, Default)]
pub(crate) struct RegistryV2Handler {
    config: crate::EcrConfig,
    repos: Arc<Mutex<BTreeMap<RepoKey, Repository>>>,
    persistence: Option<Arc<Persistence>>,
    /// Durable stores come from persistence; registries without state create one lazily.
    blobs: Arc<Mutex<Option<Arc<BlobStore>>>>,
}
impl RegistryV2Handler {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    pub(super) fn with_persistence(
        persistence: Arc<Persistence>,
        config: crate::EcrConfig,
    ) -> Self {
        Self {
            blobs: Arc::new(Mutex::new(Some(persistence.blobs()))),
            persistence: Some(persistence),
            config,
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
        pushed_at: Option<f64>,
    ) -> Result<(), EcrStateError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        let repo = repos
            .get_mut(key)
            .ok_or_else(|| std::io::Error::other("ECR manifest repository missing"))?;
        let value: Value = serde_json::from_slice(&body)?;
        let media = value["mediaType"]
            .as_str()
            .and_then(ManifestMedia::parse)
            .ok_or_else(|| std::io::Error::other("ECR manifest media type is invalid"))?;
        let manifest = Manifest::new(body, media, pushed_at, &value, &repo.blobs)
            .ok_or_else(|| std::io::Error::other("ECR manifest metadata is invalid"))?;
        repo.manifests.insert(digest, manifest);
        Ok(())
    }

    pub(super) fn validate_restored_indexes(&self) -> Result<(), EcrStateError> {
        let repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry lock unavailable"))?;
        if repos.values().any(|repo| {
            repo.manifests
                .values()
                .any(|manifest| !manifest.children_exist(repo))
        }) {
            return Err(std::io::Error::other("ECR index references invalid manifest").into());
        }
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
    pub(crate) fn delete_images(
        &self,
        account: &str,
        region: &str,
        name: &str,
        identifiers: &[ImageId<'_>],
    ) -> Result<Option<Value>, EcrStateError> {
        let mut repos = self
            .repos
            .lock()
            .map_err(|_| std::io::Error::other("ECR registry state unavailable"))?;
        let key = RepoKey {
            account: account.into(),
            region: region.into(),
            name: name.into(),
        };
        let Some(repo) = repos.get_mut(&key) else {
            return Ok(None);
        };
        let mut removed_tags = BTreeSet::new();
        let mut removed_manifests = BTreeSet::new();
        let mut removals = Vec::new();
        let mut deleted = Vec::new();
        let mut failures = Vec::new();
        for identifier in identifiers {
            let digest = match identifier {
                ImageId::Digest(digest) => repo
                    .manifests
                    .contains_key(*digest)
                    .then(|| (*digest).to_owned()),
                ImageId::Tag(tag) | ImageId::TaggedDigest { tag, .. } => repo
                    .tags
                    .get(*tag)
                    .filter(|digest| {
                        !removed_tags.contains(*tag) && repo.manifests.contains_key(*digest)
                    })
                    .cloned(),
            }
            .filter(|digest| !removed_manifests.contains(digest));
            let Some(digest) = digest else {
                failures.push(json!({"imageId":identifier.value(),"failureCode":"ImageNotFound","failureReason":"Requested image not found"}));
                continue;
            };
            if let ImageId::TaggedDigest {
                digest: expected, ..
            } = identifier
            {
                if *expected != digest {
                    failures.push(json!({"imageId":identifier.value(),"failureCode":"ImageTagDoesNotMatchDigest","failureReason":"Image tag does not match digest"}));
                    continue;
                }
            }
            let tags = match identifier.tag() {
                Some(tag) => vec![tag.to_owned()],
                None => repo
                    .tags
                    .iter()
                    .filter(|(tag, target)| **target == digest && !removed_tags.contains(*tag))
                    .map(|(tag, _)| tag.clone())
                    .collect::<Vec<_>>(),
            };
            let remove_manifest = identifier.tag().is_none()
                || !repo.tags.iter().any(|(tag, target)| {
                    *target == digest && !removed_tags.contains(tag) && !tags.contains(tag)
                });
            if remove_manifest
                && repo.manifests.iter().any(|(index_digest, index)| {
                    !removed_manifests.contains(index_digest)
                        && index.children.iter().any(|entry| entry.digest == digest)
                })
            {
                failures.push(json!({"imageId":identifier.value(),
                    "failureCode":"ImageReferencedByManifestList",
                    "failureReason":"Image is referenced by a manifest list"}));
                continue;
            }
            removed_tags.extend(tags.iter().cloned());
            if remove_manifest {
                removed_manifests.insert(digest.clone());
            }
            let mut result = json!({"imageDigest":digest});
            if let Some(tag) = identifier.tag() {
                result["imageTag"] = json!(tag);
            }
            deleted.push(result);
            removals.push(ImageRemoval {
                digest,
                tags,
                remove_manifest,
            });
        }
        if !removals.is_empty() {
            if let Some(persistence) = &self.persistence {
                persistence.delete_images(&key, &removals)?;
            }
            for removal in removals {
                for tag in removal.tags {
                    repo.tags.remove(&tag);
                }
                if removal.remove_manifest {
                    repo.manifests.remove(&removal.digest);
                }
            }
        }
        Ok(Some(json!({"imageIds":deleted,"failures":failures})))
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

    pub(crate) fn image_details(
        &self,
        key: &RepoKey,
        query: ImageDetailsQuery<'_>,
    ) -> Result<Vec<Value>, EcrImageError> {
        let repos = self.repos.lock().map_err(|_| EcrImageError::Unavailable)?;
        let repo = repos.get(key).ok_or(EcrImageError::RepositoryNotFound)?;
        let mut selected = BTreeSet::new();
        for id in query.identifiers {
            let digest = match id {
                ImageId::Digest(digest) => Some(*digest),
                ImageId::Tag(tag) => repo.tags.get(*tag).map(String::as_str),
                ImageId::TaggedDigest { tag, digest } => repo
                    .tags
                    .get(*tag)
                    .filter(|actual| actual.as_str() == *digest)
                    .map(String::as_str),
            }
            .filter(|digest| repo.manifests.contains_key(*digest))
            .ok_or(EcrImageError::ImageNotFound)?;
            selected.insert(digest);
        }
        if !query.active {
            return Ok(Vec::new());
        }
        let mut tags = BTreeMap::<&str, Vec<&str>>::new();
        for (tag, digest) in &repo.tags {
            tags.entry(digest).or_default().push(tag);
        }
        Ok(repo.manifests
            .iter()
            .filter(|(digest, _)| {
                (selected.is_empty() || selected.contains(digest.as_str()))
                    && query.after.is_none_or(|after| digest.as_str() > after)
                    && query
                        .tagged
                        .is_none_or(|tagged| tagged == tags.contains_key(digest.as_str()))
            })
            .take(query.limit)
            .map(|(digest, manifest)| {
                let mut detail = json!({
                    "registryId": key.account, "repositoryName": key.name, "imageDigest": digest,
                    "imageTags": tags.get(digest.as_str()).map_or(&[][..], Vec::as_slice),
                    "imageSizeInBytes": manifest.image_size(repo), "imageManifestMediaType": manifest.media.media_type(),
                    "imageStatus": "ACTIVE",
                });
                if let Some(pushed_at) = manifest.pushed_at {
                    detail["imagePushedAt"] = json!(pushed_at);
                }
                if let Some(media_type) = &manifest.artifact_media_type {
                    detail["artifactMediaType"] = json!(media_type);
                }
                detail
            })
            .collect())
    }

    pub(super) fn layer_sizes(
        &self,
        key: &RepoKey,
        digests: &[&str],
    ) -> Result<Vec<Option<u64>>, EcrImageError> {
        let repos = self.repos.lock().map_err(|_| EcrImageError::Unavailable)?;
        let repo = repos.get(key).ok_or(EcrImageError::RepositoryNotFound)?;
        Ok(digests
            .iter()
            .map(|digest| repo.blobs.get(*digest).map(|blob| blob.size))
            .collect())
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
            let (_, manifest) = repo.execution_manifest(digest)?;
            let value: Value = serde_json::from_slice(&manifest.body).ok()?;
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
                    let compressed = execution_layer_compressed(layer["mediaType"].as_str()?)?;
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
            let original = repo
                .manifests
                .get(digest)
                .ok_or(EcrImageError::ImageNotFound)?;
            let (digest, manifest) = repo.execution_manifest(digest).ok_or_else(|| {
                EcrImageError::UnsupportedManifest(original.media.media_type().to_owned())
            })?;
            let value: Value = serde_json::from_slice(&manifest.body).map_err(|_| corrupt())?;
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
            (digest.to_owned(), config, layers)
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

    fn upload(&self, key: &RepoKey, id: &str) -> Result<UploadSlot, BlobFailure> {
        let mut repos = self.repos.lock().map_err(|_| BlobFailure::Unavailable)?;
        let repo = repos.get_mut(key).ok_or(BlobFailure::RepositoryUnknown)?;
        expire_uploads(repo, self.config.upload_idle_timeout());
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

    /// Receive a `PATCH`/`PUT` upload body as it arrives; nothing is buffered beyond one
    /// sealing batch. The session's spool is held by this request until it finishes, and
    /// any failure restores it to where the request started so the client can retry.
    pub(super) async fn receive_upload(&self, request: ServiceRequest, body: Body) -> Response {
        let (name, id) = match route(request.uri.path()) {
            Ok((name, Action::Upload(id))) if !id.is_empty() => (name, id.to_owned()),
            Ok(_) => return RegistryError::UnsupportedOperation.into_response(),
            Err(error) => return error.into_response(),
        };
        let step = match upload_step(&request) {
            Ok(step) => step,
            Err(failure) => return failure.into_response(),
        };
        // A completion authorized without UploadLayerPart must not carry layer data.
        let data_allowed = matches!(step, UploadStep::Append) || declares_body(&request);
        let key = RepoKey::new(&request, name);
        // Detached: if the connection drops and the request future with it, the task still
        // sees the body fail and rolls the session back instead of losing its spool.
        let handler = self.clone();
        tokio::spawn(async move {
            let claim = {
                let (handler, key, id) = (handler.clone(), key.clone(), id.clone());
                tokio::task::spawn_blocking(move || handler.claim_upload(&key, &id)).await
            };
            let (slot, spool, checkpoint) = match claim {
                Ok(Ok(claim)) => claim,
                Ok(Err(failure)) => return failure.into_response(),
                Err(_) => return unavailable(),
            };
            let (spool, received) = receive(
                spool,
                body,
                data_allowed,
                handler.config.upload_idle_timeout(),
            )
            .await;
            tokio::task::spawn_blocking(move || {
                let Some(spool) = spool else {
                    handler.forget_upload(&key, &id);
                    return unavailable();
                };
                handler.finish_upload(Finish {
                    key: &key,
                    id: &id,
                    slot: &slot,
                    spool,
                    checkpoint,
                    received,
                    step,
                })
            })
            .await
            .unwrap_or_else(|_| unavailable())
        })
        .await
        .unwrap_or_else(|_| unavailable())
    }

    /// Take the session's spool; a concurrent request on the same session finds it absent.
    fn claim_upload(&self, key: &RepoKey, id: &str) -> Result<Claim, BlobFailure> {
        let slot = self.upload(key, id)?;
        let mut session = slot.lock().map_err(|_| BlobFailure::Unavailable)?;
        let spool = session.spool.take().ok_or(BlobFailure::UploadUnknown)?;
        let checkpoint = match spool.checkpoint() {
            Ok(checkpoint) => checkpoint,
            Err(_) => {
                session.spool = Some(spool);
                return Err(BlobFailure::Unavailable);
            }
        };
        drop(session);
        Ok((slot, spool, checkpoint))
    }

    fn finish_upload(&self, finish: Finish<'_>) -> Response {
        let Finish {
            key,
            id,
            slot,
            mut spool,
            checkpoint,
            received,
            step,
        } = finish;
        let outcome = received.and_then(|()| match &step {
            UploadStep::Append => Ok(()),
            UploadStep::Complete(digest) => self.seal_and_commit(&mut spool, key, digest),
        });
        if let Err(failure) = outcome {
            if spool.rollback(checkpoint).is_ok() {
                release(slot, spool);
            } else {
                self.forget_upload(key, id);
            }
            return failure.into_response();
        }
        match step {
            UploadStep::Append => {
                let size = spool.size();
                release(slot, spool);
                let mut result = response(
                    StatusCode::ACCEPTED,
                    Bytes::new(),
                    None,
                    Some(&format!("/v2/{}/blobs/uploads/{id}", key.name)),
                    Some(id),
                );
                if let Some(last) = size.checked_sub(1) {
                    if let Ok(range) = format!("0-{last}").parse() {
                        result.headers_mut().insert(http::header::RANGE, range);
                    }
                }
                result
            }
            UploadStep::Complete(digest) => {
                drop(spool);
                self.forget_upload(key, id);
                response(
                    StatusCode::CREATED,
                    Bytes::new(),
                    Some(&digest),
                    Some(&format!("/v2/{}/blobs/{digest}", key.name)),
                    None,
                )
            }
        }
    }

    fn seal_and_commit(
        &self,
        spool: &mut Spool,
        key: &RepoKey,
        digest: &str,
    ) -> Result<(), UploadError> {
        let store = self
            .blob_store()
            .map_err(|_| UploadError::Blob(BlobFailure::Unavailable))?;
        match spool.seal(&[], digest) {
            Ok(()) => self
                .commit_blob(&store, spool, key, digest)
                .map_err(UploadError::Blob),
            Err(SealError::TooLarge) => Err(UploadError::TooLarge),
            Err(SealError::DigestMismatch) => Err(UploadError::DigestMismatch),
            Err(SealError::Io(failure)) => {
                tracing::warn!(error = %failure, "ECR blob upload could not be sealed");
                Err(UploadError::Blob(BlobFailure::Unavailable))
            }
        }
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
        // Upload bodies arrive through `receive_upload`, never buffered here.
        if let (Action::Blob(digest), &Method::GET) = (&action, &request.method) {
            return self.get_blob(&key, digest);
        }
        let Ok(mut repos) = self.repos.lock() else {
            return error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "UNKNOWN",
                "Registry state unavailable",
            );
        };
        if matches!(action, Action::Upload("")) && request.method == Method::POST {
            for repo in repos.values_mut() {
                expire_uploads(repo, self.config.upload_idle_timeout());
            }
        }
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
                    Err(error) => return append_failure(&error),
                };
                let id = Uuid::new_v4().to_string();
                repo.uploads.insert(
                    id.clone(),
                    Arc::new(Mutex::new(UploadSession {
                        spool: Some(spool),
                        touched: Instant::now(),
                    })),
                );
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
                let Some(media) = ManifestMedia::parse(media_type) else {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_INVALID",
                        "Unsupported manifest media type",
                    );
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
                let pushed_at = repo
                    .manifests
                    .get(&digest)
                    .and_then(|entry| entry.pushed_at)
                    .unwrap_or_else(crate::now_epoch);
                let Some(manifest) = Manifest::new(
                    request.body.clone(),
                    media,
                    Some(pushed_at),
                    &manifest,
                    &repo.blobs,
                )
                .filter(|manifest| manifest.children_exist(repo)) else {
                    return error(
                        StatusCode::BAD_REQUEST,
                        "MANIFEST_BLOB_UNKNOWN",
                        "Manifest references missing or invalid content",
                    );
                };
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
                        .save_manifest(&key, &digest, &request.body, tag, pushed_at)
                        .is_err()
                    {
                        return error(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "UNKNOWN",
                            "Registry persistence unavailable",
                        );
                    }
                }
                repo.manifests.insert(digest.clone(), manifest);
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
                let Some(Manifest { body, media, .. }) = repo.manifests.get(digest) else {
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
                    media.media_type().parse().expect("static media type"),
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
pub(crate) struct ImageRemoval {
    pub digest: String,
    pub tags: Vec<String>,
    pub remove_manifest: bool,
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

/// Registry requests whose body is layer content, received by `receive_upload`.
pub(crate) fn streams_upload(method: &Method, path: &str) -> bool {
    matches!(*method, Method::PATCH | Method::PUT)
        && matches!(route(path), Ok((_, Action::Upload(id))) if !id.is_empty())
}

/// Whether the request carries content: buffered bytes or a streamed body announced by
/// its framing headers.
fn declares_body(request: &ServiceRequest) -> bool {
    !request.body.is_empty()
        || request
            .headers
            .contains_key(http::header::TRANSFER_ENCODING)
        || request
            .headers
            .get(http::header::CONTENT_LENGTH)
            .is_some_and(|length| length.as_bytes() != b"0")
}

enum UploadStep {
    Append,
    /// Seal and commit under this validated digest.
    Complete(String),
}

/// Validate an upload's query before any of its body is read.
fn upload_step(request: &ServiceRequest) -> Result<UploadStep, UploadError> {
    match request.method {
        Method::PATCH if request.uri.query().is_none_or(str::is_empty) => Ok(UploadStep::Append),
        Method::PATCH => Err(UploadError::UnsupportedQuery),
        // Clients encode the digest as a query parameter (`sha256%3A...` from containerd).
        Method::PUT => match request.uri.query().and_then(|query| {
            form_urlencoded::parse(query.as_bytes())
                .find(|(name, _)| name == "digest")
                .map(|(_, digest)| digest.into_owned())
        }) {
            None => Err(UploadError::DigestRequired),
            Some(digest) if !valid_digest(&digest) => Err(UploadError::DigestUnsupported),
            Some(digest) => Ok(UploadStep::Complete(digest)),
        },
        _ => Err(UploadError::UnsupportedOperation),
    }
}

struct UploadSession {
    spool: Option<Spool>,
    touched: Instant,
}
type UploadSlot = Arc<Mutex<UploadSession>>;
type Claim = (UploadSlot, Spool, Checkpoint);

fn expire_uploads(repo: &mut Repository, idle_timeout: Duration) {
    repo.uploads.retain(|_, slot| {
        slot.lock().is_ok_and(|session| {
            session.spool.is_none() || session.touched.elapsed() < idle_timeout
        })
    });
}

struct Finish<'a> {
    key: &'a RepoKey,
    id: &'a str,
    slot: &'a UploadSlot,
    spool: Spool,
    checkpoint: Checkpoint,
    received: Result<(), UploadError>,
    step: UploadStep,
}

/// Return a spool to its session for the next request.
fn release(slot: &UploadSlot, spool: Spool) {
    if let Ok(mut session) = slot.lock() {
        session.spool = Some(spool);
        session.touched = Instant::now();
    }
}

/// Why an upload request failed.
enum UploadError {
    UnsupportedQuery,
    DigestRequired,
    DigestUnsupported,
    UnsupportedOperation,
    Interrupted,
    UndeclaredContent,
    Write(std::io::Error),
    TooLarge,
    DigestMismatch,
    Blob(BlobFailure),
}

impl UploadError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::UnsupportedQuery => (
                StatusCode::BAD_REQUEST,
                "UNSUPPORTED",
                "Upload query is unsupported",
            ),
            Self::DigestRequired => (
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "digest is required",
            ),
            Self::DigestUnsupported => (
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Only sha256 digest is supported",
            ),
            Self::UnsupportedOperation => {
                return RegistryError::UnsupportedOperation.into_response()
            }
            Self::Interrupted => (
                StatusCode::BAD_REQUEST,
                "BLOB_UPLOAD_INVALID",
                "Upload body was interrupted",
            ),
            Self::UndeclaredContent => (
                StatusCode::BAD_REQUEST,
                "BLOB_UPLOAD_INVALID",
                "Upload content requires a Content-Length or Transfer-Encoding header",
            ),
            Self::Write(failure) => return append_failure(&failure),
            Self::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "BLOB_UPLOAD_INVALID",
                "Blob size limit exceeded",
            ),
            Self::DigestMismatch => (
                StatusCode::BAD_REQUEST,
                "DIGEST_INVALID",
                "Blob digest mismatch",
            ),
            Self::Blob(failure) => return failure.into_response(),
        };
        error(status, code, message)
    }
}

/// Append the body to the spool in `CHUNK` batches on a blocking worker. Returns the spool
/// unless a worker failed, which drops it and its file.
async fn receive(
    mut spool: Spool,
    body: Body,
    data_allowed: bool,
    idle_timeout: Duration,
) -> (Option<Spool>, Result<(), UploadError>) {
    let mut frames = body.into_data_stream();
    let mut batch = Zeroizing::new(Vec::with_capacity(CHUNK));
    loop {
        let end = match tokio::time::timeout(idle_timeout, frames.next()).await {
            Err(_) => return (Some(spool), Err(UploadError::Interrupted)),
            Ok(Some(Ok(bytes))) if !data_allowed && !bytes.is_empty() => {
                return (Some(spool), Err(UploadError::UndeclaredContent));
            }
            Ok(Some(Ok(bytes))) => {
                batch.extend_from_slice(&bytes);
                false
            }
            Ok(Some(Err(_))) => return (Some(spool), Err(UploadError::Interrupted)),
            Ok(None) => true,
        };
        if batch.len() >= CHUNK || (end && !batch.is_empty()) {
            let data = std::mem::replace(&mut batch, Zeroizing::new(Vec::with_capacity(CHUNK)));
            match tokio::task::spawn_blocking(move || {
                let appended = spool.append(&data);
                (spool, appended)
            })
            .await
            {
                Ok((returned, Ok(()))) => spool = returned,
                Ok((returned, Err(failure))) => {
                    return (Some(returned), Err(UploadError::Write(failure)));
                }
                Err(_) => return (None, Err(UploadError::Blob(BlobFailure::Unavailable))),
            }
        }
        if end {
            return (Some(spool), Ok(()));
        }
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
        (Action::Upload(_), &Method::PUT) if !declares_body(request) => &["CompleteLayerUpload"],
        (Action::Upload(_), &Method::PUT) => &["UploadLayerPart", "CompleteLayerUpload"],
        (Action::Upload(_), &Method::DELETE) => {
            return Err(RegistryError::UnsupportedCancellation);
        }
        (Action::Blob(_), &Method::HEAD) => &[BATCH_CHECK_LAYER_AVAILABILITY],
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
        .filter(|layers| layers.len() <= MAX_EXECUTION_LAYERS)
    else {
        return false;
    };
    std::iter::once(&manifest["config"])
        .chain(layers.iter())
        .try_fold(0u64, |total, entry| {
            total.checked_add(entry["size"].as_u64()?)
        })
        .is_some_and(|total| total <= MAX_EXECUTION_BLOB_BYTES)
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
    if failure.kind() == std::io::ErrorKind::StorageFull {
        error(
            StatusCode::TOO_MANY_REQUESTS,
            "TOOMANYREQUESTS",
            "Local registry upload capacity exceeded",
        )
    } else if failure.kind() == std::io::ErrorKind::FileTooLarge {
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
fn valid_manifest(value: &Value, blobs: &BTreeMap<String, Blob>) -> bool {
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
        if streams_upload(&request.method, request.uri.path()) {
            let body = Body::from(request.body.clone());
            return self.receive_upload(request, body).await;
        }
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
    #[tokio::test]
    async fn configured_upload_deadline_returns_spool_after_stalled_stream() {
        let store = super::BlobStore::ephemeral().unwrap();
        let key = super::RepoKey {
            account: "111111111111".into(),
            region: "us-east-1".into(),
            name: "deadline".into(),
        };
        let spool = store.begin(&key).unwrap();
        let body = axum::body::Body::from_stream(futures_util::stream::pending::<
            Result<bytes::Bytes, std::io::Error>,
        >());
        let config = crate::EcrConfig {
            upload_idle_timeout_secs: 1,
        };
        let (spool, result) = super::receive(spool, body, true, config.upload_idle_timeout()).await;
        assert!(matches!(result, Err(super::UploadError::Interrupted)));
        assert!(spool.is_some());
    }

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
    async fn expired_idle_uploads_release_their_files_and_capacity() {
        let handler = RegistryV2Handler::new();
        let account = "111111111111";
        handler.provision_repository(account, "us-east-1", "team/app", false);
        let key = RepoKey {
            account: account.into(),
            region: "us-east-1".into(),
            name: "team/app".into(),
        };
        let mut paths = Vec::new();
        for _ in 0..MAX_UPLOADS {
            let response = handler
                .handle(request(
                    Method::POST,
                    "/v2/team/app/blobs/uploads/",
                    b"",
                    account,
                    None,
                ))
                .await;
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            paths.push(
                response.headers()[http::header::LOCATION]
                    .to_str()
                    .unwrap()
                    .to_owned(),
            );
        }
        assert_eq!(
            handler
                .handle(request(
                    Method::POST,
                    "/v2/team/app/blobs/uploads/",
                    b"",
                    account,
                    None
                ))
                .await
                .status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        {
            let repos = handler.repos.lock().unwrap();
            for slot in repos[&key].uploads.values() {
                slot.lock().unwrap().touched =
                    Instant::now() - crate::EcrConfig::default().upload_idle_timeout();
            }
        }
        let expired = handler
            .handle(request(Method::PATCH, &paths[0], b"data", account, None))
            .await;
        assert_eq!(expired.status(), StatusCode::NOT_FOUND);
        assert!(handler.repos.lock().unwrap()[&key].uploads.is_empty());
        let next = handler
            .handle(request(
                Method::POST,
                "/v2/team/app/blobs/uploads/",
                b"",
                account,
                None,
            ))
            .await;
        assert_eq!(next.status(), StatusCode::ACCEPTED);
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
    fn streamed(chunks: Vec<Result<&'static [u8], &'static str>>) -> Body {
        Body::from_stream(futures_util::stream::iter(chunks.into_iter().map(
            |chunk| chunk.map(Bytes::from_static).map_err(std::io::Error::other),
        )))
    }

    #[tokio::test]
    async fn interrupted_or_undeclared_upload_bodies_leave_the_session_retryable() {
        let handler = RegistryV2Handler::new();
        let account = "111111111111";
        assert!(handler.provision_repository(account, "us-east-1", "team/app", false));
        let start = handler
            .handle(request(
                Method::POST,
                "/v2/team/app/blobs/uploads/",
                b"",
                account,
                None,
            ))
            .await;
        let location = start.headers()[http::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let first = handler
            .receive_upload(
                request(Method::PATCH, &location, b"", account, None),
                streamed(vec![Ok(b"kept ")]),
            )
            .await;
        assert_eq!(first.status(), StatusCode::ACCEPTED);
        assert_eq!(first.headers()[http::header::RANGE], "0-4");
        // A client disconnect mid-body discards only that request's bytes.
        let interrupted = handler
            .receive_upload(
                request(Method::PATCH, &location, b"", account, None),
                streamed(vec![Ok(b"lost"), Err("connection reset")]),
            )
            .await;
        assert_eq!(interrupted.status(), StatusCode::BAD_REQUEST);
        // A completion without framing headers was authorized without UploadLayerPart.
        let digest = sha256(b"kept layer");
        let undeclared = handler
            .receive_upload(
                request(
                    Method::PUT,
                    &format!("{location}?digest={digest}"),
                    b"",
                    account,
                    None,
                ),
                streamed(vec![Ok(b"layer")]),
            )
            .await;
        assert_eq!(undeclared.status(), StatusCode::BAD_REQUEST);
        let mut declared = request(
            Method::PUT,
            &format!("{location}?digest={digest}"),
            b"",
            account,
            None,
        );
        declared.headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("5"),
        );
        let completed = handler
            .receive_upload(declared, streamed(vec![Ok(b"lay"), Ok(b"er")]))
            .await;
        assert_eq!(completed.status(), StatusCode::CREATED);
        let found = handler
            .handle(request(
                Method::GET,
                &format!("/v2/team/app/blobs/{digest}"),
                b"",
                account,
                None,
            ))
            .await;
        assert_eq!(body(found).await, b"kept layer");
    }

    #[tokio::test]
    async fn dropped_request_still_rolls_the_session_back() {
        let handler = RegistryV2Handler::new();
        let account = "111111111111";
        assert!(handler.provision_repository(account, "us-east-1", "team/app", false));
        let start = handler
            .handle(request(
                Method::POST,
                "/v2/team/app/blobs/uploads/",
                b"",
                account,
                None,
            ))
            .await;
        let location = start.headers()[http::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
        let frames = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|frame| (frame, receiver))
        });
        let upload = handler.clone();
        let patch = request(Method::PATCH, &location, b"", account, None);
        let dropped = tokio::spawn(async move {
            upload
                .receive_upload(patch, Body::from_stream(frames))
                .await
        });
        sender.send(Ok(Bytes::from_static(b"par"))).await.unwrap();
        // With capacity 1, this send completes only once the receiver took the first frame.
        sender.send(Ok(Bytes::from_static(b"tial"))).await.unwrap();
        dropped.abort();
        // The connection closing surfaces as a body error to the detached receiver.
        sender
            .send(Err(std::io::Error::other("connection closed")))
            .await
            .unwrap();
        drop(sender);
        let digest = sha256(b"layer");
        for _ in 0..100 {
            let retried = handler
                .handle(request(
                    Method::PUT,
                    &format!("{location}?digest={digest}"),
                    b"layer",
                    account,
                    None,
                ))
                .await;
            if retried.status() == StatusCode::CREATED {
                return;
            }
            assert_eq!(
                retried.status(),
                StatusCode::NOT_FOUND,
                "only a busy session may refuse"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("session was not restored after the dropped request");
    }

    #[test]
    fn completion_digest_is_a_decoded_query_parameter() {
        let digest = sha256(b"layer");
        let encoded = digest.replace(':', "%3A");
        for query in [
            format!("digest={digest}"),
            format!("digest={encoded}"),
            format!("_state=opaque&digest={encoded}"),
        ] {
            let path = format!("/v2/team/app/blobs/uploads/id?{query}");
            match upload_step(&request(Method::PUT, &path, b"", "111111111111", None)) {
                Ok(UploadStep::Complete(found)) => assert_eq!(found, digest, "{query}"),
                _ => panic!("{query} was not accepted"),
            }
        }
        let missing = request(
            Method::PUT,
            "/v2/team/app/blobs/uploads/id?state=x",
            b"",
            "111111111111",
            None,
        );
        assert!(matches!(
            upload_step(&missing),
            Err(UploadError::DigestRequired)
        ));
    }

    #[test]
    fn completion_with_content_requires_upload_permission() {
        let account = "111111111111";
        let path = format!("/v2/team/app/blobs/uploads/id?digest={}", sha256(b""));
        let actions =
            |request: &ServiceRequest| authorization(request).ok().flatten().unwrap().actions;
        assert_eq!(
            actions(&request(Method::PUT, &path, b"", account, None)),
            ["CompleteLayerUpload"]
        );
        let mut announced = request(Method::PUT, &path, b"", account, None);
        announced.headers.insert(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("chunked"),
        );
        assert_eq!(
            actions(&announced),
            ["UploadLayerPart", "CompleteLayerUpload"]
        );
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
