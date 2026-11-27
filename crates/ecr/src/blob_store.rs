//! Encrypted registry blob files. SQLite keeps the index (size and file id); content lives in
//! fixed-size AES-GCM chunks sealed with the state master key, so no blob is held whole in RAM.
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use locallycloud_state::StateCipher;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::registry_v2::RepoKey;

/// Plaintext bytes per sealed chunk.
pub(crate) const CHUNK: usize = 1024 * 1024;
/// `StateCipher` envelope: version byte, nonce and tag.
const SEAL_OVERHEAD: u64 = 1 + 12 + 16;
/// AWS ECR quota: maximum layer size (52,000 MiB).
pub(crate) const MAX_LAYER_BYTES: u64 = 52_000 * 1024 * 1024;
/// Emulator safeguards across all repositories, separate from the AWS per-layer quota.
const MAX_PENDING_UPLOAD_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MAX_PENDING_UPLOADS: usize = 256;
const DIRECTORY_SUFFIX: &str = ".ecr-blobs-v1";

struct UploadBudget {
    bytes: AtomicU64,
    sessions: AtomicUsize,
    limit: u64,
}
impl Default for UploadBudget {
    fn default() -> Self {
        Self {
            bytes: AtomicU64::new(0),
            sessions: AtomicUsize::new(0),
            limit: MAX_PENDING_UPLOAD_BYTES,
        }
    }
}

/// Random identity of one blob file; it binds every chunk to that file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct FileId([u8; 16]);

impl FileId {
    fn random() -> io::Result<Self> {
        let mut bytes = [0; 16];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| io::Error::other("random id unavailable"))?;
        Ok(Self(bytes))
    }
    pub(crate) fn hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    pub(crate) fn parse(hex: &str) -> Option<Self> {
        if hex.len() != 32
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        let mut bytes = [0; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(hex.get(index * 2..index * 2 + 2)?, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

fn chunk_count(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64).max(1)
}

/// Exact file length for `size` plaintext bytes; an empty blob still has one sealed chunk.
pub(crate) fn sealed_len(size: u64) -> Option<u64> {
    size.checked_add(chunk_count(size).checked_mul(SEAL_OVERHEAD)?)
}

pub(crate) struct BlobStore {
    root: PathBuf,
    cipher: Arc<StateCipher>,
    budget: Arc<UploadBudget>,
    _temporary: Option<tempfile::TempDir>,
}

impl BlobStore {
    /// Durable store beside the state database file.
    pub(crate) fn beside(database: &Path, cipher: Arc<StateCipher>) -> io::Result<Self> {
        let mut root = database.as_os_str().to_owned();
        root.push(DIRECTORY_SUFFIX);
        let store = Self {
            root: PathBuf::from(root),
            cipher,
            budget: Arc::default(),
            _temporary: None,
        };
        store.prepare()?;
        Ok(store)
    }

    /// Process-scoped store for registries without durable state.
    pub(crate) fn ephemeral() -> io::Result<Self> {
        let temporary = tempfile::Builder::new()
            .prefix("locallycloud-ecr-")
            .tempdir()?;
        let store = Self {
            root: temporary.path().to_path_buf(),
            cipher: Arc::new(
                StateCipher::ephemeral().map_err(|_| io::Error::other("cipher unavailable"))?,
            ),
            budget: Arc::default(),
            _temporary: Some(temporary),
        };
        store.prepare()?;
        Ok(store)
    }

    fn prepare(&self) -> io::Result<()> {
        for directory in [self.root.clone(), self.uploads(), self.root.join("blobs")] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)?;
            let metadata = fs::symlink_metadata(&directory)?;
            if !metadata.is_dir() || metadata.file_type().is_symlink() {
                return Err(io::Error::other(
                    "ECR blob directory must be a real directory",
                ));
            }
        }
        // Upload sessions do not survive a restart.
        for entry in fs::read_dir(self.uploads())? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn uploads(&self) -> PathBuf {
        self.root.join("uploads")
    }

    fn scope_dir(&self, key: &RepoKey) -> PathBuf {
        let mut hasher = Sha256::new();
        for part in [&key.account, &key.region, &key.name] {
            hasher.update((part.len() as u64).to_be_bytes());
            hasher.update(part.as_bytes());
        }
        self.root
            .join("blobs")
            .join(format!("{:x}", hasher.finalize()))
    }

    fn blob_path(&self, key: &RepoKey, id: FileId) -> PathBuf {
        self.scope_dir(key).join(id.hex())
    }

    pub(crate) fn begin(&self, key: &RepoKey) -> io::Result<Spool> {
        let id = FileId::random()?;
        let path = self.uploads().join(id.hex());
        self.budget
            .sessions
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_PENDING_UPLOADS).then_some(count + 1)
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::StorageFull,
                    "local registry upload capacity exceeded",
                )
            })?;
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .inspect_err(|_| {
                self.budget.sessions.fetch_sub(1, Ordering::AcqRel);
            })?;
        Ok(Spool {
            key: key.clone(),
            id,
            path,
            file,
            cipher: self.cipher.clone(),
            budget: self.budget.clone(),
            pending: Zeroizing::new(Vec::with_capacity(CHUNK)),
            chunks: 0,
            size: 0,
            hasher: Sha256::new(),
        })
    }

    /// Link a sealed spool into its repository; the caller indexes it afterwards and removes
    /// the link again if indexing fails, so the upload stays retryable.
    pub(crate) fn publish(&self, spool: &Spool) -> io::Result<()> {
        let directory = self.scope_dir(&spool.key);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)?;
        let target = self.blob_path(&spool.key, spool.id);
        match fs::hard_link(&spool.path, &target) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                fs::remove_file(&target)?;
                fs::hard_link(&spool.path, &target)?;
            }
            result => result?,
        }
        File::open(&directory)?.sync_all()
    }

    pub(crate) fn remove(&self, key: &RepoKey, id: FileId) {
        let _ = fs::remove_file(self.blob_path(key, id));
    }

    pub(crate) fn remove_repository(&self, key: &RepoKey) {
        let directory = self.scope_dir(key);
        if let Err(error) = fs::remove_dir_all(&directory) {
            if error.kind() != io::ErrorKind::NotFound {
                tracing::warn!(%error, "ECR blob directory removal deferred to next start");
            }
        }
    }

    /// Check the file length recorded by the index without reading content.
    pub(crate) fn verify_present(&self, key: &RepoKey, id: FileId, size: u64) -> bool {
        sealed_len(size).is_some_and(|expected| {
            fs::symlink_metadata(self.blob_path(key, id))
                .is_ok_and(|metadata| metadata.is_file() && metadata.len() == expected)
        })
    }

    /// Delete blob files and scope directories that no index entry references.
    pub(crate) fn remove_unreferenced(
        &self,
        referenced: &HashSet<(RepoKey, String)>,
    ) -> io::Result<()> {
        let expected: HashSet<PathBuf> = referenced
            .iter()
            .filter_map(|(key, id)| FileId::parse(id).map(|id| self.blob_path(key, id)))
            .collect();
        for scope in fs::read_dir(self.root.join("blobs"))? {
            let scope = scope?.path();
            if !fs::symlink_metadata(&scope)?.is_dir() {
                fs::remove_file(&scope)?;
                continue;
            }
            let mut kept = false;
            for file in fs::read_dir(&scope)? {
                let path = file?.path();
                if expected.contains(&path) {
                    kept = true;
                } else {
                    fs::remove_file(&path)?;
                }
            }
            if !kept {
                fs::remove_dir(&scope)?;
            }
        }
        Ok(())
    }

    pub(crate) fn open(
        &self,
        key: &RepoKey,
        id: FileId,
        size: u64,
        digest: &str,
    ) -> io::Result<BlobReader> {
        let file = File::open(self.blob_path(key, id))?;
        let expected = sealed_len(size).ok_or_else(|| io::Error::other("blob size overflow"))?;
        if file.metadata()?.len() != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob file length mismatch",
            ));
        }
        Ok(BlobReader {
            key: key.clone(),
            id,
            file,
            cipher: self.cipher.clone(),
            size,
            next: 0,
            hasher: Sha256::new(),
            digest: digest.to_owned(),
        })
    }
}

fn context<'a>(key: &'a RepoKey, id: &'a str, index: &'a str) -> [&'a str; 6] {
    ["ecr-blob", &key.account, &key.region, &key.name, id, index]
}

/// An upload in progress: plaintext is hashed and sealed chunk by chunk.
pub(crate) struct Spool {
    key: RepoKey,
    id: FileId,
    path: PathBuf,
    file: File,
    cipher: Arc<StateCipher>,
    budget: Arc<UploadBudget>,
    pending: Zeroizing<Vec<u8>>,
    chunks: u64,
    size: u64,
    hasher: Sha256,
}

/// Spool state before a completion attempt, restored when the attempt fails.
pub(crate) struct Checkpoint {
    file_len: u64,
    pending: Zeroizing<Vec<u8>>,
    chunks: u64,
    size: u64,
    hasher: Sha256,
}

pub(crate) enum SealError {
    TooLarge,
    DigestMismatch,
    Io(io::Error),
}

impl Spool {
    pub(crate) fn id(&self) -> FileId {
        self.id
    }

    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    pub(crate) fn append(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        let size = self
            .size
            .checked_add(bytes.len() as u64)
            .filter(|size| *size <= MAX_LAYER_BYTES)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::FileTooLarge, "blob size limit exceeded")
            })?;
        self.budget
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes.len() as u64)
                    .filter(|total| *total <= self.budget.limit)
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::StorageFull,
                    "local registry upload capacity exceeded",
                )
            })?;
        self.hasher.update(bytes);
        self.size = size;
        // A full chunk is sealed only once more data follows; the last chunk is sealed by seal.
        while !bytes.is_empty() {
            if self.pending.len() == CHUNK {
                self.seal_pending()?;
            }
            let take = (CHUNK - self.pending.len()).min(bytes.len());
            self.pending.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
        }
        Ok(())
    }

    fn seal_pending(&mut self) -> io::Result<()> {
        let id = self.id.hex();
        let index = self.chunks.to_string();
        let sealed = self
            .cipher
            .seal(&context(&self.key, &id, &index), &self.pending)
            .map_err(|_| io::Error::other("blob encryption failed"))?;
        self.file.write_all(&sealed)?;
        self.pending.clear();
        self.chunks += 1;
        Ok(())
    }

    pub(crate) fn checkpoint(&self) -> io::Result<Checkpoint> {
        Ok(Checkpoint {
            file_len: self.file.metadata()?.len(),
            pending: self.pending.clone(),
            chunks: self.chunks,
            size: self.size,
            hasher: self.hasher.clone(),
        })
    }

    pub(crate) fn rollback(&mut self, checkpoint: Checkpoint) -> io::Result<()> {
        self.file.set_len(checkpoint.file_len)?;
        self.file.seek(SeekFrom::Start(checkpoint.file_len))?;
        self.pending = checkpoint.pending;
        self.chunks = checkpoint.chunks;
        self.budget
            .bytes
            .fetch_sub(self.size - checkpoint.size, Ordering::AcqRel);
        self.size = checkpoint.size;
        self.hasher = checkpoint.hasher;
        Ok(())
    }

    /// Append the final bytes, check the digest and make the file durable. On error the
    /// caller rolls back to its checkpoint.
    pub(crate) fn seal(&mut self, tail: &[u8], digest: &str) -> Result<(), SealError> {
        self.append(tail).map_err(|error| match error.kind() {
            io::ErrorKind::FileTooLarge => SealError::TooLarge,
            _ => SealError::Io(error),
        })?;
        if format!("sha256:{:x}", self.hasher.clone().finalize()) != digest {
            return Err(SealError::DigestMismatch);
        }
        self.seal_pending()
            .and_then(|()| self.file.sync_all())
            .map_err(SealError::Io)
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        self.budget.bytes.fetch_sub(self.size, Ordering::AcqRel);
        self.budget.sessions.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Sequential, authenticated reader; the digest is checked when the last chunk is returned.
pub(crate) struct BlobReader {
    key: RepoKey,
    id: FileId,
    file: File,
    cipher: Arc<StateCipher>,
    size: u64,
    next: u64,
    hasher: Sha256,
    digest: String,
}

impl BlobReader {
    pub(crate) fn next_chunk(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let total = chunk_count(self.size);
        if self.next == total {
            return Ok(None);
        }
        let start = self.next * CHUNK as u64;
        let plain_len = (self.size - start).min(CHUNK as u64);
        let mut sealed = vec![0; (plain_len + SEAL_OVERHEAD) as usize];
        self.file
            .read_exact_at(&mut sealed, start + self.next * SEAL_OVERHEAD)?;
        let id = self.id.hex();
        let index = self.next.to_string();
        let plain = self
            .cipher
            .open(&context(&self.key, &id, &index), &sealed)
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "blob chunk failed authentication",
                )
            })?;
        if plain.len() as u64 != plain_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob chunk length mismatch",
            ));
        }
        self.hasher.update(&*plain);
        self.next += 1;
        if self.next == total && format!("sha256:{:x}", self.hasher.finalize_reset()) != self.digest
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "blob digest mismatch",
            ));
        }
        Ok(Some(plain))
    }

    /// Read a whole blob whose size the caller has already bounded.
    pub(crate) fn read_all(mut self) -> io::Result<Vec<u8>> {
        let mut content = Vec::with_capacity(usize::try_from(self.size).map_err(io::Error::other)?);
        while let Some(chunk) = self.next_chunk()? {
            content.extend_from_slice(&chunk);
        }
        Ok(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> RepoKey {
        RepoKey {
            account: "111111111111".into(),
            region: "us-east-1".into(),
            name: "team/app".into(),
        }
    }

    fn digest(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    fn store(directory: &Path) -> BlobStore {
        BlobStore::beside(
            &directory.join("state.sqlite3"),
            Arc::new(StateCipher::with_key(&[9; 32])),
        )
        .unwrap()
    }

    /// Push content in parts and return the published file id and size.
    fn push(store: &BlobStore, parts: &[&[u8]]) -> (FileId, u64) {
        let content: Vec<u8> = parts.concat();
        let mut spool = store.begin(&key()).unwrap();
        let (last, rest) = parts.split_last().unwrap();
        for part in rest {
            spool.append(part).unwrap();
        }
        assert!(spool.seal(last, &digest(&content)).is_ok());
        store.publish(&spool).unwrap();
        (spool.id(), spool.size())
    }

    #[test]
    fn upload_budget_is_shared_and_released_by_rollback_and_drop() {
        let directory = tempfile::tempdir().unwrap();
        let mut store = store(directory.path());
        store.budget = Arc::new(UploadBudget {
            limit: 8,
            ..UploadBudget::default()
        });
        let mut first = store.begin(&key()).unwrap();
        let mut other = key();
        other.account = "222222222222".into();
        let mut second = store.begin(&other).unwrap();
        let checkpoint = first.checkpoint().unwrap();
        first.append(b"123456").unwrap();
        assert_eq!(
            second.append(b"789").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(second.size(), 0);
        first.rollback(checkpoint).unwrap();
        second.append(b"12345678").unwrap();
        assert_eq!(
            first.append(b"x").unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        drop(second);
        first.append(b"12345678").unwrap();
        drop(first);
        assert_eq!(store.budget.bytes.load(Ordering::Acquire), 0);
        assert_eq!(store.budget.sessions.load(Ordering::Acquire), 0);
        let mut sessions: Vec<_> = (0..MAX_PENDING_UPLOADS)
            .map(|_| store.begin(&key()).unwrap())
            .collect();
        assert!(
            matches!(store.begin(&other), Err(error) if error.kind() == io::ErrorKind::StorageFull)
        );
        sessions.pop();
        assert!(store.begin(&other).is_ok());
    }

    #[test]
    fn chunked_round_trip_covers_empty_exact_and_partial_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(directory.path());
        for content in [
            Vec::new(),
            vec![7; CHUNK],
            (0..CHUNK * 2 + 17).map(|i| i as u8).collect::<Vec<u8>>(),
        ] {
            // Splitting on a chunk boundary exercises a full pending chunk across appends.
            let split = if content.len() > CHUNK {
                CHUNK
            } else {
                content.len() / 3
            };
            let (id, size) = push(&store, &[&content[..split], &content[split..]]);
            assert_eq!(size, content.len() as u64);
            assert!(store.verify_present(&key(), id, size));
            let reader = store.open(&key(), id, size, &digest(&content)).unwrap();
            assert_eq!(reader.read_all().unwrap(), content);
        }
    }

    #[test]
    fn digest_mismatch_rolls_back_and_tampering_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(directory.path());
        let mut spool = store.begin(&key()).unwrap();
        spool.append(&vec![1; CHUNK]).unwrap();
        let checkpoint = spool.checkpoint().unwrap();
        assert!(matches!(
            spool.seal(b"tail", &digest(b"other")),
            Err(SealError::DigestMismatch)
        ));
        spool.rollback(checkpoint).unwrap();
        let mut expected = vec![1; CHUNK];
        expected.extend_from_slice(b"tail");
        assert!(spool.seal(b"tail", &digest(&expected)).is_ok());
        store.publish(&spool).unwrap();
        let (id, size) = (spool.id(), spool.size());
        drop(spool);
        assert_eq!(fs::read_dir(store.uploads()).unwrap().count(), 0);
        assert_eq!(
            store
                .open(&key(), id, size, &digest(&expected))
                .unwrap()
                .read_all()
                .unwrap(),
            expected
        );

        let path = store.blob_path(&key(), id);
        let mut bytes = fs::read(&path).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(&path, bytes).unwrap();
        let mut reader = store.open(&key(), id, size, &digest(&expected)).unwrap();
        assert!(reader.next_chunk().unwrap().is_some());
        assert_eq!(
            reader.next_chunk().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let other = RepoKey {
            name: "team/other".into(),
            ..key()
        };
        assert!(store.open(&other, id, size, &digest(&expected)).is_err());
    }

    #[test]
    fn restart_clears_uploads_and_unreferenced_files() {
        let directory = tempfile::tempdir().unwrap();
        let kept = {
            let store = store(directory.path());
            let mut abandoned = store.begin(&key()).unwrap();
            abandoned.append(b"partial").unwrap();
            std::mem::forget(abandoned);
            push(&store, &[b"orphan"]);
            push(&store, &[b"kept"])
        };
        let store = store(directory.path());
        assert_eq!(fs::read_dir(store.uploads()).unwrap().count(), 0);
        store
            .remove_unreferenced(&HashSet::from([(key(), kept.0.hex())]))
            .unwrap();
        assert_eq!(fs::read_dir(store.scope_dir(&key())).unwrap().count(), 1);
        assert!(store.verify_present(&key(), kept.0, kept.1));
        store.remove_unreferenced(&HashSet::new()).unwrap();
        assert!(!store.scope_dir(&key()).exists());
    }

    #[test]
    fn size_limit_is_enforced_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(directory.path());
        let mut spool = store.begin(&key()).unwrap();
        spool.size = MAX_LAYER_BYTES;
        assert_eq!(
            spool.append(b"x").unwrap_err().kind(),
            io::ErrorKind::FileTooLarge
        );
    }
}
