//! Pre-imported, verified upstream runtime filesystems. Network access belongs to the import tool,
//! never to server startup or invocation.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const AMPLIFY_BACKEND_RUNTIME: &str = "amplifygen3-backend";
const AMPLIFY_BACKEND_REPOSITORY: &str = "k2e6k2x7/local";
// The Notary-signed AWS Amplify local backend release 1.2.1 and its Linux images.
const AMPLIFY_BACKEND_INDEX: &str =
    "sha256:760a68b281f797d8b518916d68cfd2ca5e664f8bb1f0aa50ecfbd3a037a15f72";
const AMPLIFY_BACKEND_AMD64: &str =
    "sha256:32f1aeb906279956e610cf5bc34589976c41919a0557da20cc4a2b49badaba66";
const AMPLIFY_BACKEND_ARM64: &str =
    "sha256:94321a73d321a3f0a711411e2ab1a6e8d7f5391ed627fd0913493a0e26221fbd";
const AMPLIFY_BACKEND_ENTRYPOINT: &str = "/usr/local/bin/entrypoint-local.sh";
const AMPLIFY_GATEWAY: &str = "/usr/local/bin/amplify-gateway";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: u32,
    runtime: String,
    architecture: String,
    rootfs: String,
    inventory: String,
    inventory_sha256: String,
    environment: BTreeMap<String, String>,
    entrypoint: Vec<String>,
    working_directory: String,
    source: Source,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Source {
    registry: String,
    repository: String,
    image_digest: String,
    config_digest: String,
    index_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Entry {
    File {
        path: PathBuf,
        sha256: String,
        mode: u32,
    },
    Directory {
        path: PathBuf,
    },
    Symlink {
        path: PathBuf,
        target: PathBuf,
    },
}

impl Entry {
    fn path(&self) -> &Path {
        match self {
            Self::File { path, .. } | Self::Directory { path } | Self::Symlink { path, .. } => path,
        }
    }
}

pub struct RuntimePack {
    root: PathBuf,
    runtime: String,
    architecture: String,
    entries: Vec<Entry>,
    pub environment: BTreeMap<String, String>,
    entrypoint: Vec<String>,
    _lease: SharedLease,
}

struct SharedLease(fs::File);

impl Drop for SharedLease {
    fn drop(&mut self) {
        // Closing alone can retain the lock in a descriptor inherited by a concurrent fork.
        let _ = self.0.unlock();
    }
}

fn shared_lock(directory: &Path, name: &str) -> io::Result<SharedLease> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(invalid(
            "runtime pack lock must be a regular file with one link",
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    loop {
        // SAFETY: file owns this descriptor throughout the call and the shared lease.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH) } == 0 {
            return Ok(SharedLease(file));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Verify a local runtime pack while holding its shared version lease.
/// This performs blocking filesystem work; async callers must use spawn_blocking.
pub fn validate(directory: &Path, runtime: &str, architecture: &str) -> io::Result<()> {
    repository(runtime)?;
    if !matches!(architecture, "x86_64" | "arm64") {
        return Err(invalid("unsupported runtime pack architecture"));
    }
    RuntimePack::load(&fs::canonicalize(directory)?, runtime, architecture).map(drop)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn relative(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty()
        || path.as_os_str().len() > 4096
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
        || path.components().count() > 64
    {
        return Err(invalid("runtime pack contains an unsafe path"));
    }
    Ok(())
}

fn bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(invalid("runtime pack metadata exceeds its limit"));
    }
    Ok(bytes)
}

fn digest(bytes: &[u8], expected: &str) -> bool {
    let expected = expected.strip_prefix("sha256:").unwrap_or(expected);
    format!("{:x}", Sha256::digest(bytes)) == expected
}

fn file_digest(path: &Path, expected: &str) -> io::Result<bool> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hash.finalize()) == expected.strip_prefix("sha256:").unwrap_or(expected))
}

/// Map a supported runtime identifier to its upstream image repository and tag.
pub fn official_image(runtime: &str) -> io::Result<(&'static str, String)> {
    if runtime == AMPLIFY_BACKEND_RUNTIME {
        return Ok((AMPLIFY_BACKEND_REPOSITORY, AMPLIFY_BACKEND_INDEX.into()));
    }
    if let Some(major) = postgres_major(runtime) {
        return Ok(("docker/library/postgres", format!("{major}-bookworm")));
    }
    let number = |value: &str| {
        !value.is_empty()
            && value.len() <= 2
            && value.bytes().all(|b| b.is_ascii_digit())
            && !value.starts_with('0')
    };
    let decimal = |value: &str| {
        value.split_once('.').is_some_and(|(major, minor)| {
            number(major)
                && !minor.is_empty()
                && minor.len() <= 2
                && minor.bytes().all(|b| b.is_ascii_digit())
        })
    };
    if let Some(version) = runtime
        .strip_prefix("nodejs")
        .and_then(|s| s.strip_suffix(".x"))
    {
        if number(version) {
            return Ok(("lambda/nodejs", version.into()));
        }
    }
    if let Some(version) = runtime.strip_prefix("dotnet") {
        if number(version) {
            return Ok(("lambda/dotnet", version.into()));
        }
    }
    for (prefix, repository) in [("python", "lambda/python"), ("ruby", "lambda/ruby")] {
        if let Some(version) = runtime.strip_prefix(prefix) {
            if decimal(version) && (prefix != "python" || version.starts_with("3.")) {
                return Ok((repository, version.into()));
            }
        }
    }
    match runtime {
        "provided.al2" => Ok(("lambda/provided", "al2".into())),
        "provided.al2023" => Ok(("lambda/provided", "al2023".into())),
        _ => Err(invalid("no official runtime pack mapping for this runtime")),
    }
}

fn postgres_major(runtime: &str) -> Option<&'static str> {
    match runtime {
        "postgres16" => Some("16"),
        "postgres17" => Some("17"),
        "postgres18" => Some("18"),
        _ => None,
    }
}

fn repository(runtime: &str) -> io::Result<&'static str> {
    official_image(runtime).map(|(repository, _)| repository)
}

/// The platform image of a runtime whose updates are reviewed with LocallyCloud.
pub fn reviewed_image_digest(runtime: &str, architecture: &str) -> Option<&'static str> {
    match (runtime, architecture) {
        (AMPLIFY_BACKEND_RUNTIME, "x86_64") => Some(AMPLIFY_BACKEND_AMD64),
        (AMPLIFY_BACKEND_RUNTIME, "arm64") => Some(AMPLIFY_BACKEND_ARM64),
        _ => None,
    }
}

fn verify_amplify_source(source: &Source, architecture: &str) -> io::Result<()> {
    let image = reviewed_image_digest(AMPLIFY_BACKEND_RUNTIME, architecture)
        .ok_or_else(|| invalid("unsupported Amplify backend pack architecture"))?;
    if source.index_digest.as_deref() != Some(AMPLIFY_BACKEND_INDEX) || source.image_digest != image
    {
        return Err(invalid(
            "Amplify backend pack is not from the reviewed AWS release",
        ));
    }
    Ok(())
}

impl RuntimePack {
    fn load(directory: &Path, runtime: &str, architecture: &str) -> io::Result<Self> {
        let lease = shared_lock(directory, ".lease")?;
        Self::load_leased(directory, runtime, architecture, lease)
    }

    fn load_leased(
        directory: &Path,
        runtime: &str,
        architecture: &str,
        lease: SharedLease,
    ) -> io::Result<Self> {
        let manifest: Manifest =
            serde_json::from_slice(&bounded(&directory.join("manifest.json"), 65536)?)?;
        let postgres = postgres_major(runtime);
        let amplify = runtime == AMPLIFY_BACKEND_RUNTIME;
        let (working_directory, entrypoint, required): (_, _, &[&str]) = match (amplify, postgres) {
            (true, _) => (
                "/",
                AMPLIFY_BACKEND_ENTRYPOINT,
                &[
                    "etc",
                    "opt",
                    "tmp",
                    "var/lib/postgresql/data",
                    "var/log/amplify",
                ],
            ),
            (false, Some(_)) => (
                "/",
                "docker-entrypoint.sh",
                &["tmp", "etc", "usr", "usr/lib", "usr/lib/postgresql"],
            ),
            (false, None) => (
                "/var/task",
                "/lambda-entrypoint.sh",
                &["var", "var/task", "var/runtime", "opt", "tmp", "etc"],
            ),
        };
        if manifest.schema_version != 1
            || manifest.runtime != runtime
            || manifest.architecture != architecture
            || manifest.rootfs != "rootfs"
            || manifest.inventory != "inventory.json"
            || manifest.working_directory != working_directory
            || manifest.source.registry != "public.ecr.aws"
            || manifest.source.repository != repository(runtime)?
            || ![
                &manifest.source.image_digest,
                &manifest.source.config_digest,
            ]
            .iter()
            .all(|d| {
                d.strip_prefix("sha256:")
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            })
            || manifest.entrypoint != [entrypoint]
            || manifest.environment.len() > 128
            || manifest.environment.iter().any(|(key, value)| {
                key.len() > 256 || value.len() > 16384 || key.contains('\0') || value.contains('\0')
            })
        {
            return Err(invalid(
                "runtime pack identity or launch configuration is invalid",
            ));
        }
        if amplify {
            verify_amplify_source(&manifest.source, architecture)?;
        }
        let mut entries: Vec<Entry> = {
            let inventory = bounded(&directory.join("inventory.json"), 32 * 1024 * 1024)?;
            if !digest(&inventory, &manifest.inventory_sha256) {
                return Err(invalid("runtime pack inventory checksum mismatch"));
            }
            serde_json::from_slice(&inventory)?
        };
        if entries.len() > 100_000 {
            return Err(invalid("runtime pack has too many entries"));
        }
        entries.sort_unstable_by(|a, b| a.path().cmp(b.path()));
        let root = directory.join("rootfs");
        if !fs::symlink_metadata(&root)?.is_dir() {
            return Err(invalid("runtime pack rootfs must be a real directory"));
        }
        let mut directories = HashSet::from([Path::new("")]);
        let mut previous = None;
        let mut bytes = 0u64;
        for entry in &entries {
            let path = entry.path();
            relative(path)?;
            if previous == Some(path)
                || !directories.contains(path.parent().unwrap_or(Path::new("")))
            {
                return Err(invalid(
                    "runtime pack has duplicate paths or a linked parent",
                ));
            }
            previous = Some(path);
            let source = root.join(path);
            let metadata = fs::symlink_metadata(&source)?;
            match entry {
                Entry::Directory { .. } if metadata.is_dir() => {
                    directories.insert(path);
                }
                Entry::File { sha256, mode, .. } if metadata.is_file() => {
                    bytes = bytes
                        .checked_add(metadata.len())
                        .ok_or_else(|| invalid("runtime pack size overflow"))?;
                    if bytes > 2 * 1024 * 1024 * 1024
                        || metadata.permissions().mode() & 0o7777 != *mode
                        || !file_digest(&source, sha256)?
                    {
                        return Err(invalid("runtime pack file checksum or size mismatch"));
                    }
                }
                Entry::Symlink { target, .. }
                    if metadata.file_type().is_symlink()
                        && target.as_os_str().len() <= 4096
                        && fs::read_link(&source)? == *target => {}
                _ => return Err(invalid("runtime pack entry type mismatch")),
            }
        }
        for path in required {
            if !directories.contains(Path::new(path)) {
                return Err(invalid(format!(
                    "runtime pack requires a real {path} directory"
                )));
            }
        }
        if amplify
            && !entries.iter().any(|entry| {
                matches!(entry, Entry::File { path, mode, .. }
                    if path == Path::new(AMPLIFY_GATEWAY.trim_start_matches('/')) && mode & 0o111 != 0)
            })
        {
            return Err(invalid("Amplify backend pack is missing its executable gateway"));
        }
        if let Some(major) = postgres {
            if manifest.environment.get("PG_MAJOR").map(String::as_str) != Some(major) {
                return Err(invalid(
                    "PostgreSQL pack major version does not match its identity",
                ));
            }
            for tool in ["postgres", "initdb", "pg_ctl", "psql", "pg_basebackup"] {
                let path = PathBuf::from(format!("usr/lib/postgresql/{major}/bin/{tool}"));
                if !entries.iter().any(|entry| matches!(entry, Entry::File { path: found, mode, .. } if found == &path && mode & 0o111 != 0)) {
                    return Err(invalid("PostgreSQL pack is missing an executable tool"));
                }
            }
        }
        Ok(Self {
            root,
            runtime: manifest.runtime,
            architecture: manifest.architecture,
            entries,
            environment: manifest.environment,
            entrypoint: manifest.entrypoint,
            _lease: lease,
        })
    }

    /// Preserve verified image files and metadata for a durable service-owned guest.
    /// Call from spawn_blocking; the canonical pack lease remains held during capture.
    pub fn snapshot(&self, directory: &Path) -> io::Result<()> {
        fs::create_dir_all(directory)?;
        self.install(&directory.join("rootfs"))?;
        let source = self
            .root
            .parent()
            .ok_or_else(|| invalid("pack root has no parent"))?;
        for name in ["manifest.json", "inventory.json"] {
            fs::copy(source.join(name), directory.join(name))?;
        }
        Ok(())
    }

    /// Re-open an owned snapshot without requiring an active catalog pointer or network.
    pub fn load_snapshot(directory: &Path, runtime: &str, architecture: &str) -> io::Result<Self> {
        repository(runtime)?;
        if !matches!(architecture, "x86_64" | "arm64") {
            return Err(invalid("unsupported pack architecture"));
        }
        Self::load(directory, runtime, architecture)
    }

    /// The compute backend mounts the guest root read-only. Per-environment directories
    /// remain writable on the host for overlays and deletion; runtime files are shared.
    pub fn install(&self, destination: &Path) -> io::Result<()> {
        fs::create_dir_all(destination)?;
        for entry in &self.entries {
            let target = destination.join(entry.path());
            match entry {
                Entry::Directory { .. } => fs::create_dir(&target)?,
                Entry::File { path, .. } => {
                    let source = self.root.join(path);
                    if fs::hard_link(&source, &target).is_err() {
                        fs::copy(source, target)?;
                    }
                }
                Entry::Symlink { target: link, .. } => symlink(link, target)?,
            }
        }
        // tmp is the only writable guest mount; never share its original files.
        let tmp = destination.join("tmp");
        fs::remove_dir_all(&tmp)?;
        fs::create_dir(&tmp)?;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o1777))?;
        Ok(())
    }

    pub fn command(&self, runtime: &str, handler: Option<&str>) -> Vec<String> {
        if self.runtime == AMPLIFY_BACKEND_RUNTIME {
            return vec![AMPLIFY_GATEWAY.into()];
        }
        if runtime.starts_with("provided.") {
            return vec!["/var/task/bootstrap".into()];
        }
        let mut command = self.entrypoint.clone();
        command.push(match postgres_major(runtime) {
            Some(_) => "postgres".to_owned(),
            None => handler.unwrap_or_default().to_string(),
        });
        command
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PackVersion {
    directory: PathBuf,
    runtime: String,
    architecture: String,
}

type Verification = OnceLock<io::Result<Arc<RuntimePack>>>;

enum CachedVerification {
    Pending(Weak<Verification>),
    Verified(Weak<RuntimePack>),
}

pub struct RuntimePacks {
    directory: PathBuf,
    verified: Mutex<HashMap<PackVersion, CachedVerification>>,
    mirrors: Mutex<HashMap<PathBuf, Weak<RuntimePack>>>,
}

impl RuntimePacks {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            verified: Mutex::new(HashMap::new()),
            mirrors: Mutex::new(HashMap::new()),
        }
    }

    /// Load a pack whose files can be hard-linked under `destination`. Hard links cannot
    /// cross filesystems, and copying the pack into every environment saturates the disk
    /// under concurrent cold starts, so a pack on another filesystem is snapshotted once
    /// under `mirrors` and re-verified from there.
    pub async fn load_colocated(
        self: &Arc<Self>,
        runtime: &str,
        architecture: &str,
        destination: &Path,
        mirrors: &Path,
    ) -> Result<Arc<RuntimePack>, String> {
        let pack = self.load(runtime, architecture).await?;
        let loader = self.clone();
        let destination = destination.to_path_buf();
        let mirrors = mirrors.to_path_buf();
        let shown = mirrors.display().to_string();
        tokio::task::spawn_blocking(move || loader.colocate(pack, &destination, &mirrors))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|error| {
                format!(
                    "Runtime pack mirror unavailable under {shown}: {error}. Runtime packs and the Lambda work directory are on different filesystems; free space there or place both on one filesystem"
                )
            })
    }

    fn colocate(
        &self,
        pack: Arc<RuntimePack>,
        destination: &Path,
        mirrors: &Path,
    ) -> io::Result<Arc<RuntimePack>> {
        fs::create_dir_all(destination)?;
        if fs::metadata(&pack.root)?.dev() == fs::metadata(destination)?.dev() {
            return Ok(pack);
        }
        self.mirror(&pack, mirrors)
    }

    fn mirror(&self, pack: &RuntimePack, mirrors: &Path) -> io::Result<Arc<RuntimePack>> {
        let version = pack
            .root
            .parent()
            .and_then(Path::file_name)
            .ok_or_else(|| invalid("runtime pack version has no name"))?;
        let mirror = mirrors
            .join(&pack.runtime)
            .join(&pack.architecture)
            .join(version);
        let mut cache = self
            .mirrors
            .lock()
            .map_err(|_| invalid("runtime pack mirror lock poisoned"))?;
        if let Some(found) = cache.get(&mirror).and_then(Weak::upgrade) {
            return Ok(found);
        }
        if !mirror.join("manifest.json").is_file() {
            let parent = mirror
                .parent()
                .ok_or_else(|| invalid("runtime pack mirror has no parent"))?;
            fs::create_dir_all(parent)?;
            let staging = parent.join(format!(".staging-{}", std::process::id()));
            match fs::remove_dir_all(&staging) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            pack.snapshot(&staging)?;
            if let Err(error) = fs::rename(&staging, &mirror) {
                let _ = fs::remove_dir_all(&staging);
                if !mirror.join("manifest.json").is_file() {
                    return Err(error);
                }
            }
        }
        let mirrored = Arc::new(RuntimePack::load_snapshot(
            &mirror,
            &pack.runtime,
            &pack.architecture,
        )?);
        cache.retain(|_, pack| pack.strong_count() != 0);
        cache.insert(mirror, Arc::downgrade(&mirrored));
        Ok(mirrored)
    }

    pub async fn load(
        self: &Arc<Self>,
        runtime: &str,
        architecture: &str,
    ) -> Result<Arc<RuntimePack>, String> {
        repository(runtime).map_err(|e| e.to_string())?;
        if !matches!(architecture, "x86_64" | "arm64") {
            return Err("unsupported runtime pack architecture".into());
        }
        let loader = self.clone();
        let runtime = runtime.to_owned();
        let architecture = architecture.to_owned();
        tokio::task::spawn_blocking(move || loader.load_active(runtime, architecture))
            .await
            .map_err(|e| e.to_string())?
    }

    fn load_active(
        &self,
        runtime: String,
        architecture: String,
    ) -> Result<Arc<RuntimePack>, String> {
        let load = || {
            let root = fs::canonicalize(&self.directory)?;
            let catalog = shared_lock(&root, ".catalog.lock")?;
            let directory = fs::canonicalize(root.join(&runtime).join(&architecture))?;
            if directory == root || !directory.starts_with(&root) {
                return Err(invalid("active runtime pack escapes its configured root"));
            }
            let version = PackVersion {
                directory,
                runtime: runtime.clone(),
                architecture: architecture.clone(),
            };
            self.verify_version(version, catalog, RuntimePack::load_leased)
        };
        load().map_err(|error| format!(
            "Official runtime pack {runtime}/{architecture} unavailable or invalid: {error}. Run locallycloud runtime install {runtime}. Runtime packs directory: {}",
            self.directory.display()
        ))
    }

    fn verify_version(
        &self,
        version: PackVersion,
        catalog: SharedLease,
        verify: impl FnOnce(&Path, &str, &str, SharedLease) -> io::Result<RuntimePack>,
    ) -> io::Result<Arc<RuntimePack>> {
        let pending = {
            let mut cache = self
                .verified
                .lock()
                .map_err(|_| invalid("runtime pack lock poisoned"))?;
            let existing = match cache.get(&version) {
                Some(CachedVerification::Verified(pack)) => {
                    if let Some(pack) = pack.upgrade() {
                        return Ok(pack);
                    }
                    None
                }
                Some(CachedVerification::Pending(pending)) => pending.upgrade(),
                None => None,
            };
            existing.unwrap_or_else(|| {
                cache.retain(|_, entry| match entry {
                    CachedVerification::Pending(pending) => pending.strong_count() != 0,
                    CachedVerification::Verified(pack) => pack.strong_count() != 0,
                });
                let pending = Arc::new(Verification::new());
                cache.insert(
                    version.clone(),
                    CachedVerification::Pending(Arc::downgrade(&pending)),
                );
                pending
            })
        };
        let lease = shared_lock(&version.directory, ".lease")?;
        // Pin the version before releasing the catalog so activation can proceed during hashing.
        drop(catalog);
        pending
            .get_or_init(|| {
                let pack = Arc::new(verify(
                    &version.directory,
                    &version.runtime,
                    &version.architecture,
                    lease,
                )?);
                let mut cache = self
                    .verified
                    .lock()
                    .map_err(|_| invalid("runtime pack lock poisoned"))?;
                cache.insert(version, CachedVerification::Verified(Arc::downgrade(&pack)));
                Ok(pack)
            })
            .as_ref()
            .map(Arc::clone)
            .map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }
}

/// Resolve a guest path inside a materialized root, following symlinks (absolute ones as
/// guest paths, never host paths) without leaving the root.
pub fn guest_path(root: &Path, path: &Path) -> io::Result<PathBuf> {
    use std::collections::VecDeque;
    let mut pending: VecDeque<_> = path
        .components()
        .map(|c| c.as_os_str().to_os_string())
        .collect();
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        match part.to_str() {
            Some("/") => resolved.clear(),
            Some(".") => {}
            Some("..") => {
                if !resolved.pop() {
                    return Err(invalid("guest path escapes root"));
                }
            }
            _ => {
                resolved.push(&part);
                let candidate = root.join(&resolved);
                if fs::symlink_metadata(&candidate)?.file_type().is_symlink() {
                    links += 1;
                    if links > 40 {
                        return Err(invalid("guest symlink cycle"));
                    }
                    let target = fs::read_link(candidate)?;
                    resolved.pop();
                    for part in target.components().rev() {
                        pending.push_front(part.as_os_str().to_os_string());
                    }
                }
            }
        }
    }
    Ok(root.join(resolved))
}

/// Read a bounded file inside a materialized guest, resolving links in the guest root.
pub fn read_guest_file(root: &Path, path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    bounded(&guest_path(root, path)?, limit)
}

/// Install a private trust overlay without modifying shared image inodes.
/// Call from a blocking rootfs setup worker, before the guest starts.
pub fn install_guest_ca(root: &Path, configured: &[&str], ca: &str) -> io::Result<&'static str> {
    const BUNDLE: &str = "/locallycloud-ca.pem";
    const MAX_BUNDLE: u64 = 4 * 1024 * 1024;
    if configured.len() > 3 || ca.len() > 32 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "guest CA overlay limits exceeded",
        ));
    }
    let mut bundle = Vec::new();
    for candidate in [
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/ssl/cert.pem",
    ] {
        match read_guest_file(root, Path::new(candidate), MAX_BUNDLE) {
            Ok(value) => {
                bundle = value;
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    for path in configured {
        if !path.starts_with('/') || path.len() > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "CA path must be absolute inside the guest",
            ));
        }
        bundle.push(b'\n');
        bundle.extend(read_guest_file(root, Path::new(path), MAX_BUNDLE)?);
    }
    bundle.push(b'\n');
    bundle.extend(ca.as_bytes());
    let temporary = root.join(format!(".locallycloud-ca-{}", uuid::Uuid::new_v4()));
    let result = (|| -> io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&temporary)?;
        file.write_all(&bundle)?;
        drop(file);
        fs::rename(&temporary, root.join(BUNDLE.trim_start_matches('/')))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(BUNDLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn guest_ca_overlay_preserves_shared_inodes_and_unrelated_host_paths() {
        use std::os::unix::fs::{symlink, MetadataExt};
        let root =
            std::env::temp_dir().join(format!("locallycloud-guest-ca-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("etc/ssl/certs")).unwrap();
        fs::write(root.join("etc/ssl/certs/ca-certificates.crt"), b"distro").unwrap();
        let shared = root.with_extension("shared");
        fs::write(&shared, b"shared trust").unwrap();
        let inode = fs::metadata(&shared).unwrap().ino();
        fs::hard_link(&shared, root.join("locallycloud-ca.pem")).unwrap();
        assert_eq!(
            install_guest_ca(&root, &[], "private CA").unwrap(),
            "/locallycloud-ca.pem"
        );
        assert_eq!(
            fs::read(root.join("locallycloud-ca.pem")).unwrap(),
            b"distro\nprivate CA"
        );
        assert_eq!(fs::read(&shared).unwrap(), b"shared trust");
        assert_eq!(fs::metadata(&shared).unwrap().ino(), inode);
        fs::remove_file(root.join("locallycloud-ca.pem")).unwrap();
        symlink(&shared, root.join("locallycloud-ca.pem")).unwrap();
        install_guest_ca(&root, &[], "next CA").unwrap();
        assert_eq!(fs::read(&shared).unwrap(), b"shared trust");
        assert!(!fs::symlink_metadata(root.join("locallycloud-ca.pem"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(install_guest_ca(&root, &["relative"], "CA").is_err());
        assert!(install_guest_ca(&root, &[], &"x".repeat(32769)).is_err());
        fs::remove_dir_all(root).unwrap();
        fs::remove_file(shared).unwrap();
    }

    #[test]
    fn official_images_map_managed_families_and_reject_invalid_names() {
        for (name, repository, tag) in [
            (
                AMPLIFY_BACKEND_RUNTIME,
                AMPLIFY_BACKEND_REPOSITORY,
                AMPLIFY_BACKEND_INDEX,
            ),
            ("postgres16", "docker/library/postgres", "16-bookworm"),
            ("postgres17", "docker/library/postgres", "17-bookworm"),
            ("postgres18", "docker/library/postgres", "18-bookworm"),
            ("nodejs26.x", "lambda/nodejs", "26"),
            ("nodejs24.x", "lambda/nodejs", "24"),
            ("python3.14", "lambda/python", "3.14"),
            ("ruby4.0", "lambda/ruby", "4.0"),
            ("ruby3.4", "lambda/ruby", "3.4"),
            ("dotnet10", "lambda/dotnet", "10"),
            ("dotnet8", "lambda/dotnet", "8"),
            ("provided.al2023", "lambda/provided", "al2023"),
        ] {
            assert_eq!(official_image(name).unwrap(), (repository, tag.into()));
        }
        for name in [
            "postgres15",
            "postgres16/../../",
            "postgreslatest",
            "ruby../4",
            "dotnet10/../../",
            "python2.7",
            "ruby4",
            "dotnet",
            "dotnet010",
            "nodejs24.x;exit",
        ] {
            assert!(official_image(name).is_err(), "{name}");
        }
    }

    #[test]
    fn amplify_pack_binds_the_reviewed_index_and_platform() {
        let mut source = Source {
            registry: "public.ecr.aws".into(),
            repository: AMPLIFY_BACKEND_REPOSITORY.into(),
            index_digest: Some(AMPLIFY_BACKEND_INDEX.into()),
            image_digest: AMPLIFY_BACKEND_AMD64.into(),
            config_digest: format!("sha256:{}", "0".repeat(64)),
        };
        assert!(verify_amplify_source(&source, "x86_64").is_ok());
        assert!(verify_amplify_source(&source, "arm64").is_err());
        source.image_digest = AMPLIFY_BACKEND_ARM64.into();
        assert!(verify_amplify_source(&source, "arm64").is_ok());
        source.index_digest = None;
        assert!(verify_amplify_source(&source, "arm64").is_err());
    }

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    impl Fixture {
        fn new() -> Self {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../compatibility-tests/.work/runtime-pack-unit")
                .join(uuid::Uuid::new_v4().to_string());
            fs::create_dir_all(path.join("rootfs")).unwrap();
            let fixture = Self(path);
            for name in ["etc", "opt", "tmp", "var", "var/runtime", "var/task"] {
                fs::create_dir_all(fixture.0.join("rootfs").join(name)).unwrap();
            }
            fs::write(fixture.0.join("rootfs/etc/trust.pem"), b"original").unwrap();
            fixture.publish(None);
            fixture
        }
        fn publish(&self, extra: Option<serde_json::Value>) {
            let mut entries = vec![];
            for name in ["etc", "opt", "tmp", "var", "var/runtime", "var/task"] {
                entries.push(json!({"path":name,"kind":"directory"}));
            }
            entries.push(json!({"path":"etc/trust.pem","kind":"file","mode":fs::metadata(self.0.join("rootfs/etc/trust.pem")).unwrap().permissions().mode() & 0o7777,"sha256":format!("sha256:{:x}",Sha256::digest(b"original"))}));
            if let Some(extra) = extra {
                entries.push(extra);
            }
            let inventory = serde_json::to_vec(&entries).unwrap();
            fs::write(self.0.join("inventory.json"), &inventory).unwrap();
            let manifest = json!({"schemaVersion":1,"runtime":"python3.13","architecture":"x86_64","rootfs":"rootfs","inventory":"inventory.json","inventorySha256":format!("sha256:{:x}",Sha256::digest(&inventory)),"environment":{},"entrypoint":["/lambda-entrypoint.sh"],"workingDirectory":"/var/task","source":{"registry":"public.ecr.aws","repository":"lambda/python","imageDigest":format!("sha256:{}","a".repeat(64)),"configDigest":format!("sha256:{}","b".repeat(64))}});
            fs::write(
                self.0.join("manifest.json"),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
        }
        fn load(&self) -> io::Result<RuntimePack> {
            RuntimePack::load(&self.0, "python3.13", "x86_64")
        }
    }

    #[test]
    fn rejects_modified_content_inventory_and_parent_traversal() {
        let fixture = Fixture::new();
        assert!(fixture.load().is_ok());
        fs::write(fixture.0.join("rootfs/etc/trust.pem"), b"modified").unwrap();
        assert!(fixture.load().is_err());
        fs::write(fixture.0.join("rootfs/etc/trust.pem"), b"original").unwrap();
        fs::write(fixture.0.join("inventory.json"), b"[]").unwrap();
        assert!(fixture.load().is_err());
        fixture.publish(Some(json!({"path":"../escape","kind":"directory"})));
        assert!(fixture.load().is_err());
        fixture.publish(Some(
            json!({"path":"etc/trust.pem/escape","kind":"directory"}),
        ));
        assert!(fixture.load().is_err());
        fixture.publish(Some(json!({"path":"etc","kind":"directory"})));
        assert!(fixture.load().is_err());
    }

    #[test]
    fn guest_absolute_links_stay_in_guest_and_cannot_escape() {
        let fixture = Fixture::new();
        let root = fixture.0.join("rootfs");
        symlink("/etc/trust.pem", root.join("opt/cert")).unwrap();
        assert_eq!(
            guest_path(&root, Path::new("/opt/cert")).unwrap(),
            root.join("etc/trust.pem")
        );
        symlink("../../../outside", root.join("opt/escape")).unwrap();
        assert!(guest_path(&root, Path::new("/opt/escape")).is_err());
    }

    #[test]
    fn shared_leases_release_with_inherited_descriptors() {
        let fixture = Fixture::new();
        for name in [".catalog.lock", ".lease"] {
            let lease = shared_lock(&fixture.0, name).unwrap();
            let inherited = lease.0.try_clone().unwrap();
            let exclusive = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fixture.0.join(name))
                .unwrap();
            assert!(exclusive.try_lock().is_err(), "{name}");
            drop(lease);
            exclusive.try_lock().unwrap();
            drop(inherited);
            let contender = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fixture.0.join(name))
                .unwrap();
            assert!(contender.try_lock().is_err(), "{name}");
            exclusive.unlock().unwrap();
        }
    }

    #[test]
    fn concurrent_loaders_share_the_pack_or_validation_error_and_can_retry() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        for corrupt in [false, true] {
            let fixture = Fixture::new();
            let version = PackVersion {
                directory: fixture.0.clone(),
                runtime: "python3.13".into(),
                architecture: "x86_64".into(),
            };
            let loader = RuntimePacks::new(fixture.0.clone());
            let file = fixture.0.join("rootfs/etc/trust.pem");
            if corrupt {
                fs::write(&file, b"modified").unwrap();
            }
            let (entered, started) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let timeout = Duration::from_secs(5);
            let (first, second) = std::thread::scope(|scope| {
                let first = scope.spawn(|| {
                    let catalog = shared_lock(&fixture.0, ".catalog.lock").unwrap();
                    loader.verify_version(
                        version.clone(),
                        catalog,
                        move |path, runtime, architecture, lease| {
                            entered.send(()).unwrap();
                            resume.recv_timeout(timeout).unwrap();
                            RuntimePack::load_leased(path, runtime, architecture, lease)
                        },
                    )
                });
                started.recv_timeout(timeout).unwrap();
                let second = scope.spawn(|| {
                    let catalog = shared_lock(&fixture.0, ".catalog.lock").unwrap();
                    loader.verify_version(version.clone(), catalog, |_, _, _, _| {
                        panic!("overlapping call repeated verification")
                    })
                });
                let deadline = Instant::now() + timeout;
                loop {
                    let joined = matches!(
                        loader.verified.lock().unwrap().get(&version),
                        Some(CachedVerification::Pending(pending)) if pending.strong_count() == 2
                    );
                    if joined {
                        break;
                    }
                    assert!(Instant::now() < deadline, "second request did not join");
                    std::thread::sleep(Duration::from_millis(1));
                }
                release.send(()).unwrap();
                (first.join().unwrap(), second.join().unwrap())
            });
            match (first, second) {
                (Ok(first), Ok(second)) if !corrupt => assert!(Arc::ptr_eq(&first, &second)),
                (Err(first), Err(second)) if corrupt => {
                    assert_eq!(first.kind(), io::ErrorKind::InvalidData);
                    assert_eq!(
                        first.to_string(),
                        "runtime pack file checksum or size mismatch"
                    );
                    assert_eq!(first.to_string(), second.to_string());
                    fs::write(&file, b"original").unwrap();
                    let catalog = shared_lock(&fixture.0, ".catalog.lock").unwrap();
                    assert!(loader
                        .verify_version(version, catalog, RuntimePack::load_leased)
                        .is_ok());
                }
                _ => panic!("callers did not receive the expected verification result"),
            }
        }
    }

    #[tokio::test]
    async fn active_version_changes_preserve_existing_leases_and_weak_cache_releases_them() {
        let fixture = Fixture::new();
        let root = fixture.0.join("packs");
        let versions = root.join(".versions/python3.13/x86_64");
        let first_directory = versions.join("first");
        fs::create_dir_all(&first_directory).unwrap();
        for name in ["rootfs", "manifest.json", "inventory.json"] {
            fs::rename(fixture.0.join(name), first_directory.join(name)).unwrap();
        }
        let first_directory = fs::canonicalize(first_directory).unwrap();
        let second_fixture = Fixture::new();
        let second_directory = versions.join("second");
        fs::rename(&second_fixture.0, &second_directory).unwrap();
        let second_directory = fs::canonicalize(second_directory).unwrap();
        fs::create_dir(root.join("python3.13")).unwrap();
        let active = root.join("python3.13/x86_64");
        symlink("../.versions/python3.13/x86_64/first", &active).unwrap();
        let loader = Arc::new(RuntimePacks::new(root.clone()));
        let first = loader.load("python3.13", "x86_64").await.unwrap();
        assert_eq!(first.root, first_directory.join("rootfs"));
        let first_weak = Arc::downgrade(&first);
        let inherited_lease = first._lease.0.try_clone().unwrap();
        let exclusive = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(first_directory.join(".lease"))
            .unwrap();
        // SAFETY: exclusive owns the descriptor and NONBLOCK keeps the test bounded.
        assert_eq!(
            unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            -1
        );
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
        let replacement = root.join("python3.13/next");
        symlink("../.versions/python3.13/x86_64/second", &replacement).unwrap();
        fs::rename(replacement, &active).unwrap();
        let second = loader.load("python3.13", "x86_64").await.unwrap();
        assert_eq!(second.root, second_directory.join("rootfs"));
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(first.root, first_directory.join("rootfs"));
        drop(first);
        assert!(first_weak.upgrade().is_none());
        // The loader's cache must not retain an unused version lease.
        // SAFETY: exclusive still owns the descriptor used for the lock attempt.
        assert_eq!(
            unsafe { libc::flock(exclusive.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        drop(inherited_lease);
    }

    #[tokio::test]
    async fn packs_on_another_filesystem_are_mirrored_once_and_reused() {
        let fixture = Fixture::new();
        let root = fixture.0.join("packs");
        let version = root.join(".versions/python3.13/x86_64/digest");
        fs::create_dir_all(&version).unwrap();
        for name in ["rootfs", "manifest.json", "inventory.json"] {
            fs::rename(fixture.0.join(name), version.join(name)).unwrap();
        }
        fs::create_dir(root.join("python3.13")).unwrap();
        symlink(
            "../.versions/python3.13/x86_64/digest",
            root.join("python3.13/x86_64"),
        )
        .unwrap();
        let loader = Arc::new(RuntimePacks::new(root));
        let destination = fixture.0.join("rootfs-root");
        let mirrors = fixture.0.join("mirrors");
        let local = loader
            .load_colocated("python3.13", "x86_64", &destination, &mirrors)
            .await
            .unwrap();
        assert_eq!(
            local.root,
            fs::canonicalize(&version).unwrap().join("rootfs")
        );
        assert!(!mirrors.exists());

        let mirrored = loader.mirror(&local, &mirrors).unwrap();
        let mirror = mirrors.join("python3.13/x86_64/digest");
        assert_eq!(mirrored.root, mirror.join("rootfs"));
        assert!(Arc::ptr_eq(
            &mirrored,
            &loader.mirror(&local, &mirrors).unwrap()
        ));
        let staged: Vec<_> = fs::read_dir(mirror.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(staged, [std::ffi::OsString::from("digest")]);
        mirrored.install(&destination.join("guest")).unwrap();
        assert_eq!(
            fs::read(destination.join("guest/etc/trust.pem")).unwrap(),
            b"original"
        );
        drop(mirrored);
        let reloaded = loader.mirror(&local, &mirrors).unwrap();
        assert_eq!(reloaded.root, mirror.join("rootfs"));
    }

    #[tokio::test]
    async fn active_paths_cannot_escape_the_catalog_and_lock_files_cannot_be_symlinks() {
        let fixture = Fixture::new();
        let root = fixture.0.join("packs");
        fs::create_dir_all(root.join("python3.13")).unwrap();
        let outside = Fixture::new();
        symlink(&outside.0, root.join("python3.13/x86_64")).unwrap();
        let loader = Arc::new(RuntimePacks::new(root));
        assert!(loader.load("python3.13", "x86_64").await.is_err());
        symlink("rootfs/etc/trust.pem", outside.0.join(".lease")).unwrap();
        assert!(validate(&outside.0, "python3.13", "x86_64").is_err());
        assert_eq!(
            fs::read(outside.0.join("rootfs/etc/trust.pem")).unwrap(),
            b"original"
        );
    }
}
