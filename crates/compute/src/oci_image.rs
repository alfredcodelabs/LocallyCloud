//! Unpack OCI image layers into a cached, read-only root filesystem.
//!
//! Layer archives are parsed with `tar`, but every filesystem change is made here: paths are
//! validated before use, existing symlinks are never followed while writing, and entry counts
//! and unpacked bytes are capped by the caller. All functions are blocking; call them from
//! `spawn_blocking`.
use std::cell::Cell;
use std::collections::{HashSet, VecDeque};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{lchown, symlink, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";
/// Headers, PAX records and long names read between two entries. Bounds the memory `tar`
/// uses for one metadata record.
const METADATA_GAP_BYTES: u64 = 16 * 1024 * 1024;
/// Header, padding and typical PAX overhead allowed per entry across a whole layer.
const METADATA_BYTES_PER_ENTRY: u64 = 2048;
const TAR_BLOCK: u64 = 512;
const ROOTFS_PREFIX: &str = "sha256-";
const STAGING_PREFIX: &str = ".staging-";
// Do not install set-user-ID or set-group-ID programs from image headers.
const GUEST_MODE_MASK: u32 = 0o1777;

pub fn linux_oci_architecture() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("amd64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerCompression {
    None,
    Gzip,
    Zstd,
}

impl LayerCompression {
    pub fn from_media_type(media_type: &str) -> Option<Self> {
        match media_type {
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar" => Some(Self::None),
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip"
            | "application/vnd.docker.image.rootfs.foreign.diff.tar.gzip" => Some(Self::Gzip),
            "application/vnd.oci.image.layer.v1.tar+zstd"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd" => Some(Self::Zstd),
            _ => None,
        }
    }

    fn decoder<'a>(self, reader: impl Read + 'a) -> io::Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Self::None => Box::new(reader),
            Self::Gzip => Box::new(flate2::read::MultiGzDecoder::new(reader)),
            Self::Zstd => Box::new(zstd::stream::read::Decoder::new(reader)?),
        })
    }
}

/// Caps applied across all layers of one image.
#[derive(Debug, Clone, Copy)]
pub struct UnpackLimits {
    pub max_entries: u64,
    pub max_unpacked_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum UnpackError {
    #[error("unsafe layer path {0:?}")]
    UnsafePath(String),
    #[error("image exceeds the {0} limit")]
    LimitExceeded(&'static str),
    #[error("invalid image layer: {0}")]
    InvalidLayer(String),
    #[error("invalid image digest")]
    InvalidDigest,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// `sha256:<64 lowercase hex>` manifest digest that names a cached rootfs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ImageDigest(String);

impl ImageDigest {
    pub fn parse(digest: &str) -> Result<Self, UnpackError> {
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
            .ok_or(UnpackError::InvalidDigest)?;
        Ok(Self(hex.to_owned()))
    }

    fn directory_name(&self) -> String {
        format!("{ROOTFS_PREFIX}{}", self.0)
    }

    pub fn matches(&self, payload: &[u8]) -> bool {
        self.0 == format!("{:x}", Sha256::digest(payload))
    }
}

/// Applies layers, lowest first, to an empty staging directory.
pub struct Unpacker {
    root: PathBuf,
    limits: UnpackLimits,
    entries: u64,
    unpacked_bytes: u64,
    ownership: Ownership,
}

#[derive(Clone, Copy)]
enum Ownership {
    Caller,
    Image,
}

impl Ownership {
    fn directory_mode(self) -> u32 {
        match self {
            Self::Caller => 0o700,
            Self::Image => 0o755,
        }
    }

    fn apply(self, target: &Path, header: &tar::Header, mode: Option<u32>) -> io::Result<()> {
        if let Self::Image = self {
            let image_id = |id: u64| {
                u32::try_from(id)
                    .ok()
                    .filter(|id| *id != u32::MAX)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid OCI owner ID")
                    })
            };
            lchown(
                target,
                Some(image_id(header.uid()?)?),
                Some(image_id(header.gid()?)?),
            )?;
            if let Some(mode) = mode {
                fs::set_permissions(target, fs::Permissions::from_mode(mode & GUEST_MODE_MASK))?;
            }
        }
        Ok(())
    }
}

/// Decompressed bytes the layer may still read before the next entry is accounted for.
#[derive(Default)]
struct StreamBudget {
    read: Cell<u64>,
    ceiling: Cell<u64>,
    exceeded: Cell<bool>,
}

struct MeteredReader<R> {
    inner: R,
    budget: Rc<StreamBudget>,
}

impl<R: Read> Read for MeteredReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let remaining = self
            .budget
            .ceiling
            .get()
            .saturating_sub(self.budget.read.get());
        if remaining == 0 && !buffer.is_empty() {
            self.budget.exceeded.set(true);
            return Err(io::Error::other("layer metadata limit exceeded"));
        }
        let window = buffer
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buffer[..window])?;
        self.budget.read.set(self.budget.read.get() + read as u64);
        Ok(read)
    }
}

enum EntryKind {
    Directory,
    File,
    Symlink,
    HardLink,
    Ignored,
}

impl EntryKind {
    fn of(kind: tar::EntryType) -> Result<Self, UnpackError> {
        use tar::EntryType as T;
        match kind {
            T::Directory => Ok(Self::Directory),
            T::Regular | T::Continuous | T::GNUSparse => Ok(Self::File),
            T::Symlink => Ok(Self::Symlink),
            T::Link => Ok(Self::HardLink),
            T::Char | T::Block | T::Fifo | T::XGlobalHeader => Ok(Self::Ignored),
            other => Err(UnpackError::InvalidLayer(format!(
                "unsupported entry type {:?}",
                other.as_byte() as char
            ))),
        }
    }
}

impl Unpacker {
    /// `root` must be an existing, empty, private directory.
    pub fn new(root: &Path, limits: UnpackLimits) -> Self {
        Self {
            root: root.to_path_buf(),
            limits,
            entries: 0,
            unpacked_bytes: 0,
            ownership: Ownership::Caller,
        }
    }

    /// Preserve guest IDs and permission classes. The caller must be in the workload's
    /// delegated user namespace, with a private root and exclusive access to it.
    pub fn new_in_user_namespace(root: &Path, limits: UnpackLimits) -> io::Result<Self> {
        crate::guest_ids::GuestIdMappings::current()?;
        Ok(Self {
            ownership: Ownership::Image,
            ..Self::new(root, limits)
        })
    }

    pub fn apply_layer(
        &mut self,
        compression: LayerCompression,
        reader: impl Read,
    ) -> Result<(), UnpackError> {
        let budget = Rc::new(StreamBudget::default());
        budget.ceiling.set(METADATA_GAP_BYTES);
        let metered = MeteredReader {
            inner: compression.decoder(reader)?,
            budget: budget.clone(),
        };
        let result = self.apply_entries(tar::Archive::new(metered), &budget);
        match result {
            Err(UnpackError::Io(_)) if budget.exceeded.get() => {
                Err(UnpackError::LimitExceeded("layer metadata"))
            }
            other => other,
        }
    }

    fn apply_entries<R: Read>(
        &mut self,
        mut archive: tar::Archive<R>,
        budget: &StreamBudget,
    ) -> Result<(), UnpackError> {
        let mut written = HashSet::new();
        let mut layer_entries = 0u64;
        let mut layer_data = 0u64;
        for entry in archive.entries()? {
            let mut entry = entry?;
            self.entries += 1;
            layer_entries += 1;
            if self.entries > self.limits.max_entries {
                return Err(UnpackError::LimitExceeded("entry count"));
            }
            let size = entry.size();
            // Every declared size counts, so entries `tar` skips cannot decompress unbounded data.
            self.unpacked_bytes = self.unpacked_bytes.saturating_add(size);
            if self.unpacked_bytes > self.limits.max_unpacked_bytes {
                return Err(UnpackError::LimitExceeded("unpacked size"));
            }
            let metadata = budget.read.get().saturating_sub(layer_data);
            if metadata > METADATA_GAP_BYTES + layer_entries * METADATA_BYTES_PER_ENTRY {
                return Err(UnpackError::LimitExceeded("layer metadata"));
            }
            layer_data = layer_data.saturating_add(size);
            budget.ceiling.set(
                budget
                    .read
                    .get()
                    .saturating_add(size)
                    .saturating_add(TAR_BLOCK)
                    .saturating_add(METADATA_GAP_BYTES),
            );
            let Some(relative) = layer_path(&entry.path_bytes())? else {
                continue;
            };
            let kind = EntryKind::of(entry.header().entry_type())?;
            let name = relative.file_name().unwrap_or_default();
            if name == OPAQUE_WHITEOUT {
                self.clear_lower_children(relative.parent().unwrap_or(Path::new("")), &written)?;
                continue;
            }
            if let Some(hidden) = name.as_bytes().strip_prefix(WHITEOUT_PREFIX.as_bytes()) {
                if hidden.is_empty() {
                    return Err(unsafe_path(&relative));
                }
                let hidden = relative.with_file_name(OsStr::from_bytes(hidden));
                if layer_path(hidden.as_os_str().as_bytes())?.as_ref() != Some(&hidden) {
                    return Err(unsafe_path(&relative));
                }
                if !written.contains(&hidden) && self.parents_exist(&hidden)? {
                    remove_existing(&self.root.join(&hidden))?;
                }
                continue;
            }
            match kind {
                EntryKind::Ignored => continue,
                EntryKind::Directory => {
                    let target = self.directory(&relative)?;
                    self.ownership
                        .apply(&target, entry.header(), Some(entry.header().mode()?))?;
                }
                EntryKind::File => {
                    let header = entry.header().clone();
                    let executable = header.mode()? & 0o111 != 0;
                    let modified = SystemTime::UNIX_EPOCH
                        .checked_add(Duration::from_secs(header.mtime()?))
                        .unwrap_or(SystemTime::UNIX_EPOCH);
                    let target = self.file(&relative, &mut entry, executable, modified)?;
                    self.ownership
                        .apply(&target, &header, Some(header.mode()?))?;
                }
                EntryKind::Symlink => {
                    let link = entry
                        .link_name_bytes()
                        .filter(|link| !link.is_empty() && !link.contains(&0))
                        .ok_or_else(|| unsafe_path(&relative))?
                        .into_owned();
                    let target = self.replace(&relative)?;
                    symlink(OsStr::from_bytes(&link), &target)?;
                    self.ownership.apply(&target, entry.header(), None)?;
                }
                EntryKind::HardLink => {
                    let source = entry
                        .link_name_bytes()
                        .map(|name| layer_path(&name))
                        .transpose()?
                        .flatten()
                        .ok_or_else(|| unsafe_path(&relative))?;
                    self.hard_link(&source, &relative)?;
                }
            }
            written.insert(relative);
        }
        Ok(())
    }

    fn directory(&self, relative: &Path) -> Result<PathBuf, UnpackError> {
        self.prepare_parent(relative)?;
        let target = self.root.join(relative);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_dir() => return Ok(target),
            Ok(_) => remove_existing(&target)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        fs::create_dir(&target)?;
        fs::set_permissions(
            &target,
            fs::Permissions::from_mode(self.ownership.directory_mode()),
        )?;
        Ok(target)
    }

    fn file(
        &self,
        relative: &Path,
        entry: &mut impl Read,
        executable: bool,
        modified: SystemTime,
    ) -> Result<PathBuf, UnpackError> {
        let target = self.replace(relative)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&target)?;
        io::copy(entry, &mut file)?;
        // Python and other runtimes compare cached bytecode against source mtimes.
        file.set_modified(modified)?;
        let mode = if executable { 0o700 } else { 0o600 };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        Ok(target)
    }

    fn hard_link(&self, source: &Path, relative: &Path) -> Result<(), UnpackError> {
        let missing = || UnpackError::InvalidLayer("hard link to a missing entry".into());
        if !self.parents_exist(source)? {
            return Err(missing());
        }
        let source_path = self.root.join(source);
        let metadata = fs::symlink_metadata(&source_path).map_err(|_| missing())?;
        if metadata.is_dir() {
            return Err(UnpackError::InvalidLayer("hard link to a directory".into()));
        }
        if source == relative {
            return Ok(());
        }
        let target = self.replace(relative)?;
        fs::hard_link(source_path, target)?;
        Ok(())
    }

    /// Remove whatever the target path holds today and return its absolute path.
    fn replace(&self, relative: &Path) -> Result<PathBuf, UnpackError> {
        self.prepare_parent(relative)?;
        let target = self.root.join(relative);
        remove_existing(&target)?;
        Ok(target)
    }

    /// Create missing parents; an existing parent must be a real directory, never a link.
    fn prepare_parent(&self, relative: &Path) -> Result<(), UnpackError> {
        let mut current = self.root.clone();
        let Some(parent) = relative.parent() else {
            return Ok(());
        };
        for component in parent.components() {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(unsafe_path(relative)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    fs::create_dir(&current)?;
                    fs::set_permissions(
                        &current,
                        fs::Permissions::from_mode(self.ownership.directory_mode()),
                    )?;
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Whether every parent exists as a real directory; a link or file parent is unsafe.
    fn parents_exist(&self, relative: &Path) -> Result<bool, UnpackError> {
        let mut current = self.root.clone();
        for component in relative.parent().unwrap_or(Path::new("")).components() {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.is_dir() => {}
                Ok(_) => return Err(unsafe_path(relative)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    fn clear_lower_children(
        &self,
        directory: &Path,
        written: &HashSet<PathBuf>,
    ) -> Result<(), UnpackError> {
        self.prepare_parent(&directory.join("_"))?;
        for child in fs::read_dir(self.root.join(directory))? {
            let child = child?;
            if !written.contains(&directory.join(child.file_name())) {
                remove_existing(&child.path())?;
            }
        }
        Ok(())
    }
}

/// Normalize a layer path. `None` is the layer root (`./`).
fn layer_path(raw: &[u8]) -> Result<Option<PathBuf>, UnpackError> {
    let path = Path::new(OsStr::from_bytes(raw));
    if raw.contains(&0) {
        return Err(unsafe_path(path));
    }
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(unsafe_path(path));
            }
        }
    }
    Ok((!normalized.as_os_str().is_empty()).then_some(normalized))
}

fn unsafe_path(path: &Path) -> UnpackError {
    UnpackError::UnsafePath(path.to_string_lossy().into_owned())
}

/// Remove a file, link or directory tree; missing paths are fine. Never follows links.
fn remove_existing(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => remove_tree(path),
        Ok(_) => fs::remove_file(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Visit every directory under `root` (root first) without recursion.
fn for_each_directory(
    root: &Path,
    mut visit: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let mut pending = VecDeque::from([root.to_path_buf()]);
    while let Some(directory) = pending.pop_front() {
        visit(&directory)?;
        for child in fs::read_dir(&directory)? {
            let child = child?;
            if child.file_type()?.is_dir() {
                pending.push_back(child.path());
            }
        }
    }
    Ok(())
}

/// Remove a private workload root once its runtime and other writers have stopped.
/// A missing root is already clean. Guest file modes may require restoring directory access.
pub fn remove_rootfs(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => remove_tree(path),
        Err(error) => Err(error),
    }
}

/// Restore owner access on directories, then delete the tree.
fn remove_tree(path: &Path) -> io::Result<()> {
    for_each_directory(path, |directory| {
        let directory = CString::new(directory.as_os_str().as_bytes())?;
        // SAFETY: the pathname is NUL-terminated and lives for the duration of the call.
        let result = unsafe {
            libc::fchmodat(
                libc::AT_FDCWD,
                directory.as_ptr(),
                libc::S_IRWXU,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })?;
    fs::remove_dir_all(path)
}

/// Make the cached tree read-only so hard-linked environments cannot modify shared inodes.
fn freeze(root: &Path) -> io::Result<()> {
    let mut directories = Vec::new();
    for_each_directory(root, |directory| {
        for child in fs::read_dir(directory)? {
            let child = child?;
            let kind = child.file_type()?;
            if kind.is_file() {
                let mode = child.metadata()?.permissions().mode();
                let frozen = if mode & 0o111 != 0 { 0o555 } else { 0o444 };
                fs::set_permissions(child.path(), fs::Permissions::from_mode(frozen))?;
            }
        }
        directories.push(directory.to_path_buf());
        Ok(())
    })?;
    for directory in directories.iter().rev() {
        fs::set_permissions(directory, fs::Permissions::from_mode(0o555))?;
    }
    Ok(())
}

/// Unpacked image roots keyed by manifest digest, shared read-only by environments.
#[derive(Debug, Clone)]
pub struct ImageRootfsCache {
    directory: PathBuf,
}

impl ImageRootfsCache {
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    /// Create the private cache directory and delete builds interrupted by a crash.
    pub fn prepare(&self) -> io::Result<()> {
        crate::private_dir::ensure(&self.directory)?;
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            if entry
                .file_name()
                .as_bytes()
                .starts_with(STAGING_PREFIX.as_bytes())
            {
                remove_existing(&entry.path())?;
            }
        }
        Ok(())
    }

    pub fn get(&self, digest: &ImageDigest) -> io::Result<Option<ImageRootfs>> {
        let root = self.directory.join(digest.directory_name());
        match fs::symlink_metadata(&root) {
            Ok(metadata) if metadata.is_dir() => Ok(Some(ImageRootfs { root })),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cached image rootfs is not a directory",
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Return the cached rootfs, or unpack it with `apply` and publish it atomically.
    pub fn build(
        &self,
        digest: &ImageDigest,
        limits: UnpackLimits,
        apply: impl FnOnce(&mut Unpacker) -> Result<(), UnpackError>,
    ) -> Result<ImageRootfs, UnpackError> {
        if let Some(found) = self.get(digest)? {
            return Ok(found);
        }
        let staging = self
            .directory
            .join(format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&staging)?;
        let built = fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))
            .map_err(UnpackError::from)
            .and_then(|()| apply(&mut Unpacker::new(&staging, limits)))
            .and_then(|()| freeze(&staging).map_err(UnpackError::from));
        if let Err(error) = built {
            discard(&staging);
            return Err(error);
        }
        let root = self.directory.join(digest.directory_name());
        if let Err(error) = fs::rename(&staging, &root) {
            discard(&staging);
            // A concurrent build of the same digest published first.
            return self.get(digest)?.ok_or(UnpackError::Io(error));
        }
        Ok(ImageRootfs { root })
    }

    /// Delete cached roots whose digest is not in `keep`. Installed environments keep
    /// their hard-linked files.
    pub fn prune(&self, keep: &HashSet<ImageDigest>) -> io::Result<()> {
        let keep: HashSet<_> = keep.iter().map(ImageDigest::directory_name).collect();
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let cached = name.as_bytes().starts_with(ROOTFS_PREFIX.as_bytes());
            if cached && !keep.contains(name.to_string_lossy().as_ref()) {
                remove_existing(&entry.path())?;
            }
        }
        Ok(())
    }
}

fn discard(path: &Path) {
    if let Err(error) = remove_existing(path) {
        tracing::warn!(path = %path.display(), %error, "remove partial image rootfs");
    }
}

#[derive(Debug, Clone)]
pub struct ImageRootfs {
    root: PathBuf,
}

impl ImageRootfs {
    pub fn path(&self) -> &Path {
        &self.root
    }

    /// Recreate the tree at `destination`, hard-linking files. Directories stay writable
    /// on the host for overlays and deletion; the guest mounts the root read-only.
    pub fn install(&self, destination: &Path) -> io::Result<()> {
        fs::create_dir_all(destination)?;
        let mut pending = vec![(self.root.clone(), destination.to_path_buf())];
        while let Some((source, target)) = pending.pop() {
            for child in fs::read_dir(&source)? {
                let child = child?;
                let kind = child.file_type()?;
                let to = target.join(child.file_name());
                if kind.is_dir() {
                    fs::create_dir(&to)?;
                    pending.push((child.path(), to));
                } else if kind.is_file() {
                    if fs::hard_link(child.path(), &to).is_err() {
                        fs::copy(child.path(), &to)?;
                    }
                } else if kind.is_symlink() {
                    symlink(fs::read_link(child.path())?, &to)?;
                }
            }
        }
        // tmp is the only writable guest mount; never share its original files.
        let tmp = destination.join("tmp");
        remove_existing(&tmp)?;
        fs::create_dir(&tmp)?;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o1777))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    enum Item<'a> {
        Dir(&'a str),
        File(&'a str, &'a [u8], u32),
        Symlink(&'a str, &'a str),
        HardLink(&'a str, &'a str),
    }

    const LIMITS: UnpackLimits = UnpackLimits {
        max_entries: 1_000,
        max_unpacked_bytes: 1024 * 1024,
    };

    /// Header names are written raw so tests can produce paths `tar::Builder` refuses.
    fn header(kind: tar::EntryType, name: &str, link: &str, size: u64, mode: u32) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(size);
        header.set_mode(mode);
        header.set_mtime(1_700_000_000);
        let gnu = header.as_gnu_mut().expect("gnu header");
        gnu.name[..name.len()].copy_from_slice(name.as_bytes());
        gnu.linkname[..link.len()].copy_from_slice(link.as_bytes());
        header.set_cksum();
        header
    }

    fn layer(items: &[Item]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for item in items {
            let (header, data): (_, &[u8]) = match item {
                Item::Dir(name) => (header(tar::EntryType::Directory, name, "", 0, 0o755), &[]),
                Item::File(name, data, mode) => (
                    header(tar::EntryType::Regular, name, "", data.len() as u64, *mode),
                    data,
                ),
                Item::Symlink(name, target) => {
                    let mut header = header(tar::EntryType::Symlink, name, "", 0, 0o777);
                    builder
                        .append_link(&mut header, name, target)
                        .expect("append symlink");
                    continue;
                }
                Item::HardLink(name, source) => {
                    (header(tar::EntryType::Link, name, source, 0, 0o644), &[])
                }
            };
            builder.append(&header, data).expect("append entry");
        }
        builder.into_inner().expect("finish layer")
    }

    fn unpack(layers: &[Vec<u8>]) -> (tempfile::TempDir, Result<(), UnpackError>) {
        let root = tempfile::tempdir().expect("root");
        let mut unpacker = Unpacker::new(root.path(), LIMITS);
        let result = layers
            .iter()
            .try_for_each(|layer| unpacker.apply_layer(LayerCompression::None, layer.as_slice()));
        (root, result)
    }

    fn mode(path: &Path) -> u32 {
        fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
    }

    #[test]
    fn delegated_metadata_preserves_modes_without_installing_setid_files() {
        let root = tempfile::tempdir().unwrap();
        let mut unpacker = Unpacker {
            ownership: Ownership::Image,
            ..Unpacker::new(root.path(), LIMITS)
        };
        // SAFETY: querying the caller IDs has no preconditions. Use those IDs so the
        // fixture checks the extraction policy without requiring delegated host ranges.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut builder = tar::Builder::new(Vec::new());
        for (kind, name, contents, mode) in [
            (tar::EntryType::Directory, "tmp", &b""[..], 0o1777),
            (tar::EntryType::Regular, "tmp/tool", &b"data"[..], 0o4755),
        ] {
            let mut header = header(kind, name, "", contents.len() as u64, mode);
            header.set_uid(u64::from(uid));
            header.set_gid(u64::from(gid));
            header.set_cksum();
            builder.append(&header, contents).unwrap();
        }
        let archive = builder.into_inner().unwrap();
        unpacker
            .apply_layer(LayerCompression::None, archive.as_slice())
            .unwrap();
        assert_eq!(mode(&root.path().join("tmp")), 0o1777);
        assert_eq!(mode(&root.path().join("tmp/tool")), 0o755);
    }

    #[test]
    fn media_types_select_the_decoder() {
        for (media_type, expected) in [
            (
                "application/vnd.oci.image.layer.v1.tar",
                Some(LayerCompression::None),
            ),
            (
                "application/vnd.oci.image.layer.v1.tar+gzip",
                Some(LayerCompression::Gzip),
            ),
            (
                "application/vnd.docker.image.rootfs.diff.tar.gzip",
                Some(LayerCompression::Gzip),
            ),
            (
                "application/vnd.oci.image.layer.v1.tar+zstd",
                Some(LayerCompression::Zstd),
            ),
            ("application/vnd.oci.image.config.v1+json", None),
        ] {
            assert_eq!(
                LayerCompression::from_media_type(media_type),
                expected,
                "{media_type}"
            );
        }
    }

    #[test]
    fn compressed_layers_unpack_files_links_modes_and_mtimes() {
        let plain = layer(&[
            Item::Dir("./"),
            Item::Dir("./usr/bin"),
            Item::File("./usr/bin/tool", b"#!/bin/sh\n", 0o755),
            Item::File("etc/config", b"key=value", 0o640),
            Item::Symlink("bin", "usr/bin"),
            Item::HardLink("usr/bin/alias", "usr/bin/tool"),
        ]);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&plain).expect("gzip");
        let zstd = zstd::stream::encode_all(plain.as_slice(), 1).expect("zstd");
        for (compression, bytes) in [
            (LayerCompression::None, plain.clone()),
            (LayerCompression::Gzip, gzip.finish().expect("gzip finish")),
            (LayerCompression::Zstd, zstd),
        ] {
            let root = tempfile::tempdir().expect("root");
            Unpacker::new(root.path(), LIMITS)
                .apply_layer(compression, bytes.as_slice())
                .expect("unpack");
            let tool = root.path().join("usr/bin/tool");
            assert_eq!(fs::read(&tool).expect("tool"), b"#!/bin/sh\n");
            assert_eq!(mode(&tool), 0o700, "{compression:?}");
            assert_eq!(mode(&root.path().join("etc/config")), 0o600);
            assert_eq!(
                fs::read_link(root.path().join("bin")).expect("link"),
                Path::new("usr/bin")
            );
            let alias = fs::metadata(root.path().join("usr/bin/alias")).expect("alias");
            assert_eq!(alias.ino(), fs::metadata(&tool).expect("tool").ino());
            assert_eq!(alias.mtime(), 1_700_000_000);
        }
    }

    #[test]
    fn upper_layers_replace_entries_and_apply_whiteouts() {
        let lower = layer(&[
            Item::File("app/old", b"old", 0o644),
            Item::File("app/keep", b"lower", 0o644),
            Item::Dir("cache"),
            Item::File("cache/a", b"a", 0o644),
            Item::File("cache/b", b"b", 0o644),
            Item::File("gone", b"x", 0o644),
            Item::Dir("becomes-file"),
            Item::File("becomes-file/inner", b"x", 0o644),
        ]);
        let upper = layer(&[
            Item::File("app/.wh.old", b"", 0o644),
            Item::File(".wh.gone", b"", 0o644),
            Item::File(".wh.never-existed", b"", 0o644),
            Item::File("missing-parent/.wh.x", b"", 0o644),
            Item::Dir("cache"),
            Item::File("cache/b", b"new b", 0o644),
            Item::File("cache/.wh..wh..opq", b"", 0o644),
            Item::File("becomes-file", b"file", 0o644),
            Item::File("app/keep", b"upper", 0o644),
        ]);
        let (root, result) = unpack(&[lower, upper]);
        result.expect("unpack");
        let root = root.path();
        assert!(!root.join("app/old").exists());
        assert!(!root.join("gone").exists());
        assert!(!root.join("missing-parent").exists());
        assert!(
            !root.join("cache/a").exists(),
            "opaque directory hides lower entries"
        );
        assert_eq!(fs::read(root.join("cache/b")).expect("b"), b"new b");
        assert_eq!(fs::read(root.join("becomes-file")).expect("file"), b"file");
        assert_eq!(fs::read(root.join("app/keep")).expect("keep"), b"upper");
    }

    #[test]
    fn unsafe_paths_never_write_outside_the_root() {
        let outside = tempfile::Builder::new()
            .prefix("outside-")
            .rand_bytes(tar::Header::new_gnu().as_old().linkname.len())
            .tempdir()
            .expect("outside");
        let escape = outside.path().to_str().expect("utf8 path");
        let outside_link = layer(&[Item::Symlink("link", escape)]);
        let (root, result) = unpack(std::slice::from_ref(&outside_link));
        result.expect("unpack outside symlink");
        assert_eq!(
            fs::read_link(root.path().join("link")).expect("outside symlink"),
            outside.path()
        );
        let cases = [
            vec![layer(&[Item::File("../escape", b"x", 0o644)])],
            vec![layer(&[Item::File("/etc/escape", b"x", 0o644)])],
            vec![layer(&[Item::File("a/../../escape", b"x", 0o644)])],
            vec![layer(&[Item::File(".wh...", b"", 0o644)])],
            vec![layer(&[Item::Dir("a"), Item::File("a/.wh.", b"", 0o644)])],
            vec![
                outside_link,
                layer(&[Item::File("link/escape", b"x", 0o644)]),
            ],
            vec![layer(&[
                Item::Symlink("link", escape),
                Item::HardLink("stolen", "link/secret"),
            ])],
            vec![layer(&[Item::HardLink("stolen", "../secret")])],
        ];
        fs::write(outside.path().join("secret"), b"secret").expect("secret");
        for (index, layers) in cases.iter().enumerate() {
            let (_root, result) = unpack(layers);
            assert!(
                matches!(result, Err(UnpackError::UnsafePath(_))),
                "case {index}: {result:?}"
            );
        }
        let names: Vec<_> = fs::read_dir(outside.path())
            .expect("outside")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, ["secret"]);
    }

    #[test]
    fn invalid_hard_links_are_rejected() {
        for items in [
            vec![Item::HardLink("a", "missing")],
            vec![Item::Dir("dir"), Item::HardLink("a", "dir")],
        ] {
            let (_root, result) = unpack(&[layer(&items)]);
            assert!(
                matches!(result, Err(UnpackError::InvalidLayer(_))),
                "{result:?}"
            );
        }
    }

    #[test]
    fn limits_stop_unpacking() {
        let root = tempfile::tempdir().expect("root");
        let limits = UnpackLimits {
            max_entries: 2,
            max_unpacked_bytes: 1024,
        };
        let result = Unpacker::new(root.path(), limits).apply_layer(
            LayerCompression::None,
            layer(&[Item::Dir("a"), Item::Dir("b"), Item::Dir("c")]).as_slice(),
        );
        assert!(matches!(
            result,
            Err(UnpackError::LimitExceeded("entry count"))
        ));

        let mut unpacker = Unpacker::new(root.path(), limits);
        unpacker
            .apply_layer(
                LayerCompression::None,
                layer(&[Item::File("one", &[1; 1000], 0o644)]).as_slice(),
            )
            .expect("within limit");
        let result = unpacker.apply_layer(
            LayerCompression::None,
            layer(&[Item::File("two", &[2; 100], 0o644)]).as_slice(),
        );
        assert!(matches!(
            result,
            Err(UnpackError::LimitExceeded("unpacked size"))
        ));

        let mut oversized = header(tar::EntryType::Directory, "dir", "", 1 << 40, 0o755);
        oversized.set_cksum();
        let result = Unpacker::new(root.path(), limits)
            .apply_layer(LayerCompression::None, oversized.as_bytes().as_slice());
        assert!(matches!(
            result,
            Err(UnpackError::LimitExceeded("unpacked size"))
        ));
    }

    #[test]
    fn oversized_metadata_records_are_not_buffered() {
        let size = METADATA_GAP_BYTES + 1;
        let mut bytes = Vec::new();
        let long_name = header(
            tar::EntryType::GNULongName,
            "././@LongLink",
            "",
            size,
            0o644,
        );
        bytes.extend_from_slice(long_name.as_bytes());
        bytes.resize(bytes.len() + size as usize + 511, b'a');
        let root = tempfile::tempdir().expect("root");
        let result = Unpacker::new(root.path(), LIMITS)
            .apply_layer(LayerCompression::None, bytes.as_slice());
        assert!(
            matches!(result, Err(UnpackError::LimitExceeded("layer metadata"))),
            "{result:?}"
        );
    }

    #[test]
    fn digests_are_validated() {
        assert!(ImageDigest::parse(&format!("sha256:{}", "a".repeat(64))).is_ok());
        for digest in [
            "sha256:abc",
            "sha512:aa",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha256:../{}", "a".repeat(61)),
        ] {
            assert!(ImageDigest::parse(digest).is_err(), "{digest}");
        }
    }

    #[test]
    fn cache_publishes_frozen_roots_and_installs_hard_links() {
        let work = tempfile::tempdir().expect("work");
        let cache = ImageRootfsCache::new(work.path().join("images"));
        cache.prepare().expect("prepare");
        let digest = ImageDigest::parse(&format!("sha256:{}", "1".repeat(64))).expect("digest");
        let image = layer(&[
            Item::File("var/runtime/bootstrap", b"run", 0o755),
            Item::File("tmp/stale", b"x", 0o644),
            Item::Symlink("lib", "usr/lib"),
        ]);
        let build = |cache: &ImageRootfsCache| {
            cache.build(&digest, LIMITS, |unpacker| {
                unpacker.apply_layer(LayerCompression::None, image.as_slice())
            })
        };
        let rootfs = build(&cache).expect("build");
        let bootstrap = rootfs.path().join("var/runtime/bootstrap");
        assert_eq!(mode(&bootstrap), 0o555);
        assert_eq!(mode(&rootfs.path().join("tmp/stale")), 0o444);
        assert_eq!(mode(rootfs.path()), 0o555);
        assert_eq!(mode(&rootfs.path().join("var/runtime")), 0o555);
        let reused = cache
            .build(&digest, LIMITS, |_| panic!("cached roots are not rebuilt"))
            .expect("cached");
        assert_eq!(reused.path(), rootfs.path());

        let environment = work.path().join("environment");
        rootfs.install(&environment).expect("install");
        let linked = environment.join("var/runtime/bootstrap");
        assert_eq!(
            fs::metadata(&linked).expect("linked").ino(),
            fs::metadata(&bootstrap).expect("cached").ino()
        );
        assert_eq!(
            fs::read_link(environment.join("lib")).expect("lib"),
            Path::new("usr/lib")
        );
        assert_eq!(mode(&environment.join("tmp")), 0o1777);
        assert!(!environment.join("tmp/stale").exists());

        cache
            .prune(&HashSet::from([digest.clone()]))
            .expect("prune kept");
        assert!(cache.get(&digest).expect("get").is_some());
        cache.prune(&HashSet::new()).expect("prune");
        assert!(cache.get(&digest).expect("get").is_none());
        assert_eq!(
            fs::read(&linked).expect("environment keeps its files"),
            b"run"
        );
    }

    #[test]
    fn failed_and_interrupted_builds_leave_no_staging() {
        let work = tempfile::tempdir().expect("work");
        let directory = work.path().join("images");
        let cache = ImageRootfsCache::new(directory.clone());
        cache.prepare().expect("prepare");
        let digest = ImageDigest::parse(&format!("sha256:{}", "2".repeat(64))).expect("digest");
        let result = cache.build(&digest, LIMITS, |unpacker| {
            unpacker.apply_layer(
                LayerCompression::None,
                layer(&[
                    Item::File("ok", b"x", 0o644),
                    Item::File("../bad", b"x", 0o644),
                ])
                .as_slice(),
            )
        });
        assert!(matches!(result, Err(UnpackError::UnsafePath(_))));
        assert_eq!(fs::read_dir(&directory).expect("cache").count(), 0);

        let stale = directory.join(format!("{STAGING_PREFIX}crashed"));
        fs::create_dir_all(stale.join("nested")).expect("stale");
        fs::set_permissions(stale.join("nested"), fs::Permissions::from_mode(0o555))
            .expect("frozen");
        cache.prepare().expect("prepare again");
        assert!(!stale.exists());
    }
}
