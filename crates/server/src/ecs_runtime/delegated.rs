//! Prepare and remove ECS image roots in a user namespace with delegated IDs.
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use locallycloud_compute::guest_ids::GuestIdMappings;
use locallycloud_compute::oci_image::{remove_rootfs, UnpackLimits, Unpacker};

use super::{
    install_trust, unpack_image_layer, MAX_IMAGE_ENTRIES, MAX_LAYERS, MAX_UNPACKED_IMAGE_BYTES,
};

pub(crate) const HELPER: &str = "--internal-ecs-rootfs";
const MAX_CONTROL_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    Probe,
    Unpack,
    Trust,
    Remove,
}

impl Operation {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "probe" => Some(Self::Probe),
            "unpack" => Some(Self::Unpack),
            "trust" => Some(Self::Trust),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }

    fn argument(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::Unpack => "unpack",
            Self::Trust => "trust",
            Self::Remove => "remove",
        }
    }
}

fn helper(operation: Operation, root: Option<&Path>) -> io::Result<Command> {
    let mut command = Command::new("unshare");
    command.args(["--map-auto", "--map-root-user", "--"]);
    command
        .arg(std::env::current_exe()?)
        .arg(HELPER)
        .arg(operation.argument());
    if let Some(root) = root {
        command.arg(root);
    }
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("TOKIO_WORKER_THREADS", "1");
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only async-signal-safe syscalls run between fork and exec. The
    // worker must not keep modifying a root after its owning process dies.
    unsafe {
        let parent = libc::getpid();
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            Ok(())
        });
    }
    Ok(command)
}

fn invoke(
    operation: Operation,
    root: Option<&Path>,
    write: impl FnOnce(&mut dyn Write) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut child = helper(operation, root)?.spawn()?;
    let written = match child.stdin.take() {
        Some(mut pipe) => write(&mut pipe),
        None => Err(io::Error::other("ECS rootfs helper has no input pipe")),
    };
    let result = child.wait_with_output()?;
    if !result.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&result.stderr).trim().to_owned(),
        ));
    }
    written?;
    Ok(result.stdout)
}

pub(super) fn probe() -> Option<GuestIdMappings> {
    serde_json::from_slice(&invoke(Operation::Probe, None, |_| Ok(())).ok()?).ok()
}

fn marker(root: &Path) -> PathBuf {
    root.with_extension("uid-map")
}

pub(super) fn has_marker(root: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(marker(root)) {
        Ok(metadata) if metadata.is_file() => Ok(true),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid ECS rootfs marker",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(super) fn unpack(
    root: &Path,
    mappings: GuestIdMappings,
    layers: &[(impl AsRef<[u8]>, bool)],
) -> io::Result<()> {
    let count = u8::try_from(layers.len())
        .ok()
        .filter(|n| usize::from(*n) <= MAX_LAYERS)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "too many OCI layers"))?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(marker(root))?;
    serde_json::to_writer(&mut file, &mappings)?;
    file.sync_all()?;
    if let Some(parent) = root.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    drop(file);
    invoke(Operation::Unpack, Some(root), |pipe| {
        pipe.write_all(&[count])?;
        for (layer, compressed) in layers {
            let bytes = layer.as_ref();
            pipe.write_all(&[u8::from(*compressed)])?;
            pipe.write_all(&(bytes.len() as u64).to_le_bytes())?;
            pipe.write_all(bytes)?;
        }
        Ok(())
    })?;
    Ok(())
}

#[derive(serde::Deserialize, serde::Serialize)]
struct Trust {
    paths: Vec<String>,
    ca: String,
}

pub(super) fn trust(root: &Path, paths: Vec<&str>, ca: &str) -> io::Result<String> {
    let payload = serde_json::to_vec(&Trust {
        paths: paths.into_iter().map(str::to_owned).collect(),
        ca: ca.into(),
    })?;
    let output = invoke(Operation::Trust, Some(root), |pipe| {
        pipe.write_all(&payload)
    })?;
    String::from_utf8(output).map_err(io::Error::other)
}

pub(super) fn remove(root: &Path) -> io::Result<()> {
    if !has_marker(root)? {
        return remove_rootfs(root);
    }
    match invoke(Operation::Remove, Some(root), |_| Ok(())) {
        Ok(_) => Ok(()),
        Err(error) if has_marker(root)? => Err(error),
        Err(_) => remove_rootfs(root),
    }
}

fn read_control(mut reader: impl Read) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    reader
        .by_ref()
        .take(MAX_CONTROL_BYTES + 1)
        .read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_CONTROL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ECS rootfs control input exceeds limit",
        ));
    }
    Ok(raw)
}

pub(crate) fn run(operation: Operation, root: Option<&Path>) -> io::Result<()> {
    let mappings = GuestIdMappings::current()?;
    if operation == Operation::Probe {
        serde_json::to_writer(io::stdout().lock(), &mappings)?;
        return Ok(());
    }
    let root = root
        .filter(|root| {
            root.is_absolute()
                && root
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| uuid::Uuid::parse_str(name).is_ok())
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid ECS rootfs path"))?;
    let marker = marker(root);
    let parent = root
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ECS rootfs has no parent"))?;
    locallycloud_compute::private_dir::ensure(parent)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&marker)?;
    let entry = file.metadata()?;
    if !entry.is_file() || entry.uid() != 0 || entry.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "insecure ECS rootfs marker",
        ));
    }
    // SAFETY: the open file descriptor is owned for the duration of the call and lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == -1 {
        return Err(io::Error::last_os_error());
    }
    let current = fs::symlink_metadata(&marker)?;
    if current.ino() != entry.ino() || current.dev() != entry.dev() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "ECS rootfs marker changed",
        ));
    }
    let expected: GuestIdMappings = serde_json::from_slice(&read_control(&file)?)?;
    if expected != mappings {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "delegated ECS rootfs ID map changed",
        ));
    }
    let input = io::stdin().lock();
    match operation {
        Operation::Unpack => unpack_stream(root, input),
        Operation::Trust => {
            if !fs::symlink_metadata(root)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "ECS rootfs must be a directory",
                ));
            }
            let raw = read_control(input)?;
            let trust: Trust = serde_json::from_slice(&raw)?;
            let paths = trust.paths.iter().map(String::as_str).collect::<Vec<_>>();
            io::stdout()
                .lock()
                .write_all(install_trust(root, &paths, &trust.ca)?.as_bytes())
        }
        Operation::Remove => {
            remove_rootfs(root)?;
            fs::remove_file(marker)
        }
        Operation::Probe => unreachable!("handled before requiring a root"),
    }
}

fn unpack_stream(root: &Path, mut input: impl Read) -> io::Result<()> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid OCI layer stream");
    let mut count = [0];
    input.read_exact(&mut count)?;
    if usize::from(count[0]) > MAX_LAYERS {
        return Err(invalid());
    }
    fs::create_dir(root)?;
    let mut unpacker = Unpacker::new_in_user_namespace(
        root,
        UnpackLimits {
            max_entries: MAX_IMAGE_ENTRIES,
            max_unpacked_bytes: MAX_UNPACKED_IMAGE_BYTES,
        },
    )?;
    let mut remaining = MAX_UNPACKED_IMAGE_BYTES;
    for _ in 0..count[0] {
        let mut compression = [0];
        let mut size = [0; 8];
        input.read_exact(&mut compression)?;
        input.read_exact(&mut size)?;
        let mut layer = input.by_ref().take(u64::from_le_bytes(size));
        let result = match compression {
            [0] => unpack_image_layer(&mut unpacker, &mut layer, &mut remaining),
            [1] => unpack_image_layer(
                &mut unpacker,
                flate2::read::MultiGzDecoder::new(&mut layer),
                &mut remaining,
            ),
            _ => return Err(invalid()),
        };
        result.map_err(io::Error::other)?;
        if layer.limit() != 0 {
            return Err(invalid());
        }
    }
    Ok(())
}
