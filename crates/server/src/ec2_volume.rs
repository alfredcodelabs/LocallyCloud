//! Durable root filesystems for the bundled ECS image.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use locallycloud_compute::{oci_image::remove_rootfs, private_dir};
use locallycloud_ec2::root_volume_id;

const STORE_SUFFIX: &str = ".ec2-volumes";
const ROOT: &str = "rootfs";
const STAGING_EXTENSION: &str = "creating";

pub(super) struct RootVolumes(PathBuf);

impl RootVolumes {
    pub(super) fn beside(state_path: &Path) -> Self {
        let mut directory = state_path.as_os_str().to_owned();
        directory.push(STORE_SUFFIX);
        Self(directory.into())
    }

    pub(super) fn prepare(&self, instance_id: &str) -> io::Result<PathBuf> {
        let volume = self.volume(instance_id)?;
        private_dir::ensure(&self.0)?;
        match fs::symlink_metadata(&volume) {
            Ok(_) => {
                private_dir::ensure(&volume)?;
                let root = volume.join(ROOT);
                if fs::symlink_metadata(&root)?.is_dir() {
                    return Ok(root);
                }
                return Err(io::Error::other("invalid stored EC2 root filesystem"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let staging = volume.with_extension(STAGING_EXTENSION);
        remove_rootfs(&staging)?;
        let root = staging.join(ROOT);
        private_dir::ensure(&staging)?;
        private_dir::ensure(&root)?;
        super::image::unpack_root(&root)?;
        sync_tree(&root)?;
        sync_directory(&staging)?;
        fs::rename(staging, &volume)?;
        sync_directory(&self.0)?;
        sync_directory(
            self.0
                .parent()
                .ok_or_else(|| io::Error::other("EC2 volume store parent is missing"))?,
        )?;
        Ok(volume.join(ROOT))
    }

    pub(super) fn remove(&self, instance_id: &str) -> io::Result<()> {
        let volume = self.volume(instance_id)?;
        match fs::symlink_metadata(&self.0) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Ok(_) => private_dir::ensure(&self.0)?,
            Err(error) => return Err(error),
        }
        remove_rootfs(&volume.with_extension(STAGING_EXTENSION))?;
        remove_rootfs(&volume)?;
        sync_directory(&self.0)
    }

    fn volume(&self, instance_id: &str) -> io::Result<PathBuf> {
        let id = root_volume_id(instance_id).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid EC2 instance ID")
        })?;
        Ok(self.0.join(id))
    }
}

// The built-in layer is bounded and contains only regular files and directories.
fn sync_tree(path: &Path) -> io::Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            sync_tree(&entry.path())?;
        } else if kind.is_file() {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(entry.path())?
                .sync_all()?;
        } else {
            return Err(io::Error::other("unexpected built-in EC2 image entry"));
        }
    }
    sync_directory(path)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?
        .sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn persisted_roots_are_independent_and_removed_without_following_guest_links() {
        let work = std::env::temp_dir().join(format!("ec2-volumes-{}", uuid::Uuid::new_v4()));
        private_dir::ensure(&work).unwrap();
        let volumes = RootVolumes::beside(&work.join("state.sqlite3"));
        let first = "i-00000000000000001";
        let second = "i-00000000000000002";
        let a = volumes.prepare(first).unwrap();
        let b = volumes.prepare(second).unwrap();
        fs::write(a.join("marker"), b"persisted").unwrap();
        assert!(b.join("bin/httpd").is_file());
        assert!(!b.join("marker").exists());
        assert_eq!(
            fs::read(volumes.prepare(first).unwrap().join("marker")).unwrap(),
            b"persisted"
        );
        let locked = a.join("locked");
        fs::create_dir(&locked).unwrap();
        symlink(&b, locked.join("another-volume")).unwrap();
        fs::set_permissions(locked, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(volumes.prepare("../wrong").is_err());
        volumes.remove(first).unwrap();
        volumes.remove(first).unwrap();
        assert!(!a.exists());
        assert!(b.join("bin/httpd").is_file());
        volumes.remove(second).unwrap();
        fs::remove_dir_all(work).unwrap();
    }
}
