//! Lazy materialization of the EC2 image shipped with the binary.

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use locallycloud_compute::oci_image::{
    ImageDigest, ImageRootfsCache, LayerCompression, UnpackError, UnpackLimits, Unpacker,
};
use sha2::{Digest, Sha256};

const LAYER: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ec2-http.tar"));
const LIMITS: UnpackLimits = UnpackLimits {
    max_entries: 6,
    max_unpacked_bytes: LAYER.len() as u64,
};

pub(super) fn unpack_root(directory: &Path) -> io::Result<()> {
    unpack(&mut Unpacker::new(directory, LIMITS)).map_err(io::Error::other)
}

fn unpack(unpacker: &mut Unpacker) -> Result<(), UnpackError> {
    unpacker.apply_layer(LayerCompression::None, LAYER)
}

pub(super) fn materialize(directory: &Path) -> io::Result<PathBuf> {
    locallycloud_compute::private_dir::ensure(directory)?;
    let cache = ImageRootfsCache::new(directory.to_path_buf());
    let digest = ImageDigest::parse(&format!("sha256:{:x}", Sha256::digest(LAYER)))
        .map_err(io::Error::other)?;
    if let Some(rootfs) = cache.get(&digest)? {
        return Ok(rootfs.path().to_path_buf());
    }

    // Coordinate cleanup and publication with other emulator processes sharing this cache.
    let lock = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(directory)?;
    lock.lock()?;
    cache.prepare()?;
    let rootfs = cache
        .build(&digest, LIMITS, unpack)
        .map_err(io::Error::other)?;
    Ok(rootfs.path().to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn bundled_rootfs_is_published_once_and_read_only() {
        let directory = std::env::temp_dir().join(format!("ec2-image-{}", uuid::Uuid::new_v4()));
        assert!(!directory.exists());
        let root = std::thread::scope(|scope| {
            let first = scope.spawn(|| materialize(&directory).unwrap());
            let second = materialize(&directory).unwrap();
            assert_eq!(first.join().unwrap(), second);
            second
        });
        let guest = root.join("bin/httpd");
        assert_eq!(
            fs::metadata(&guest).unwrap().permissions().mode() & 0o777,
            0o555
        );
        assert!(fs::read(guest).unwrap().starts_with(b"\x7fELF"));
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        ImageRootfsCache::new(directory.clone())
            .prune(&Default::default())
            .unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
