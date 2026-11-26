//! Executor side of Image package functions: unpacked image roots cached by manifest
//! digest, and the guest process an image starts.

use std::collections::HashSet;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dashmap::DashMap;
use locallycloud_compute::oci_image::{
    ImageDigest, ImageRootfs, ImageRootfsCache, LayerCompression, UnpackError, UnpackLimits,
};
use locallycloud_compute::runtime_pack::guest_path;
use locallycloud_core::integration::ecr::{EcrImageApi, EcrImageError};
use tokio::sync::{Mutex, OnceCell, OwnedRwLockReadGuard, RwLock};

use crate::image::{FunctionImage, MAX_IMAGE_BYTES};

const UNPACK_LIMITS: UnpackLimits = UnpackLimits {
    max_entries: 2_000_000,
    max_unpacked_bytes: MAX_IMAGE_BYTES,
};

/// The readiness gate and extension supervisor run under this shell.
const GUEST_SHELL: &str = "/bin/bash";

/// Unpacked roots of the images that functions use, shared read-only by environments.
pub(crate) struct ImageRoots {
    cache: ImageRootfsCache,
    /// Readers hold a root while installing it; pruning needs exclusive access.
    gate: Arc<RwLock<()>>,
    builds: DashMap<ImageDigest, Arc<Mutex<()>>>,
    prepared: OnceCell<()>,
}

/// A cached image root that is not pruned while held.
pub(crate) struct ImageLease {
    pub rootfs: ImageRootfs,
    _guard: OwnedRwLockReadGuard<()>,
}

impl ImageRoots {
    pub(crate) fn new(directory: PathBuf) -> Self {
        Self {
            cache: ImageRootfsCache::new(directory),
            gate: Arc::new(RwLock::new(())),
            builds: DashMap::new(),
            prepared: OnceCell::new(),
        }
    }

    /// Return the unpacked root of `image`, building it from the local ECR on first use.
    /// `in_use` lists the manifest digests of every stored function and version.
    pub(crate) async fn acquire(
        &self,
        api: Arc<dyn EcrImageApi>,
        account: &str,
        region: &str,
        image: &FunctionImage,
        in_use: HashSet<String>,
    ) -> Result<ImageLease, String> {
        let digest = ImageDigest::parse(&image.manifest_digest)
            .map_err(|_| "stored image digest is invalid".to_owned())?;
        self.prepared
            .get_or_try_init(|| async {
                let cache = self.cache.clone();
                let keep = digests(&in_use);
                let guard = self.gate.clone().write_owned().await;
                blocking(move || {
                    let _guard = guard;
                    cache.prepare()?;
                    cache.prune(&keep)
                })
                .await
                .map_err(|error| format!("image cache unavailable: {error}"))
            })
            .await?;
        if let Some(lease) = self.cached(&digest).await? {
            return Ok(lease);
        }
        let build = self.builds.entry(digest.clone()).or_default().clone();
        let built = {
            let _building = build.lock().await;
            self.build(api, account, region, image, &digest).await
        };
        self.builds
            .remove_if(&digest, |_, current| Arc::ptr_eq(current, &build));
        built?;
        self.prune(&in_use, &digest).await;
        self.cached(&digest)
            .await?
            .ok_or_else(|| "image root was removed while starting; retry".to_owned())
    }

    async fn cached(&self, digest: &ImageDigest) -> Result<Option<ImageLease>, String> {
        let guard = self.gate.clone().read_owned().await;
        let cache = self.cache.clone();
        let lookup = digest.clone();
        let found = blocking(move || cache.get(&lookup))
            .await
            .map_err(|error| format!("image cache unavailable: {error}"))?;
        Ok(found.map(|rootfs| ImageLease {
            rootfs,
            _guard: guard,
        }))
    }

    async fn build(
        &self,
        api: Arc<dyn EcrImageApi>,
        account: &str,
        region: &str,
        image: &FunctionImage,
        digest: &ImageDigest,
    ) -> Result<(), String> {
        let guard = self.gate.clone().read_owned().await;
        let cache = self.cache.clone();
        let digest = digest.clone();
        let (account, region) = (account.to_owned(), region.to_owned());
        let repository = image.repository.clone();
        let layers = image.layers.clone();
        let uri = image.image_uri.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            cache.build(&digest, UNPACK_LIMITS, |unpacker| {
                for layer in &layers {
                    let compression = LayerCompression::from_media_type(&layer.media_type)
                        .ok_or_else(|| {
                            UnpackError::InvalidLayer(format!(
                                "unsupported media type {}",
                                layer.media_type
                            ))
                        })?;
                    let blob = api
                        .open_blob(&account, &region, &repository, &layer.digest)
                        .map_err(|error| {
                            UnpackError::InvalidLayer(format!(
                                "layer {} is unavailable in the local ECR ({})",
                                layer.digest,
                                blob_error(&error)
                            ))
                        })?;
                    unpacker.apply_layer(compression, blob)?;
                }
                Ok(())
            })
        })
        .await
        .map_err(|error| error.to_string())?;
        result
            .map(drop)
            .map_err(|error| format!("container image {uri} could not be unpacked: {error}"))
    }

    /// Delete roots no stored function uses. Skipped while another start holds a root.
    async fn prune(&self, in_use: &HashSet<String>, built: &ImageDigest) {
        let Ok(guard) = self.gate.clone().try_write_owned() else {
            return;
        };
        let cache = self.cache.clone();
        let mut keep = digests(in_use);
        keep.insert(built.clone());
        if let Err(error) = blocking(move || {
            let _guard = guard;
            cache.prune(&keep)
        })
        .await
        {
            tracing::warn!(%error, "prune unused Lambda image roots");
        }
    }
}

fn digests(in_use: &HashSet<String>) -> HashSet<ImageDigest> {
    in_use
        .iter()
        .filter_map(|digest| ImageDigest::parse(digest).ok())
        .collect()
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}

fn blob_error(error: &EcrImageError) -> &'static str {
    match error {
        EcrImageError::RepositoryNotFound => "repository deleted",
        EcrImageError::ImageNotFound => "blob deleted",
        EcrImageError::AccessDenied => "access denied",
        EcrImageError::UnsupportedManifest(_) => "unsupported content",
        EcrImageError::Unavailable => "unreadable or corrupt",
    }
}

/// How the guest process of an image starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ImageProcess {
    pub command: Vec<String>,
    pub working_dir: String,
    /// Image `Env`; Lambda and function variables take precedence.
    pub env: Vec<(String, String)>,
}

/// A failure Lambda reports as the Init error of the invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ImageStartError {
    /// An Init error with its Lambda `errorType`.
    Init {
        error_type: &'static str,
        message: String,
    },
    /// The image cannot run on this emulator.
    Unsupported(String),
}

fn invalid_entrypoint(message: String) -> ImageStartError {
    ImageStartError::Init {
        error_type: "Runtime.InvalidEntrypoint",
        message: format!("Error: {message}"),
    }
}

/// Lambda starts the image entrypoint and fails Init when the image targets another
/// architecture than the function.
pub(crate) fn check_architecture(
    image: &FunctionImage,
    function_architecture: &str,
) -> Result<(), ImageStartError> {
    let program = command(image).into_iter().next().unwrap_or_default();
    match image.defaults.architecture.as_deref() {
        Some(architecture) if architecture != function_architecture => Err(invalid_entrypoint(
            format!("fork/exec {program}: exec format error"),
        )),
        _ => Ok(()),
    }
}

/// `ImageConfig` overrides first, then the image `Entrypoint` and `Cmd`.
fn command(image: &FunctionImage) -> Vec<String> {
    let mut command = image
        .config
        .entry_point
        .clone()
        .unwrap_or_else(|| image.defaults.entrypoint.clone());
    command.extend(
        image
            .config
            .command
            .clone()
            .unwrap_or_else(|| image.defaults.cmd.clone()),
    );
    command
}

/// Resolve the process of `image` against its unpacked `root`, the way the Lambda init
/// process does: `ImageConfig` overrides, then the image `Entrypoint`, `Cmd` and
/// `WorkingDir`. Blocking: inspects the root.
pub(crate) fn plan_process(
    image: &FunctionImage,
    root: &Path,
) -> Result<ImageProcess, ImageStartError> {
    let overrides = &image.config;
    let defaults = &image.defaults;
    let command = command(image);
    let Some(program) = command.first() else {
        return Err(invalid_entrypoint(
            "the image has no entrypoint or command".into(),
        ));
    };
    if program.starts_with('/') {
        match guest_path(root, Path::new(program)).and_then(std::fs::metadata) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {}
            Ok(_) => {
                return Err(invalid_entrypoint(format!(
                    "fork/exec {program}: permission denied"
                )))
            }
            Err(_) => {
                return Err(invalid_entrypoint(format!(
                    "fork/exec {program}: no such file or directory"
                )))
            }
        }
    }
    let working_dir = overrides
        .working_directory
        .clone()
        .or_else(|| defaults.working_dir.clone())
        .map(|directory| match directory.starts_with('/') {
            true => directory,
            false => format!("/{directory}"),
        })
        .unwrap_or_else(|| "/".to_owned());
    let is_directory = guest_path(root, Path::new(&working_dir))
        .and_then(std::fs::metadata)
        .is_ok_and(|metadata| metadata.is_dir());
    if !is_directory || working_dir.contains('\0') {
        return Err(ImageStartError::Init {
            error_type: "Runtime.InvalidWorkingDirectory",
            message: format!("Error: chdir {working_dir}: no such file or directory"),
        });
    }
    let has_shell = guest_path(root, Path::new(GUEST_SHELL))
        .and_then(std::fs::metadata)
        .is_ok_and(|metadata| metadata.is_file());
    if !has_shell {
        return Err(ImageStartError::Unsupported(format!(
            "LocallyCloud starts container images through {GUEST_SHELL}, which this image does not provide"
        )));
    }
    let env = defaults
        .env
        .iter()
        .filter_map(|entry| entry.split_once('='))
        .filter(|(name, _)| !name.is_empty())
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    Ok(ImageProcess {
        command,
        working_dir,
        env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{ImageConfig, ImageDefaults};
    use std::fs;

    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn root() -> Root {
        let root = std::env::temp_dir().join(format!("lambda-image-plan-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("var/task")).unwrap();
        fs::write(root.join("bin/bash"), b"").unwrap();
        fs::write(root.join("lambda-entrypoint.sh"), b"#!/bin/sh\n").unwrap();
        fs::set_permissions(
            root.join("lambda-entrypoint.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink("/var/task", root.join("app")).unwrap();
        Root(root)
    }

    fn image(config: ImageConfig) -> FunctionImage {
        FunctionImage {
            image_uri: "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:latest".into(),
            resolved_image_uri: String::new(),
            repository: "app".into(),
            manifest_digest: format!("sha256:{}", "a".repeat(64)),
            config,
            defaults: ImageDefaults {
                architecture: Some("x86_64".into()),
                entrypoint: vec!["/lambda-entrypoint.sh".into()],
                cmd: vec!["index.handler".into()],
                working_dir: Some("/var/task".into()),
                env: vec![
                    "PATH=/var/lang/bin:/usr/bin".into(),
                    "LANG=en_US.UTF-8".into(),
                    "BROKEN".into(),
                ],
            },
            layers: Vec::new(),
        }
    }

    #[test]
    fn image_process_uses_overrides_then_image_defaults() {
        let root = root();
        let planned = plan_process(&image(ImageConfig::default()), &root.0).unwrap();
        assert_eq!(
            planned.command,
            vec!["/lambda-entrypoint.sh", "index.handler"]
        );
        assert_eq!(planned.working_dir, "/var/task");
        assert_eq!(
            planned.env,
            vec![
                ("PATH".to_owned(), "/var/lang/bin:/usr/bin".to_owned()),
                ("LANG".to_owned(), "en_US.UTF-8".to_owned()),
            ]
        );

        let overridden = image(ImageConfig {
            entry_point: Some(vec!["/bin/bash".into(), "-c".into()]),
            command: Some(vec!["exec /lambda-entrypoint.sh other.handler".into()]),
            working_directory: Some("/app".into()),
        });
        let fs_mode = fs::Permissions::from_mode(0o755);
        fs::set_permissions(root.0.join("bin/bash"), fs_mode).unwrap();
        let planned = plan_process(&overridden, &root.0).unwrap();
        assert_eq!(
            planned.command,
            vec![
                "/bin/bash",
                "-c",
                "exec /lambda-entrypoint.sh other.handler"
            ]
        );
        // A symlinked working directory resolves inside the image root.
        assert_eq!(planned.working_dir, "/app");
    }

    #[test]
    fn image_process_reports_lambda_init_errors() {
        let root = root();
        fn init_error<T: std::fmt::Debug>(
            result: Result<T, ImageStartError>,
        ) -> (&'static str, String) {
            match result {
                Err(ImageStartError::Init {
                    error_type,
                    message,
                }) => (error_type, message),
                other => panic!("expected an Init error, got {other:?}"),
            }
        }

        assert!(check_architecture(&image(ImageConfig::default()), "x86_64").is_ok());
        let (error_type, message) =
            init_error(check_architecture(&image(ImageConfig::default()), "arm64"));
        assert_eq!(error_type, "Runtime.InvalidEntrypoint");
        assert!(message.contains("exec format error"), "{message}");

        let missing = image(ImageConfig {
            entry_point: Some(vec!["/missing".into()]),
            ..ImageConfig::default()
        });
        let (error_type, message) = init_error(plan_process(&missing, &root.0));
        assert_eq!(error_type, "Runtime.InvalidEntrypoint");
        assert!(message.contains("no such file"), "{message}");

        let not_executable = image(ImageConfig {
            entry_point: Some(vec!["/bin/bash".into()]),
            ..ImageConfig::default()
        });
        let (_, message) = init_error(plan_process(&not_executable, &root.0));
        assert!(message.contains("permission denied"), "{message}");

        let mut empty = image(ImageConfig::default());
        empty.defaults.entrypoint.clear();
        empty.defaults.cmd.clear();
        let (error_type, _) = init_error(plan_process(&empty, &root.0));
        assert_eq!(error_type, "Runtime.InvalidEntrypoint");

        let escaping = image(ImageConfig {
            working_directory: Some("/../../etc".into()),
            ..ImageConfig::default()
        });
        let (error_type, _) = init_error(plan_process(&escaping, &root.0));
        assert_eq!(error_type, "Runtime.InvalidWorkingDirectory");

        fs::remove_file(root.0.join("bin/bash")).unwrap();
        assert!(matches!(
            plan_process(&image(ImageConfig::default()), &root.0),
            Err(ImageStartError::Unsupported(_))
        ));
    }
}
