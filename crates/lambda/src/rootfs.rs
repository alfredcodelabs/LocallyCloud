//! Guest rootfs construction for a function's execution environment.
//!
//! Composes a self-contained rootfs directory the [`ComputeRuntime`](locallycloud_compute)
//! consumes: the function code at [`LAMBDA_TASK_ROOT`](crate::exec_env::LAMBDA_TASK_ROOT), a
//! writable `/tmp`, the standard mountpoint directories an OCI runtime expects, and layer
//! contents merged under `/opt` in listed order (Requirements 15.6, 15.7, 20.1–20.7). A
//! custom-runtime (`provided.*`) function runs its own `bootstrap`; a managed runtime runs
//! the Runtime Interface Client shipped by its official runtime pack.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::LambdaError;

/// Absolute guest path where layers are merged.
pub const OPT_DIR: &str = "/opt";
/// The custom-runtime bootstrap path inside the task root.
pub const BOOTSTRAP_PATH: &str = "/var/task/bootstrap";
/// The platform Runtime Interface Client for managed runtimes.
pub const MANAGED_RIC: &str = "/var/runtime/bootstrap";

/// A prepared guest rootfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rootfs {
    /// Absolute path to the rootfs directory (the guest's `/`).
    pub path: PathBuf,
    /// The process argv to launch inside the guest.
    pub entrypoint: Vec<String>,
    /// Full file names of external extensions found under `/opt/extensions`.
    pub extension_names: Vec<String>,
}

/// The standard empty directories a rootfs needs (mountpoints + layout).
const SKELETON: &[&str] = &[
    "proc",
    "dev",
    "sys",
    "tmp",
    "opt",
    "var/task",
    "var/runtime",
    "bin",
    "usr",
    "etc",
    "lib",
];

/// Build a rootfs at `dest` from the extracted `code_dir` and ordered `layer_dirs`.
///
/// The code is placed at `/var/task`; layers are merged under `/opt` (later layers overlay
/// earlier ones); `/tmp` is world-writable. A custom-runtime `bootstrap` is made executable.
pub fn build_rootfs(
    dest: &Path,
    runtime: Option<&str>,
    code_dir: &Path,
    layer_dirs: &[PathBuf],
) -> Result<Rootfs, LambdaError> {
    build_rootfs_with_pack(dest, runtime, code_dir, layer_dirs, None, None)
}

pub(crate) fn build_rootfs_with_pack(
    dest: &Path,
    runtime: Option<&str>,
    code_dir: &Path,
    layer_dirs: &[PathBuf],
    pack: Option<&crate::runtime_pack::RuntimePack>,
    handler: Option<&str>,
) -> Result<Rootfs, LambdaError> {
    // Start clean.
    let _ = fs::remove_dir_all(dest);
    match pack {
        Some(pack) => pack
            .install(dest)
            .map_err(io("install official runtime pack"))?,
        None => {
            for dir in SKELETON {
                fs::create_dir_all(dest.join(dir)).map_err(io("create rootfs skeleton"))?;
            }
        }
    }
    make_writable(&dest.join("tmp"));

    // Code → /var/task.
    copy_tree(code_dir, &dest.join("var/task")).map_err(io("copy function code"))?;

    // Layers → /opt (in listed order).
    for layer in layer_dirs {
        copy_tree(layer, &dest.join("opt")).map_err(io("merge layer"))?;
    }

    let runtime_entrypoint = match pack {
        Some(pack) => pack.command(runtime.unwrap_or_default(), handler),
        None => entrypoint(runtime),
    };
    let extension_names = discover_extensions(dest)?;
    let entrypoint = if extension_names.is_empty() {
        runtime_entrypoint.clone()
    } else {
        install_extension_supervisor(dest, pack.is_some())?;
        let mut command = vec![
            "/bin/bash".to_string(),
            "/var/runtime/extension-supervisor".to_string(),
        ];
        command.extend(runtime_entrypoint);
        command
    };
    // Ensure a custom-runtime bootstrap is executable.
    if is_custom(runtime) {
        let bootstrap = dest.join("var/task/bootstrap");
        if !bootstrap.exists() {
            return Err(LambdaError::InvalidParameterValue(
                "custom runtime package is missing an executable `bootstrap`".into(),
            ));
        }
        make_executable(&bootstrap);
    }

    Ok(Rootfs {
        path: dest.to_path_buf(),
        entrypoint,
        extension_names,
    })
}

/// Build an environment rootfs from an unpacked container image. The host writes the
/// readiness gate, resolver and extension supervisor below `/etc` and `/var/runtime`, so
/// those paths (and `/opt/extensions`) must be real directories, never image symlinks.
pub(crate) fn build_image_rootfs(
    dest: &Path,
    image: &locallycloud_compute::oci_image::ImageRootfs,
    command: Vec<String>,
) -> Result<Rootfs, LambdaError> {
    let _ = fs::remove_dir_all(dest);
    image.install(dest).map_err(io("install container image"))?;
    for directory in ["etc", "var", "var/runtime", "opt", "opt/extensions"] {
        let path = dest.join(directory);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => {
                return Err(LambdaError::InvalidParameterValue(format!(
                    "the container image path /{directory} must be a directory"
                )))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if directory != "opt/extensions" {
                    fs::create_dir(&path).map_err(io("create image runtime directory"))?;
                }
            }
            Err(error) => return Err(io("inspect container image")(error)),
        }
    }
    let extension_names = discover_extensions(dest)?;
    let entrypoint = if extension_names.is_empty() {
        command
    } else {
        install_extension_supervisor(dest, true)?;
        let mut wrapped = vec![
            "/bin/bash".to_string(),
            "/var/runtime/extension-supervisor".to_string(),
        ];
        wrapped.extend(command);
        wrapped
    };
    Ok(Rootfs {
        path: dest.to_path_buf(),
        entrypoint,
        extension_names,
    })
}

const EXTENSION_SUPERVISOR: &str = r#"#!/bin/bash
set -u
extension_pids=()
runtime_pid=""
stopping=0

terminate_children() {
    stopping=1
    if [[ -n "$runtime_pid" ]]; then kill -TERM "$runtime_pid" 2>/dev/null || true; fi
    for pid in "${extension_pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
}
trap terminate_children TERM INT

# Tell the host which process class exited ("runtime" or "extension"). The exiting process
# posts its own error first; reading the status line keeps this report before guest exit.
report_unexpected_exit() {
    local exited="$1"
    local api="${AWS_LAMBDA_RUNTIME_API:-}"
    local authority="${api%%/*}"
    local prefix="${api#*/}"
    local host="${authority%:*}"
    local port="${authority##*:}"
    [[ "$host" != "$port" ]] || return 0
    if [[ "$api" == */* ]]; then prefix="/$prefix"; else prefix=""; fi
    if exec 3<>"/dev/tcp/$host/$port"; then
        printf 'POST %s/locallycloud/supervisor/exit HTTP/1.1\r\nHost: %s\r\nLocallycloud-Exited: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' "$prefix" "$authority" "$exited" >&3
        IFS= read -r -t 2 _ <&3 || true
        exec 3>&-
        exec 3<&-
    fi
}

for extension in /opt/extensions/*; do
    "$extension" &
    extension_pids+=("$!")
done
"$@" &
runtime_pid="$!"
children=("$runtime_pid" "${extension_pids[@]}")
while (( ${#children[@]} )); do
    finished=""
    wait -n -p finished "${children[@]}"
    status="$?"
    if [[ -z "$finished" ]]; then
        (( stopping )) && break
        continue
    fi
    remaining=()
    for pid in "${children[@]}"; do
        [[ "$pid" == "$finished" ]] || remaining+=("$pid")
    done
    children=("${remaining[@]}")
    if [[ ! -e /tmp/.locallycloud-extension-shutdown && "$stopping" == 0 ]]; then
        exited=extension
        [[ "$finished" == "$runtime_pid" ]] && exited=runtime
        report_unexpected_exit "$exited"
        terminate_children
        break
    fi
done
for pid in "${children[@]}"; do wait "$pid" 2>/dev/null || true; done
exit 0
"#;

fn discover_extensions(dest: &Path) -> Result<Vec<String>, LambdaError> {
    let dir = dest.join("opt/extensions");
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).map_err(io("read extension directory"))? {
        let entry = entry.map_err(io("read extension directory entry"))?;
        let metadata = entry
            .metadata()
            .map_err(io("inspect extension executable"))?;
        if !metadata.is_file() {
            return Err(LambdaError::InvalidParameterValue(
                "every /opt/extensions entry must be an executable file".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return Err(LambdaError::InvalidParameterValue(format!(
                    "extension {} is not executable",
                    entry.file_name().to_string_lossy()
                )));
            }
        }
        names.push(entry.file_name().into_string().map_err(|_| {
            LambdaError::InvalidParameterValue("extension file name is not UTF-8".into())
        })?);
    }
    names.sort();
    if names.len() > 10 {
        return Err(LambdaError::InvalidParameterValue(
            "a function can have at most 10 external extensions".into(),
        ));
    }
    Ok(names)
}

fn install_extension_supervisor(dest: &Path, official: bool) -> Result<(), LambdaError> {
    if !official {
        let shell = find_host_executable("bash").ok_or_else(|| {
            LambdaError::NotImplemented("Lambda extensions require host bash".into())
        })?;
        copy_host_file(&shell, &dest.join("bin/bash"))?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("bash", dest.join("bin/sh"))
            .map_err(io("link extension shell"))?;
        copy_dynamic_dependencies(&shell, dest, &mut Default::default())?;
    }
    let path = dest.join("var/runtime/extension-supervisor");
    // Replace rather than rewrite: the guest file may share an inode with a cached image.
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(io("replace extension supervisor")(error)),
    }
    fs::write(&path, EXTENSION_SUPERVISOR).map_err(io("write extension supervisor"))?;
    make_executable(&path);
    Ok(())
}

/// Install the minimal guest tools needed to wait for a VPC network proxy before
/// starting a runtime. This also covers custom runtimes with no bundled shell.
pub(crate) fn install_vpc_wait_tools(dest: &Path) -> Result<(), LambdaError> {
    if !dest.join("bin/bash").exists() {
        let bash = find_host_executable("bash")
            .ok_or_else(|| LambdaError::NotImplemented("VPC Lambda requires host bash".into()))?;
        copy_host_file(&bash, &dest.join("bin/bash"))?;
        copy_dynamic_dependencies(&bash, dest, &mut Default::default())?;
    }
    if !dest.join("bin/sh").exists() {
        #[cfg(unix)]
        std::os::unix::fs::symlink("bash", dest.join("bin/sh"))
            .map_err(io("link VPC wait shell"))?;
    }
    let sleep = find_host_executable("sleep")
        .ok_or_else(|| LambdaError::NotImplemented("VPC Lambda requires host sleep".into()))?;
    copy_host_file(&sleep, &dest.join("bin/sleep"))?;
    copy_dynamic_dependencies(&sleep, dest, &mut Default::default())?;
    Ok(())
}

/// The launch argv for a runtime: the custom `bootstrap` or the managed RIC.
pub fn entrypoint(runtime: Option<&str>) -> Vec<String> {
    if is_custom(runtime) {
        vec![BOOTSTRAP_PATH.to_string()]
    } else {
        vec![MANAGED_RIC.to_string()]
    }
}

/// Whether the runtime is a custom (`provided.*`) runtime that ships its own bootstrap.
pub fn is_custom(runtime: Option<&str>) -> bool {
    matches!(runtime, Some(r) if r.starts_with("provided"))
}

fn io(ctx: &'static str) -> impl Fn(std::io::Error) -> LambdaError {
    move |e| LambdaError::InternalError(format!("{ctx}: {e}"))
}

pub(crate) fn find_host_executable(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/local/bin"]
        .into_iter()
        .map(Path::new)
        .map(|dir| dir.join(name))
        .chain(
            std::env::var_os("PATH")
                .into_iter()
                .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
                .map(|dir| dir.join(name)),
        )
        .find(|path| path.is_file())
        .and_then(|path| fs::canonicalize(path).ok())
}

fn dynamic_loader() -> Option<PathBuf> {
    if let Ok(maps) = fs::read_to_string("/proc/self/maps") {
        for path in maps
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .map(Path::new)
        {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if path.is_absolute()
                && path.is_file()
                && (name.contains("ld-linux") || name.starts_with("ld-musl"))
            {
                return Some(path.to_path_buf());
            }
        }
    }
    [
        "/lib64/ld-linux-x86-64.so.2",
        "/lib/ld-linux-aarch64.so.1",
        "/lib/ld-musl-x86_64.so.1",
        "/lib/ld-musl-aarch64.so.1",
    ]
    .into_iter()
    .map(PathBuf::from)
    .find(|path| path.is_file())
}

fn copy_dynamic_dependencies(
    source: &Path,
    dest: &Path,
    copied: &mut std::collections::HashSet<PathBuf>,
) -> Result<(), LambdaError> {
    let loader = dynamic_loader().ok_or_else(|| {
        LambdaError::NotImplemented(
            "managed runtimes require a discoverable host dynamic loader".into(),
        )
    })?;
    // `/proc/self/maps` commonly reports the canonical `/usr/lib/...` loader while an ELF's
    // PT_INTERP requests its compatibility path (for example `/lib64/...`). Preserve both.
    for candidate in [
        loader.as_path(),
        Path::new("/lib64/ld-linux-x86-64.so.2"),
        Path::new("/lib/ld-linux-aarch64.so.1"),
        Path::new("/lib/ld-musl-x86_64.so.1"),
        Path::new("/lib/ld-musl-aarch64.so.1"),
    ] {
        if candidate.is_file() && copied.insert(candidate.to_path_buf()) {
            copy_host_file(
                candidate,
                &dest.join(candidate.strip_prefix("/").expect("absolute loader path")),
            )?;
        }
    }
    let output = Command::new(&loader)
        .arg("--list")
        .arg(source)
        .output()
        .map_err(io("inspect managed runtime shared libraries"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        if detail.contains("cannot open shared object file") {
            return Err(LambdaError::NotImplemented(format!(
                "managed runtime dependency is unavailable: {}",
                detail.trim()
            )));
        }
        return Err(LambdaError::InternalError(format!(
            "inspect managed runtime shared libraries for {}: {}",
            source.display(),
            detail.trim()
        )));
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.contains("=> not found") {
            return Err(LambdaError::NotImplemented(format!(
                "managed runtime dependency is unavailable: {}",
                line.trim()
            )));
        }
        let resolved = line.split_once("=>").map_or(line, |(_, resolved)| resolved);
        let candidate = resolved.split_whitespace().next().unwrap_or("");
        let library = Path::new(candidate);
        if library.is_absolute() && library.exists() && copied.insert(library.to_path_buf()) {
            copy_host_file(
                library,
                &dest.join(library.strip_prefix("/").expect("absolute library path")),
            )?;
        }
    }
    Ok(())
}

fn copy_host_file(source: &Path, destination: &Path) -> Result<(), LambdaError> {
    if let Some(parent) = destination.parent() {
        fs::create_dir_all(parent).map_err(io("create managed runtime directory"))?;
    }
    fs::copy(source, destination)
        .map(|_| ())
        .map_err(io("copy managed runtime file"))
}

/// Recursively copy the contents of `src` into `dst` (which must exist), overlaying files.
#[cfg(test)]
pub(crate) fn copy_pack_overlay(src: &Path, dst: &Path) -> std::io::Result<()> {
    copy_tree(src, dst)
}

fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            if fs::symlink_metadata(&target).is_ok_and(|meta| !meta.is_dir()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "overlay directory is not a real directory",
                ));
            }
            fs::create_dir_all(&target)?;
            copy_tree(&entry.path(), &target)?;
        } else {
            if !file_type.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "overlay contains a link or special file",
                ));
            }
            match fs::remove_file(&target) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
            // `fs::copy` preserves the source permission bits (including the exec bit).
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn make_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o1777));
}

#[cfg(not(unix))]
fn make_writable(_path: &Path) {}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(perms.mode() | 0o111);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) {}

#[cfg(test)]
mod tests {
    const PYTHON_API_FIXTURE: &str = include_str!("../tests/fixtures/runtime-api-client-python.py");
    const NODE_API_FIXTURE: &str = include_str!("../tests/fixtures/runtime-api-client-node.js");
    use super::*;
    use crate::runtime_api::{FunctionErrorType, Outcome};
    use std::io::Write;

    fn temp() -> PathBuf {
        std::env::temp_dir().join(format!("lc-rootfs-{}", uuid::Uuid::new_v4()))
    }

    fn write_file(path: &Path, contents: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut f = fs::File::create(path).unwrap();
        f.write_all(contents).unwrap();
    }

    #[test]
    fn builds_custom_runtime_rootfs_with_layers() {
        let base = temp();
        let code = base.join("code");
        write_file(&code.join("bootstrap"), b"#!/bin/sh\n");
        write_file(&code.join("handler.sh"), b"echo hi\n");
        let layer = base.join("layer");
        write_file(&layer.join("lib/helper.sh"), b"x\n");
        let dest = base.join("rootfs");

        let rootfs = build_rootfs(&dest, Some("provided.al2023"), &code, &[layer]).unwrap();
        assert_eq!(rootfs.entrypoint, vec!["/var/task/bootstrap".to_string()]);
        assert!(dest.join("var/task/bootstrap").exists());
        assert!(dest.join("var/task/handler.sh").exists());
        assert!(dest.join("opt/lib/helper.sh").exists());
        assert!(dest.join("tmp").exists());
        assert!(dest.join("proc").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dest.join("var/task/bootstrap"))
                .unwrap()
                .permissions()
                .mode();
            assert!(mode & 0o111 != 0, "bootstrap is executable");
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extension_layer_uses_supervisor_and_preserves_runtime_command() {
        if find_host_executable("bash").is_none() {
            return;
        }
        let base = temp();
        let code = base.join("code");
        write_file(&code.join("bootstrap"), b"#!/bin/sh\n");
        let layer = base.join("layer");
        for name in ["zeta", "alpha"] {
            let path = layer.join("extensions").join(name);
            write_file(&path, b"#!/bin/sh\nexit 0\n");
            make_executable(&path);
        }
        let dest = base.join("rootfs");
        let rootfs = build_rootfs(&dest, Some("provided.al2023"), &code, &[layer]).unwrap();
        assert_eq!(rootfs.extension_names, vec!["alpha", "zeta"]);
        assert_eq!(
            rootfs.entrypoint,
            vec![
                "/bin/bash",
                "/var/runtime/extension-supervisor",
                "/var/task/bootstrap"
            ]
        );
        assert!(dest.join("bin/bash").is_file());
        assert!(dest.join("var/runtime/extension-supervisor").is_file());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn non_executable_extension_fails_rootfs_build() {
        let base = temp();
        let code = base.join("code");
        write_file(&code.join("bootstrap"), b"#!/bin/sh\n");
        let layer = base.join("layer");
        write_file(&layer.join("extensions/not-executable"), b"data");
        let dest = base.join("rootfs");
        let result = build_rootfs(&dest, Some("provided.al2023"), &code, &[layer]);
        assert!(matches!(result, Err(LambdaError::InvalidParameterValue(_))));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn managed_runtime_uses_platform_ric() {
        let base = temp();
        let code = base.join("code");
        write_file(
            &code.join("index.js"),
            b"exports.handler = async () => ({});\n",
        );
        let dest = base.join("rootfs");
        let rootfs = build_rootfs(&dest, Some("nodejs24.x"), &code, &[]).unwrap();
        assert_eq!(
            rootfs.entrypoint,
            vec!["/var/runtime/bootstrap".to_string()]
        );
        assert!(dest.join("var/task/index.js").exists());
        let _ = fs::remove_dir_all(&base);
    }

    const RIC_KEY: &str = "ric-env";
    const RIC_ARN: &str = "arn:aws:lambda:us-east-1:000000000000:function:fn";
    const RIC_TRACES: [&str; 3] = [
        "Root=1-5759e988-bd862e3fe1be46a994272793;Parent=53995c3f42cd8ad8;Sampled=0",
        "Root=1-5759e989-0123456789abcdef01234567;Parent=0123456789abcdef;Sampled=0",
        "Root=1-5759e98a-fedcba9876543210fedcba98;Parent=fedcba9876543210;Sampled=0",
    ];

    const PYTHON_HANDLER: &str = r#"import logging
import os
import sys

import_time_stdout = sys.stdout
structured = logging.getLogger("structured")
structured.addHandler(logging.StreamHandler(sys.stdout))
structured.setLevel(logging.INFO)
structured.propagate = False
logging.basicConfig(level=logging.INFO, format="%(message)s")

def handler(event, context):
    n = event["n"]
    import_time_stdout.write("import-time stream {}\n".format(n))
    structured.info("structured logger %d", n)
    logging.getLogger().info("root logger %d", n)
    print("print {}".format(n))
    if n == 3:
        raise ValueError("boom {}".format(n))
    return {
        "function_name": context.function_name,
        "function_version": context.function_version,
        "memory_limit_in_mb": context.memory_limit_in_mb,
        "invoked_function_arn": context.invoked_function_arn,
        "aws_request_id": context.aws_request_id,
        "log_group_name": context.log_group_name,
        "log_stream_name": context.log_stream_name,
        "cognito_identity_id": context.identity.cognito_identity_id,
        "client_context": context.client_context,
        "remaining_positive": context.get_remaining_time_in_millis() > 0,
        "trace": os.environ.get("_X_AMZN_TRACE_ID"),
        "encoding": sys.stdout.encoding,
        "isatty": sys.stdout.isatty(),
        "fileno": sys.stdout.fileno(),
    }
"#;

    const NODE_HANDLER: &str = r#"const importTimeStdout = process.stdout;
exports.handler = async (event, context) => {
  importTimeStdout.write(`import-time stream ${event.n}\n`);
  console.log(`console ${event.n}`);
  if (event.n === 3) throw new Error(`boom ${event.n}`);
  return {
    functionName: context.functionName,
    functionVersion: context.functionVersion,
    memoryLimitInMB: context.memoryLimitInMB,
    logGroupName: context.logGroupName,
    logStreamName: context.logStreamName,
    callbackWaitsForEmptyEventLoop: context.callbackWaitsForEmptyEventLoop,
    awsRequestId: context.awsRequestId,
    invokedFunctionArn: context.invokedFunctionArn,
    remainingPositive: context.getRemainingTimeInMillis() > 0,
    trace: process.env._X_AMZN_TRACE_ID ?? null,
  };
};
"#;

    struct RicRun {
        responses: Vec<serde_json::Value>,
        request_ids: Vec<String>,
        logs: Vec<String>,
        error: Outcome,
        /// Time from process spawn until the runtime first polled `/invocation/next`.
        init: std::time::Duration,
        init_logs: String,
    }

    /// A Runtime API server plus a host RIC process registered as one environment.
    async fn spawn_ric(
        interpreter: &Path,
        script: &Path,
        handler: &str,
        task: &Path,
    ) -> (
        std::sync::Arc<crate::runtime_api::InvocationBroker>,
        std::process::Child,
    ) {
        use crate::runtime_api::InvocationBroker;
        use std::sync::Arc;

        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions(RIC_KEY, vec![], "fn", "$LATEST", handler)
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::runtime_api_server::router(broker.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let child = Command::new(interpreter)
            .arg(script)
            .env_clear()
            .env("AWS_LAMBDA_RUNTIME_API", format!("{addr}/e/{RIC_KEY}"))
            .env("_HANDLER", handler)
            .env("LAMBDA_TASK_ROOT", task)
            .env("AWS_LAMBDA_FUNCTION_NAME", "fn")
            .env("AWS_LAMBDA_FUNCTION_VERSION", "$LATEST")
            .env("AWS_LAMBDA_FUNCTION_MEMORY_SIZE", "256")
            .env("AWS_LAMBDA_LOG_GROUP_NAME", "/aws/lambda/fn")
            .env("AWS_LAMBDA_LOG_STREAM_NAME", "2024/01/01/[$LATEST]abc")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        (broker, child)
    }

    /// Wait for a RIC process to exit, killing it after `limit`.
    async fn wait_exit(
        child: &mut std::process::Child,
        limit: std::time::Duration,
    ) -> std::process::ExitStatus {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("runtime did not exit");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Run a Runtime Interface Client on the host against a real Runtime API server: Init,
    /// then two successful (cold, then warm) invocations followed by a handler error.
    async fn run_ric(interpreter: &Path, script: &Path, handler: &str, task: &Path) -> RicRun {
        use std::time::Duration;

        let spawned = tokio::time::Instant::now();
        let (broker, mut child) = spawn_ric(interpreter, script, handler, task).await;
        broker
            .wait_init_ready(RIC_KEY, spawned + Duration::from_secs(30))
            .await
            .expect("runtime finished Init");
        let init = spawned.elapsed();
        let init_logs = broker.take_init_logs(RIC_KEY).unwrap_or_default().concat();

        let mut outcomes = Vec::new();
        let mut request_ids = Vec::new();
        let mut logs = Vec::new();
        for (index, trace) in RIC_TRACES.iter().enumerate() {
            let payload = format!("{{\"n\":{}}}", index + 1).into_bytes();
            let (request_id, rx) =
                broker.submit_traced(RIC_KEY, payload, RIC_ARN, 30_000, trace.to_string());
            let outcome = tokio::time::timeout(Duration::from_secs(30), rx)
                .await
                .expect("runtime responded")
                .unwrap();
            logs.push(broker.take_logs(&request_id).unwrap_or_default().concat());
            outcomes.push(outcome);
            request_ids.push(request_id);
        }
        broker.stop(RIC_KEY);
        let status = wait_exit(&mut child, Duration::from_secs(5)).await;
        assert!(
            status.success(),
            "runtime must exit cleanly after HTTP 204: {status}"
        );

        let error = outcomes.pop().unwrap();
        let responses = outcomes
            .into_iter()
            .map(|outcome| match outcome {
                Outcome::Success(body) => serde_json::from_slice(&body).unwrap(),
                other => panic!("expected success, got {other:?}"),
            })
            .collect();
        RicRun {
            responses,
            request_ids,
            logs,
            error,
            init,
            init_logs,
        }
    }

    /// Run a RIC whose Init must fail: it reports `/init/error`, never polls `next`, exits.
    async fn run_ric_init_failure(
        interpreter: &Path,
        script: &Path,
        handler: &str,
        task: &Path,
    ) -> (crate::runtime_api::InitError, serde_json::Value, String) {
        let (broker, mut child) = spawn_ric(interpreter, script, handler, task).await;
        let status = wait_exit(&mut child, std::time::Duration::from_secs(30)).await;
        assert!(!status.success(), "runtime must exit after an Init error");
        let error = broker
            .take_init_error(RIC_KEY)
            .expect("runtime reported /init/error");
        let payload = serde_json::from_slice(&error.payload).unwrap();
        let logs = broker.take_init_logs(RIC_KEY).unwrap_or_default().concat();
        assert!(broker.init_failed(RIC_KEY));
        (error, payload, logs)
    }

    fn assert_reported_error(outcome: &Outcome, message: &str) {
        match outcome {
            Outcome::Error {
                error_type,
                payload,
            } => {
                assert_eq!(*error_type, FunctionErrorType::Reported);
                let body: serde_json::Value = serde_json::from_slice(payload).unwrap();
                assert_eq!(body["errorMessage"], message);
            }
            other => panic!("expected reported error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn python_ric_provides_aws_context_trace_and_warm_log_capture() {
        let Some(python) = find_host_executable("python3") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.py"), PYTHON_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        let ric = PYTHON_API_FIXTURE.replacen("__PYTHON__", python.to_str().unwrap(), 1);
        write_file(&script, ric.as_bytes());

        let run = run_ric(&python, &script, "app.handler", &task).await;
        for (index, response) in run.responses.iter().enumerate() {
            assert_eq!(response["function_name"], "fn");
            assert_eq!(response["function_version"], "$LATEST");
            assert_eq!(response["memory_limit_in_mb"], "256");
            assert_eq!(response["invoked_function_arn"], RIC_ARN);
            assert_eq!(response["aws_request_id"], run.request_ids[index]);
            assert_eq!(response["log_group_name"], "/aws/lambda/fn");
            assert_eq!(response["log_stream_name"], "2024/01/01/[$LATEST]abc");
            assert_eq!(response["cognito_identity_id"], serde_json::Value::Null);
            assert_eq!(response["client_context"], serde_json::Value::Null);
            assert_eq!(response["remaining_positive"], true);
            assert_eq!(response["trace"], RIC_TRACES[index]);
            assert_eq!(response["isatty"], false);
            assert!(response["encoding"].is_string());
            assert!(response["fileno"].as_i64().unwrap() >= 0);
        }
        for (index, logs) in run.logs.iter().enumerate() {
            let n = index + 1;
            for line in [
                format!("import-time stream {n}\n"),
                format!("structured logger {n}\n"),
                format!("root logger {n}\n"),
                format!("print {n}\n"),
            ] {
                assert!(
                    logs.contains(&line),
                    "invocation {n} missing {line:?}: {logs:?}"
                );
            }
            assert!(!logs.contains(&format!("print {}", n + 1)), "{logs:?}");
        }
        assert_reported_error(&run.error, "boom 3");
        let _ = fs::remove_dir_all(&base);
    }

    const PYTHON_THREADED_HANDLER: &str = r#"import sys
import threading
import time

errors = []
stop = threading.Event()
worker = None

def chatter():
    while not stop.is_set():
        try:
            print("background")
            sys.stdout.write("background write\n")
        except BaseException as error:
            errors.append(repr(error))
            return
        time.sleep(0.001)

def handler(event, context):
    global worker
    n = event["n"]
    if worker is None:
        worker = threading.Thread(target=chatter, daemon=True)
        worker.start()
    print("main {}".format(n))
    # Keep writing from the background thread while this invocation ends.
    time.sleep(0.05)
    if n == 3:
        stop.set()
        worker.join(5)
        raise ValueError("boom 3" if not errors else repr(errors))
    return {"errors": list(errors)}
"#;

    #[tokio::test]
    async fn python_ric_tolerates_background_thread_stdout() {
        let Some(python) = find_host_executable("python3") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.py"), PYTHON_THREADED_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        let ric = PYTHON_API_FIXTURE.replacen("__PYTHON__", python.to_str().unwrap(), 1);
        write_file(&script, ric.as_bytes());

        let run = run_ric(&python, &script, "app.handler", &task).await;
        for response in &run.responses {
            assert_eq!(response["errors"], serde_json::json!([]));
        }
        for (index, logs) in run.logs.iter().enumerate() {
            let line = format!("main {}\n", index + 1);
            assert!(
                logs.contains(&line),
                "invocation {} missing {line:?}",
                index + 1
            );
        }
        assert_reported_error(&run.error, "boom 3");
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn node_ric_provides_aws_context_trace_and_warm_log_capture() {
        let Some(node) = find_host_executable("node") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.js"), NODE_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        write_file(&script, NODE_API_FIXTURE.as_bytes());

        let run = run_ric(&node, &script, "app.handler", &task).await;
        assert_node_run(&run);
        let error_log = &run.logs[2];
        assert!(
            error_log.contains(&format!(
                "\t{}\tERROR\tInvoke Error \t{{",
                run.request_ids[2]
            )),
            "{error_log:?}"
        );
        assert!(
            error_log.contains(r#""errorMessage":"boom 3""#),
            "{error_log:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    /// Instruments `http`/`https` and `fetch` at import time, like aws-xray-sdk
    /// `captureHTTPsGlobal` and the Powertools Tracer, recording every call to `calls.log`.
    /// A first-invocation self-check proves the recorders observe user calls.
    const NODE_INSTRUMENTING_HANDLER: &str = r#"const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const log = path.join(process.env.LAMBDA_TASK_ROOT, 'calls.log');
const record = (kind, target) => fs.appendFileSync(log, `${kind} ${target}\n`);
const describe = (target) => typeof target === 'string' ? target
  : target instanceof URL ? target.href
  : `${target?.hostname ?? target?.host}:${target?.port}${target?.path ?? ''}`;
for (const [name, module] of [['http', http], ['https', https]]) {
  for (const method of ['request', 'get']) {
    const original = module[method];
    module[method] = (...args) => { record(`${name}.${method}`, describe(args[0])); return original(...args); };
  }
}
const originalFetch = globalThis.fetch;
globalThis.fetch = (...args) => { record('fetch', describe(args[0])); return originalFetch(...args); };

async function selfCheck() {
  const server = http.createServer((req, res) => res.end('ok'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${server.address().port}/self-check`;
  await new Promise((resolve, reject) => {
    http.get(url, (res) => { res.resume(); res.on('end', resolve); }).on('error', reject);
  });
  await (await fetch(url)).text();
  server.close();
  server.closeAllConnections();
}

exports.handler = async (event) => {
  if (event.n === 1) await selfCheck();
  if (event.n === 3) throw new Error(`boom ${event.n}`);
  return { n: event.n };
};
"#;

    #[tokio::test]
    async fn node_ric_runtime_api_calls_bypass_user_http_instrumentation() {
        assert!(!NODE_API_FIXTURE.contains("fetch(") && !NODE_API_FIXTURE.contains("undici"));
        let Some(node) = find_host_executable("node") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.js"), NODE_INSTRUMENTING_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        write_file(&script, NODE_API_FIXTURE.as_bytes());

        let run = run_ric(&node, &script, "app.handler", &task).await;
        assert_eq!(
            run.responses,
            vec![serde_json::json!({"n": 1}), serde_json::json!({"n": 2})]
        );
        assert_reported_error(&run.error, "boom 3");
        // Only the handler's own self-check calls were observed: Init logs, every `next`
        // (including the final 204), `logs`, `response` and `error` bypassed the patches.
        let calls = fs::read_to_string(task.join("calls.log")).unwrap();
        let calls: Vec<&str> = calls.lines().collect();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert!(
            calls[0].starts_with("http.get http://127.0.0.1:"),
            "{calls:?}"
        );
        assert!(calls[1].starts_with("fetch http://127.0.0.1:"), "{calls:?}");
        assert!(
            calls.iter().all(|call| call.ends_with("/self-check")),
            "{calls:?}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    fn assert_node_run(run: &RicRun) {
        for (index, response) in run.responses.iter().enumerate() {
            assert_eq!(response["functionName"], "fn");
            assert_eq!(response["functionVersion"], "$LATEST");
            assert_eq!(response["memoryLimitInMB"], "256");
            assert_eq!(response["logGroupName"], "/aws/lambda/fn");
            assert_eq!(response["logStreamName"], "2024/01/01/[$LATEST]abc");
            assert_eq!(response["callbackWaitsForEmptyEventLoop"], true);
            assert_eq!(response["awsRequestId"], run.request_ids[index]);
            assert_eq!(response["invokedFunctionArn"], RIC_ARN);
            assert_eq!(response["remainingPositive"], true);
            assert_eq!(response["trace"], RIC_TRACES[index]);
        }
        for (index, logs) in run.logs.iter().enumerate() {
            let n = index + 1;
            for line in [
                format!("import-time stream {n}\n"),
                format!("console {n}\n"),
            ] {
                assert!(
                    logs.contains(&line),
                    "invocation {n} missing {line:?}: {logs:?}"
                );
            }
        }
        assert_reported_error(&run.error, "boom 3");
    }

    const NODE_SLOW_IMPORT: &str = "await new Promise((resolve) => setTimeout(resolve, 300));\n\
        console.log('init output');\n";

    /// Every AWS module layout resolves, and Init (here a 300 ms top-level await) completes
    /// before the first `next`.
    #[tokio::test]
    async fn node_ric_resolves_module_layouts_during_init() {
        let Some(node) = find_host_executable("node") else {
            return;
        };
        let esm = NODE_HANDLER.replace("exports.handler =", "export const handler =");
        let esm_slow = format!("{NODE_SLOW_IMPORT}{esm}");
        let nested_handler =
            format!("{NODE_HANDLER}\nexports.handlers = {{ main: exports.handler }};\n");
        let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
            ("app.handler", vec![("app.js", NODE_HANDLER)]),
            (
                "app.handler",
                vec![
                    ("app.js", esm.as_str()),
                    ("package.json", r#"{"type":"module"}"#),
                ],
            ),
            ("index.handler", vec![("index.mjs", esm_slow.as_str())]),
            ("app.handler", vec![("app.cjs", NODE_HANDLER)]),
            // The module name ends at the first dot; the rest is a property path.
            (
                "src/index.handlers.main",
                vec![("src/index.js", nested_handler.as_str())],
            ),
            // `.js` wins over `.mjs` and `.cjs`, as in the AWS lookup order.
            (
                "app.handler",
                vec![
                    ("app.js", NODE_HANDLER),
                    ("app.mjs", "throw new Error('wrong file');"),
                    ("app.cjs", "throw new Error('wrong file');"),
                ],
            ),
            (
                "src/nested/app.handler",
                vec![
                    ("src/nested/app.js", esm.as_str()),
                    ("src/package.json", r#"{"type":"module"}"#),
                    ("package.json", r#"{"type":"commonjs"}"#),
                ],
            ),
            ("./src/app.handler", vec![("src/app.js", NODE_HANDLER)]),
            // The extensionless path loads a directory's `index.js`.
            ("lib.handler", vec![("lib/index.js", NODE_HANDLER)]),
            // Node resolution finds a `node_modules` package through its `main`.
            (
                "pkg.handler",
                vec![
                    ("node_modules/pkg/package.json", r#"{"main":"main.js"}"#),
                    ("node_modules/pkg/main.js", NODE_HANDLER),
                ],
            ),
        ];
        for (handler, files) in cases {
            let base = temp();
            let task = base.join("task");
            for (name, contents) in &files {
                write_file(&task.join(name), contents.as_bytes());
            }
            let script = base.join("bootstrap");
            write_file(&script, NODE_API_FIXTURE.as_bytes());
            let run = run_ric(&node, &script, handler, &task).await;
            assert_node_run(&run);
            if files[0].0 == "index.mjs" {
                assert!(
                    run.init >= std::time::Duration::from_millis(300),
                    "{:?}",
                    run.init
                );
                assert!(
                    run.init_logs.ends_with("\tundefined\tINFO\tinit output\n"),
                    "{:?}",
                    run.init_logs
                );
                assert_eq!(run.init_logs.lines().count(), 1, "{:?}", run.init_logs);
                assert!(!run.logs[0].contains("init output"), "{:?}", run.logs[0]);
            }
            let _ = fs::remove_dir_all(&base);
        }
    }

    /// An absolute module root (a layer under `/opt`) resolves outside the task root, and the
    /// package.json `type` lookup stops at `node_modules`, as in the AWS client.
    #[tokio::test]
    async fn node_ric_resolves_absolute_module_root() {
        let Some(node) = find_host_executable("node") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        fs::create_dir_all(&task).unwrap();
        let package = base.join("opt/nodejs/node_modules/x");
        write_file(&package.join("handler.js"), NODE_HANDLER.as_bytes());
        // Above `node_modules`: must not turn the CommonJS handler into ESM.
        write_file(
            &base.join("opt/nodejs/package.json"),
            br#"{"type":"module"}"#,
        );
        let script = base.join("bootstrap");
        write_file(&script, NODE_API_FIXTURE.as_bytes());
        let handler = format!("{}/handler.handler", package.display());
        let run = run_ric(&node, &script, &handler, &task).await;
        assert_node_run(&run);
        let _ = fs::remove_dir_all(&base);
    }

    /// Run the extension supervisor on the host with one extension and a runtime (shell
    /// scripts) against a real Runtime API, and return the classified Init failure once the
    /// supervisor has exited.
    async fn run_supervisor(
        bash: &Path,
        runtime: &str,
        extension: &str,
    ) -> crate::runtime_api::InitError {
        use crate::runtime_api::InvocationBroker;
        use std::sync::Arc;

        let base = temp();
        let extensions = base.join("extensions");
        for (path, body) in [
            (extensions.join("ext"), extension),
            (base.join("runtime"), runtime),
        ] {
            write_file(&path, format!("#!{}\n{body}\n", bash.display()).as_bytes());
            make_executable(&path);
        }
        let supervisor = base.join("supervisor");
        let script = EXTENSION_SUPERVISOR
            .replace("/opt/extensions", extensions.to_str().unwrap())
            .replace(
                "/tmp/.locallycloud-extension-shutdown",
                base.join("shutdown").to_str().unwrap(),
            );
        write_file(&supervisor, script.as_bytes());

        let broker = Arc::new(InvocationBroker::new());
        broker
            .discover_expected_extensions(RIC_KEY, vec!["ext".into()], "fn", "$LATEST", "h")
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = crate::runtime_api_server::router(broker.clone());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let mut child = Command::new(bash)
            .arg(&supervisor)
            .arg(base.join("runtime"))
            .env("AWS_LAMBDA_RUNTIME_API", format!("{addr}/e/{RIC_KEY}"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // The supervisor reads the report's response before it terminates the others.
        let status = wait_exit(&mut child, std::time::Duration::from_secs(10)).await;
        assert!(status.success(), "{status}");
        assert!(broker.init_failed(RIC_KEY));
        let _ = fs::remove_dir_all(&base);
        broker
            .take_init_error(RIC_KEY)
            .expect("supervisor reported the exit")
    }

    #[tokio::test]
    async fn extension_supervisor_reports_which_process_exited() {
        let Some(bash) = find_host_executable("bash") else {
            return;
        };
        let crashed = run_supervisor(&bash, "exec sleep 30", "exit 3").await;
        assert_eq!(crashed.error_type, "Extension.Crash");
        let crashed = run_supervisor(&bash, "exit 1", "exec sleep 30").await;
        assert_eq!(crashed.error_type, "Runtime.ExitError");
        let payload: serde_json::Value = serde_json::from_slice(&crashed.payload).unwrap();
        assert_eq!(payload["errorType"], "Runtime.ExitError");
    }

    #[tokio::test]
    async fn node_ric_reports_typed_init_errors() {
        let Some(node) = find_host_executable("node") else {
            return;
        };
        const NESTED_EXPORTS: &str = "exports.handlers = { main: async () => 'ok' };\n";
        let cases = [
            (
                "missing.handler",
                vec![("app.js", NODE_HANDLER)],
                "Runtime.ImportModuleError",
                "Error: Cannot find module 'missing'",
            ),
            (
                "app.nothing",
                vec![("app.js", NODE_HANDLER)],
                "Runtime.HandlerNotFound",
                "app.nothing is undefined or not exported",
            ),
            (
                "app.handlers.missing",
                vec![("app.js", NESTED_EXPORTS)],
                "Runtime.HandlerNotFound",
                "app.handlers.missing is undefined or not exported",
            ),
            (
                "app.handlers",
                vec![("app.js", NESTED_EXPORTS)],
                "Runtime.HandlerNotFound",
                "app.handlers is not a function",
            ),
            // `app.v2.handler` is module `app`, not `app.v2`.
            (
                "app.v2.handler",
                vec![("app.v2.js", NODE_HANDLER)],
                "Runtime.ImportModuleError",
                "Error: Cannot find module 'app'",
            ),
            (
                "nodot",
                vec![("app.js", NODE_HANDLER)],
                "Runtime.MalformedHandlerName",
                "Bad handler",
            ),
            (
                "app.handler",
                vec![("app.mjs", "export const handler = ;")],
                "Runtime.UserCodeSyntaxError",
                "SyntaxError: ",
            ),
            // Any `..` is rejected with the AWS message, even when it would stay inside.
            (
                "../escape.handler",
                vec![("app.js", NODE_HANDLER)],
                "Runtime.MalformedHandlerName",
                "'../escape.handler' is not a valid handler name. Use absolute paths when specifying root directories in handler names.",
            ),
            (
                "src/../app.handler",
                vec![("app.js", NODE_HANDLER)],
                "Runtime.MalformedHandlerName",
                "is not a valid handler name",
            ),
        ];
        for (handler, files, error_type, message) in cases {
            let base = temp();
            let task = base.join("task");
            for (name, contents) in &files {
                write_file(&task.join(name), contents.as_bytes());
            }
            let script = base.join("bootstrap");
            write_file(&script, NODE_API_FIXTURE.as_bytes());
            let (error, payload, logs) = run_ric_init_failure(&node, &script, handler, &task).await;
            assert_eq!(error.error_type, error_type, "{handler}");
            assert_eq!(payload["errorType"], error_type, "{handler}");
            assert!(
                payload["errorMessage"].as_str().unwrap().contains(message),
                "{handler}: {payload}"
            );
            assert!(payload["stackTrace"].is_array());
            assert!(
                logs.contains("\tundefined\tERROR\tUncaught Exception \t{"),
                "{handler}: {logs:?}"
            );
            assert!(logs.contains(error_type), "{handler}: {logs:?}");
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[tokio::test]
    async fn python_ric_imports_during_init_and_reports_typed_errors() {
        let Some(python) = find_host_executable("python3") else {
            return;
        };
        let ric = PYTHON_API_FIXTURE.replacen("__PYTHON__", python.to_str().unwrap(), 1);

        // Init (a 300 ms import) completes before the first `next`; nested paths resolve.
        let base = temp();
        let task = base.join("task");
        let slow = format!("import time\ntime.sleep(0.3)\nprint('init output')\n{PYTHON_HANDLER}");
        write_file(&task.join("src/app.py"), slow.as_bytes());
        let script = base.join("bootstrap");
        write_file(&script, ric.as_bytes());
        let run = run_ric(&python, &script, "src/app.handler", &task).await;
        assert!(
            run.init >= std::time::Duration::from_millis(300),
            "{:?}",
            run.init
        );
        assert_eq!(run.init_logs, "init output\n");
        assert_eq!(run.responses[0]["function_name"], "fn");
        assert!(!run.logs[0].contains("init output"));
        assert!(
            run.logs[2]
                .contains("[ERROR] ValueError: boom 3\nTraceback (most recent call last):\n"),
            "{:?}",
            run.logs[2]
        );
        let _ = fs::remove_dir_all(&base);

        for (handler, error_type, message) in [
            (
                "missing.handler",
                "Runtime.ImportModuleError",
                "Unable to import module 'missing': No module named 'missing'",
            ),
            (
                "broken.handler",
                "Runtime.UserCodeSyntaxError",
                "Syntax error in module 'broken'",
            ),
            (
                "nodot",
                "Runtime.MalformedHandlerName",
                "Bad handler 'nodot'",
            ),
            (
                "../app.handler",
                "Runtime.MalformedHandlerName",
                "Bad handler '../app.handler'",
            ),
        ] {
            let base = temp();
            let task = base.join("task");
            write_file(&task.join("app.py"), PYTHON_HANDLER.as_bytes());
            write_file(&task.join("broken.py"), b"def handler(:\n");
            let script = base.join("bootstrap");
            write_file(&script, ric.as_bytes());
            let (error, payload, logs) =
                run_ric_init_failure(&python, &script, handler, &task).await;
            assert_eq!(error.error_type, error_type, "{handler}");
            assert_eq!(payload["errorType"], error_type, "{handler}");
            assert!(
                payload["errorMessage"]
                    .as_str()
                    .unwrap()
                    .starts_with(message),
                "{handler}: {payload}"
            );
            assert!(
                logs.starts_with(&format!("[ERROR] {error_type}: {message}")),
                "{handler}: {logs:?}"
            );
            let _ = fs::remove_dir_all(&base);
        }
    }

    /// A missing handler attribute does not fail Python Init: every invocation fails with
    /// `Runtime.HandlerNotFound`, as the Lambda Python runtime does.
    #[tokio::test]
    async fn python_ric_missing_handler_fails_each_invocation() {
        let Some(python) = find_host_executable("python3") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.py"), PYTHON_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        let ric = PYTHON_API_FIXTURE.replacen("__PYTHON__", python.to_str().unwrap(), 1);
        write_file(&script, ric.as_bytes());
        let spawned = tokio::time::Instant::now();
        let (broker, mut child) = spawn_ric(&python, &script, "app.missing", &task).await;
        broker
            .wait_init_ready(RIC_KEY, spawned + std::time::Duration::from_secs(30))
            .await
            .unwrap();
        let (request_id, rx) = broker.submit(RIC_KEY, b"{}".to_vec(), RIC_ARN, 30_000);
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), rx)
            .await
            .unwrap()
            .unwrap();
        let Outcome::Error { payload, .. } = outcome else {
            panic!("expected function error, got {outcome:?}");
        };
        let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(payload["errorType"], "Runtime.HandlerNotFound");
        assert_eq!(
            payload["errorMessage"],
            "Handler 'missing' missing on module 'app'"
        );
        let logs = broker.take_logs(&request_id).unwrap().concat();
        assert!(
            logs.starts_with(
                "[ERROR] Runtime.HandlerNotFound: Handler 'missing' missing on module 'app'\n"
            ),
            "{logs:?}"
        );
        broker.stop(RIC_KEY);
        assert!(wait_exit(&mut child, std::time::Duration::from_secs(5))
            .await
            .success());
        let _ = fs::remove_dir_all(&base);
    }

    /// Start a RIC, finish Init, and run one invocation per payload in the same process.
    /// Returns the outcomes, request ids, per-invocation logs and Init output; the runtime
    /// must still be running (and exit cleanly on 204) after the last invocation.
    async fn run_ric_events(
        interpreter: &Path,
        script: &Path,
        handler: &str,
        task: &Path,
        events: &[&str],
    ) -> (Vec<Outcome>, Vec<String>, Vec<String>, String) {
        use std::time::Duration;

        let spawned = tokio::time::Instant::now();
        let (broker, mut child) = spawn_ric(interpreter, script, handler, task).await;
        broker
            .wait_init_ready(RIC_KEY, spawned + Duration::from_secs(30))
            .await
            .expect("runtime finished Init");
        let init_logs = broker.take_init_logs(RIC_KEY).unwrap_or_default().concat();
        let (mut outcomes, mut request_ids, mut logs) = (Vec::new(), Vec::new(), Vec::new());
        for event in events {
            let (request_id, rx) =
                broker.submit(RIC_KEY, event.as_bytes().to_vec(), RIC_ARN, 30_000);
            let outcome = tokio::time::timeout(Duration::from_secs(30), rx)
                .await
                .expect("runtime responded")
                .unwrap();
            assert!(child.try_wait().unwrap().is_none(), "runtime exited");
            logs.push(broker.take_logs(&request_id).unwrap_or_default().concat());
            outcomes.push(outcome);
            request_ids.push(request_id);
        }
        broker.stop(RIC_KEY);
        assert!(wait_exit(&mut child, Duration::from_secs(5))
            .await
            .success());
        (outcomes, request_ids, logs, init_logs)
    }

    /// A handler that raises on every call is reported without a fault, and the runtime
    /// keeps its module state across invocations (no new Init).
    #[tokio::test]
    async fn rics_keep_module_state_after_handler_errors() {
        let mut runtimes = Vec::new();
        if let Some(python) = find_host_executable("python3") {
            let ric = PYTHON_API_FIXTURE.replacen("__PYTHON__", python.to_str().unwrap(), 1);
            let code = "calls = 0\n\ndef handler(event, context):\n    global calls\n    calls += 1\n    raise ValueError(\"call {}\".format(calls))\n";
            runtimes.push((python, ric, "app.py", code));
        }
        if let Some(node) = find_host_executable("node") {
            let code = "let calls = 0;\nexports.handler = async () => { calls += 1; throw new Error(`call ${calls}`); };\n";
            runtimes.push((node, NODE_API_FIXTURE.to_owned(), "app.js", code));
        }
        for (interpreter, ric, file, code) in runtimes {
            let base = temp();
            let task = base.join("task");
            write_file(&task.join(file), code.as_bytes());
            let script = base.join("bootstrap");
            write_file(&script, ric.as_bytes());
            let (outcomes, _, _, _) =
                run_ric_events(&interpreter, &script, "app.handler", &task, &["{}"; 3]).await;
            for (index, outcome) in outcomes.iter().enumerate() {
                assert_reported_error(outcome, &format!("call {}", index + 1));
            }
            let _ = fs::remove_dir_all(&base);
        }
    }

    const NODE_CONSOLE_HANDLER: &str = r#"const { Console } = require('node:console');
// Powertools Logger and Metrics print through their own Console on process.stdout.
const powertools = new Console({ stdout: process.stdout, stderr: process.stderr });
console.log('init', 1);
exports.handler = async (event) => {
  console.log('log %d', 7, { a: 1 });
  console.info('info');
  console.warn('warn');
  console.error('error');
  console.debug('debug');
  console.trace('trace');
  console.fatal('fatal');
  console.log('multi\nline');
  powertools.log(JSON.stringify({ level: 'INFO', message: 'powertools' }));
  process.stdout.write('raw stdout\n');
  if (event.fail) throw new Error('boom');
  return 'ok';
};
"#;

    /// `console.*` lines carry the AWS text prefix with the current request id; Powertools'
    /// own `Console` and direct stream writes stay raw.
    #[tokio::test]
    async fn node_ric_prefixes_console_like_aws() {
        let Some(node) = find_host_executable("node") else {
            return;
        };
        let base = temp();
        let task = base.join("task");
        write_file(&task.join("app.js"), NODE_CONSOLE_HANDLER.as_bytes());
        let script = base.join("bootstrap");
        write_file(&script, NODE_API_FIXTURE.as_bytes());
        let (outcomes, request_ids, logs, init_logs) = run_ric_events(
            &node,
            &script,
            "app.handler",
            &task,
            &["{}", r#"{"fail":true}"#],
        )
        .await;
        assert_eq!(outcomes[0], Outcome::Success(br#""ok""#.to_vec()));
        assert_reported_error(&outcomes[1], "boom");

        let prefixed = |line: &str| -> Option<(String, String, String)> {
            let mut fields = line.splitn(4, '\t');
            let time = fields.next()?;
            // `2024-01-01T00:00:00.000Z`
            let is_time = time.len() == 24 && time.ends_with('Z') && time.as_bytes()[10] == b'T';
            is_time.then_some(())?;
            Some((
                fields.next()?.to_owned(),
                fields.next()?.to_owned(),
                fields.next()?.to_owned(),
            ))
        };
        assert_eq!(
            prefixed(init_logs.trim_end()),
            Some(("undefined".into(), "INFO".into(), "init 1".into())),
            "{init_logs:?}"
        );
        for (logs, request_id) in logs.iter().zip(&request_ids) {
            let lines: Vec<&str> = logs.lines().collect();
            let expected = [
                ("INFO", "log 7 { a: 1 }"),
                ("INFO", "info"),
                ("WARN", "warn"),
                ("ERROR", "error"),
                ("DEBUG", "debug"),
                ("TRACE", "trace"),
                ("FATAL", "fatal"),
                ("INFO", "multi"),
            ];
            for (line, (level, message)) in lines.iter().zip(expected) {
                assert_eq!(
                    prefixed(line),
                    Some((request_id.clone(), level.into(), message.into())),
                    "{logs:?}"
                );
            }
            assert_eq!(lines[8], "line", "{logs:?}");
            assert_eq!(
                lines[9], r#"{"level":"INFO","message":"powertools"}"#,
                "{logs:?}"
            );
            assert_eq!(lines[10], "raw stdout", "{logs:?}");
        }
        assert!(
            logs[1].contains(&format!("\t{}\tERROR\tInvoke Error \t{{", request_ids[1])),
            "{:?}",
            logs[1]
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn custom_runtime_without_bootstrap_is_rejected() {
        let base = temp();
        let code = base.join("code");
        write_file(&code.join("main"), b"x\n");
        let dest = base.join("rootfs");
        let err = build_rootfs(&dest, Some("provided.al2"), &code, &[]).unwrap_err();
        assert!(matches!(err, LambdaError::InvalidParameterValue(_)));
        let _ = fs::remove_dir_all(&base);
    }
}
