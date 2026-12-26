//! Runs an explicitly installed Amplify backend pack in a private OCI network.
use std::{
    collections::HashMap,
    fs::File,
    io,
    os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};

use http::Uri;
use locallycloud_compute::{
    private_dir,
    runtime::{ComputeRuntime, RuntimeError, TaskMount, TaskSpec, TaskState, TaskUser},
    runtime_pack::{RuntimePack, RuntimePacks, AMPLIFY_BACKEND_RUNTIME},
    youki::YoukiRuntime,
};
use locallycloud_state::{StateCipher, StateDb, StateLease};
use serde::{Deserialize, Serialize};
use tokio::{
    fs,
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::TcpStream,
    sync::{OnceCell, OwnedSemaphorePermit, Semaphore},
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

mod migrations;
pub(super) use migrations::{
    valid_migration_filename, MigrationError, MigrationFailure, MigrationProgress,
};

const SERVICE: &str = "amplifygen3";
const TASK_PREFIX: &str = "amplifygen3-backend-";
const LOCAL_HOST: &str = "localhost";
const GATEWAY_PORT: u16 = 8443;
const DATABASE_PORT: u16 = 5432;
const DATABASE_NAME: &str = "amplify";
const DATABASE_LOGIN: &str = "amplify";
const DB_MOUNT: &str = "/var/lib/postgresql/data";
const DB_SOCKET_MOUNT: &str = "/run/postgresql";
const CONFIG_MOUNT: &str = "/app/amplify.jsonc";
const LOG_MOUNT: &str = "/var/log/amplify";
const TELEMETRY_FILES: [&str; 2] = ["backend-access-log.ndjson", "database-log.ndjson"];
const NULL_DEVICE: &str = "/dev/null";
const GUEST_HOME: &str = "/home/amplify";
const REST_LOGIN: &str = "authenticator";
const AUTH_LOGIN: &str = "amplify_auth";
const WORKLOAD: &str = "guest";
const ACTIVE_WORKLOADS: &str = ".active";
const METADATA: &str = "backend.enc";
const MAX_METADATA: u64 = 4096;
const MAX_LIVE: usize = 4;
const MAX_PENDING: usize = 32;
const MEMORY_MB: u32 = 768;
const START_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const HEALTH_TIMEOUT: Duration = Duration::from_secs(18);
const HEALTH_INTERVAL: Duration = Duration::from_millis(200);
const MAX_HEALTH_STATUS: u64 = 1024;
const MAX_ORIGIN: usize = 256;
const GUEST_CONFIG: &[u8] = br#"{"name":"locallycloud-backend","backend":{"auth":{"emailAndPassword":{"enabled":true,"requireEmailVerification":false}}}}"#;
const AMPLIFY_USER: TaskUser = TaskUser { uid: 999, gid: 999 };

#[derive(Clone, Copy, Debug)]
pub(super) enum BackendFailure {
    Unavailable,
    Pack,
    Missing,
    Busy,
    InvalidOrigin,
    Storage,
    Startup,
    Cleanup,
}

impl BackendFailure {
    pub(super) fn message(self) -> &'static str {
        match self {
            Self::Unavailable => "A rootless OCI runtime is required for Amplify backends",
            Self::Pack => "Install the amplifygen3-backend runtime pack first",
            Self::Missing => "The Amplify backend environment does not exist",
            Self::Busy => "The local Amplify backend capacity has been reached",
            Self::InvalidOrigin => "The Amplify backend endpoint is invalid",
            Self::Storage => "Could not prepare private Amplify backend storage",
            Self::Startup => "The Amplify backend gateway could not start",
            Self::Cleanup => "Could not stop the Amplify backend gateway safely",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Settings {
    origin: String,
    db_password: String,
    auth_secret: String,
}

impl Drop for Settings {
    fn drop(&mut self) {
        self.db_password.zeroize();
        self.auth_secret.zeroize();
    }
}

/// Capacity is charged only while the durable environment's workload is live.
struct Guest {
    _pack: Arc<RuntimePack>,
    uses: Arc<()>,
    last_used: Instant,
}

/// A socket opened directly inside the OCI network namespace. Holding it keeps the
/// workload ineligible for capacity eviction until the last consumer drops the socket.
pub(super) struct BackendConnection {
    socket: TcpStream,
    _use: Arc<()>,
    _admission: OwnedSemaphorePermit,
}

impl AsyncRead for BackendConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buffer)
    }
}

impl AsyncWrite for BackendConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.socket).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

pub struct BackendRuntime {
    oci: OnceCell<YoukiRuntime>,
    packs: Arc<RuntimePacks>,
    work: PathBuf,
    cipher: Arc<StateCipher>,
    root_lease: OnceCell<StateLease>,
    recovered: OnceCell<()>,
    lifecycle: Semaphore,
    admission: Arc<Semaphore>,
    live: Mutex<HashMap<Uuid, Guest>>,
    migration_gates: Mutex<HashMap<Uuid, Weak<Semaphore>>>,
}

impl BackendRuntime {
    pub fn new(packs: Arc<RuntimePacks>, work: PathBuf, cipher: Arc<StateCipher>) -> Self {
        Self {
            oci: OnceCell::new(),
            packs,
            work,
            cipher,
            root_lease: OnceCell::new(),
            recovered: OnceCell::new(),
            lifecycle: Semaphore::new(1),
            admission: Arc::new(Semaphore::new(MAX_PENDING)),
            live: Mutex::new(HashMap::new()),
            migration_gates: Mutex::new(HashMap::new()),
        }
    }

    pub(super) async fn provision(
        self: &Arc<Self>,
        id: Uuid,
        origin: &str,
    ) -> Result<(), BackendFailure> {
        validate_origin(origin)?;
        let runtime = self.clone();
        let origin = origin.to_owned();
        let pending = self.admit()?;
        // Retain the lifecycle permit through cancellation of an API request.
        tokio::spawn(async move {
            let _pending = pending;
            let _operation = runtime.operation().await?;
            let oci = runtime.prepare().await?;
            let dir = runtime.directory(id);
            if fs::symlink_metadata(&dir).await.is_ok() {
                return Err(BackendFailure::Storage);
            }
            runtime.create_storage(id, origin).await?;
            if let Err(error) = runtime.start(oci, id).await {
                // Preserve a workload that could not be stopped for verified recovery.
                if runtime.clean(oci, id).await.is_ok() {
                    runtime.remove_storage(id).await?;
                }
                return Err(error);
            }
            runtime.stop(oci, id).await
        })
        .await
        .map_err(|_| BackendFailure::Startup)?
    }

    pub(super) async fn connect(
        self: &Arc<Self>,
        id: Uuid,
        pending: OwnedSemaphorePermit,
    ) -> Result<BackendConnection, BackendFailure> {
        let runtime = self.clone();
        tokio::spawn(async move {
            let _operation = runtime.operation().await?;
            let oci = runtime.prepare().await?;
            // A connection only attaches to an existing generation. Removing that
            // generation cannot be undone by an authorized request already in flight.
            if !has_directory(&runtime.directory(id)).await? {
                return Err(BackendFailure::Missing);
            }
            let scoped = runtime.scoped_oci(oci, id);
            let task = task_id(id);
            if !matches!(scoped.task_state(&task).await, Ok(TaskState::Running)) {
                runtime.clean(oci, id).await?;
                runtime.start(oci, id).await?;
            }
            let usage = {
                let mut live = runtime.live.lock().map_err(|_| BackendFailure::Startup)?;
                let guest = live.get_mut(&id).ok_or(BackendFailure::Startup)?;
                guest.last_used = Instant::now();
                guest.uses.clone()
            };
            let socket = scoped
                .connect_isolated_tcp(&task, GATEWAY_PORT, CONNECT_TIMEOUT)
                .await
                .map_err(|_| BackendFailure::Startup)?;
            Ok(BackendConnection {
                socket,
                _use: usage,
                _admission: pending,
            })
        })
        .await
        .map_err(|_| BackendFailure::Startup)?
    }

    pub(super) async fn delete(self: &Arc<Self>, id: Uuid) -> Result<(), BackendFailure> {
        let runtime = self.clone();
        let pending = self.admit()?;
        tokio::spawn(async move {
            let _pending = pending;
            let _migration = runtime
                .migration_gate(id)?
                .acquire_owned()
                .await
                .map_err(|_| BackendFailure::Cleanup)?;
            let _operation = runtime.operation().await?;
            // Absent generations are safe to retry even on a host without OCI installed.
            if !has_directory(&runtime.directory(id)).await? {
                return Ok(());
            }
            runtime.lock_root().await?;
            if has_directory(&runtime.workload(id)).await? {
                let oci = runtime.compute().await?;
                runtime.stop(oci, id).await?;
            }
            runtime.remove_storage(id).await
        })
        .await
        .map_err(|_| BackendFailure::Cleanup)?
    }

    pub async fn shutdown(&self) {
        let Ok(_operation) = self.operation().await else {
            return;
        };
        self.lifecycle.close();
        let Some(oci) = self.oci.get() else {
            return;
        };
        let ids: Vec<_> = match self.live.lock() {
            Ok(live) => live.keys().copied().collect(),
            Err(_) => return,
        };
        for id in ids {
            if self.stop(oci, id).await.is_err() {
                tracing::warn!(service = SERVICE, cause_code = "backend_shutdown_failed");
            }
        }
    }

    pub(super) fn admit(&self) -> Result<OwnedSemaphorePermit, BackendFailure> {
        self.admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| BackendFailure::Busy)
    }

    async fn operation(&self) -> Result<tokio::sync::SemaphorePermit<'_>, BackendFailure> {
        self.lifecycle
            .acquire()
            .await
            .map_err(|_| BackendFailure::Unavailable)
    }

    fn directory(&self, id: Uuid) -> PathBuf {
        self.work.join(id.simple().to_string())
    }

    fn workload(&self, id: Uuid) -> PathBuf {
        self.directory(id).join(WORKLOAD)
    }

    fn active_directory(&self) -> PathBuf {
        self.work.join(ACTIVE_WORKLOADS)
    }

    fn active_marker(&self, id: Uuid) -> PathBuf {
        self.active_directory().join(id.simple().to_string())
    }

    fn scoped_oci(&self, oci: &YoukiRuntime, id: Uuid) -> YoukiRuntime {
        oci.clone().with_bundle_root(self.workload(id).join("oci"))
    }

    async fn lock_root(&self) -> Result<(), BackendFailure> {
        let work = self.work.clone();
        self.root_lease
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || StateDb::lock_directory(&work))
                    .await
                    .map_err(|_| BackendFailure::Storage)?
                    .map_err(|_| BackendFailure::Storage)
            })
            .await
            .map(|_| ())
    }

    async fn compute(&self) -> Result<&YoukiRuntime, BackendFailure> {
        super::oci::discover(&self.oci, YoukiRuntime::discover)
            .await
            .map_err(|_| BackendFailure::Unavailable)
    }

    async fn prepare(&self) -> Result<&YoukiRuntime, BackendFailure> {
        let oci = self.compute().await?;
        self.lock_root().await?;
        self.recovered
            .get_or_try_init(|| async { self.recover(oci).await })
            .await?;
        Ok(oci)
    }

    async fn recover(&self, oci: &YoukiRuntime) -> Result<(), BackendFailure> {
        let active = self.active_directory();
        let work = self.work.clone();
        let prepare = active.clone();
        tokio::task::spawn_blocking(move || {
            private_dir::ensure(&prepare)?;
            File::open(work)?.sync_all()
        })
        .await
        .map_err(|_| BackendFailure::Storage)?
        .map_err(|_| BackendFailure::Storage)?;
        let mut markers = fs::read_dir(active)
            .await
            .map_err(|_| BackendFailure::Storage)?;
        while let Some(entry) = markers
            .next_entry()
            .await
            .map_err(|_| BackendFailure::Storage)?
        {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Ok(id) = Uuid::parse_str(name) else {
                continue;
            };
            if id.simple().to_string() == name {
                self.clean(oci, id).await?;
            }
        }
        Ok(())
    }

    async fn mark_active(&self, id: Uuid) -> Result<(), BackendFailure> {
        let marker = self.active_marker(id);
        let active = self.active_directory();
        tokio::task::spawn_blocking(move || {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?
                .sync_all()?;
            File::open(active)?.sync_all()
        })
        .await
        .map_err(|_| BackendFailure::Storage)?
        .map_err(|_| BackendFailure::Storage)
    }

    async fn start(&self, oci: &YoukiRuntime, id: Uuid) -> Result<(), BackendFailure> {
        let settings = self.load_settings(id).await?;
        self.make_room(oci).await?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            value => value,
        };
        let pack = self
            .packs
            .load(AMPLIFY_BACKEND_RUNTIME, architecture)
            .await
            .map_err(|_| BackendFailure::Pack)?;
        let workload = self.workload(id);
        let directory = self.directory(id);
        let pack_for_layout = pack.clone();
        let layout = tokio::task::spawn_blocking(move || {
            prepare_layout(&workload, &directory, &pack_for_layout)
        })
        .await
        .map_err(|_| BackendFailure::Storage)?
        .map_err(|_| BackendFailure::Storage)?;
        let task = task_id(id);
        let spec = TaskSpec {
            mounts: layout.mounts,
            user: Some(AMPLIFY_USER),
            name: task.clone(),
            image: layout.image,
            command: pack.command(AMPLIFY_BACKEND_RUNTIME, None),
            working_dir: None,
            env: environment(&pack, &settings),
            memory_mb: MEMORY_MB,
            vcpu_count: 1,
        };
        // Record ownership durably before the launch so recovery scales with active
        // guests. If a failed launch cannot be reconciled, retain its pack lease
        // and keep it charged against the compute cap.
        self.mark_active(id).await?;
        self.live
            .lock()
            .map_err(|_| BackendFailure::Startup)?
            .insert(
                id,
                Guest {
                    _pack: pack,
                    uses: Arc::new(()),
                    last_used: Instant::now(),
                },
            );
        let scoped = self.scoped_oci(oci, id);
        let result = async {
            scoped
                .start_isolated_service(&task, &spec, GATEWAY_PORT, START_TIMEOUT)
                .await
                .map_err(|_| BackendFailure::Startup)?;
            wait_healthy(&scoped, &task).await
        }
        .await;
        if result.is_err() {
            self.clean(oci, id).await?;
        }
        result
    }

    async fn make_room(&self, oci: &YoukiRuntime) -> Result<(), BackendFailure> {
        let idle = {
            let live = self.live.lock().map_err(|_| BackendFailure::Startup)?;
            if live.len() < MAX_LIVE {
                return Ok(());
            }
            live.iter()
                .filter(|(id, guest)| {
                    Arc::strong_count(&guest.uses) == 1 && !self.migration_in_progress(**id)
                })
                .min_by_key(|(_, guest)| guest.last_used)
                .map(|(id, _)| *id)
        };
        self.stop(oci, idle.ok_or(BackendFailure::Busy)?).await
    }

    async fn stop(&self, oci: &YoukiRuntime, id: Uuid) -> Result<(), BackendFailure> {
        let scoped = self.scoped_oci(oci, id);
        let task = task_id(id);
        if matches!(scoped.task_state(&task).await, Ok(TaskState::Running))
            && scoped.interrupt_task(&task).await.is_ok()
        {
            let _ = timeout(STOP_TIMEOUT, async {
                while matches!(scoped.task_state(&task).await, Ok(TaskState::Running)) {
                    sleep(HEALTH_INTERVAL).await;
                }
            })
            .await;
        }
        self.clean(oci, id).await
    }

    async fn clean(&self, oci: &YoukiRuntime, id: Uuid) -> Result<(), BackendFailure> {
        let workload = self.workload(id);
        if has_directory(&self.directory(id)).await? && has_directory(&workload).await? {
            let scoped = self.scoped_oci(oci, id);
            let task = task_id(id);
            match scoped.task_state(&task).await {
                Ok(_) => scoped
                    .release_task(&task)
                    .await
                    .map_err(|_| BackendFailure::Cleanup)?,
                Err(RuntimeError::TaskNotFound { .. }) => {
                    if !scoped
                        .reconcile_orphaned_task(&task)
                        .await
                        .map_err(|_| BackendFailure::Cleanup)?
                    {
                        return Err(BackendFailure::Cleanup);
                    }
                }
                Err(_) => return Err(BackendFailure::Cleanup),
            }
            fs::remove_dir_all(workload)
                .await
                .map_err(|_| BackendFailure::Cleanup)?;
        }
        match fs::remove_file(self.active_marker(id)).await {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(BackendFailure::Cleanup),
        }
        self.live
            .lock()
            .map_err(|_| BackendFailure::Cleanup)?
            .remove(&id);
        Ok(())
    }

    async fn create_storage(&self, id: Uuid, origin: String) -> Result<(), BackendFailure> {
        let dir = self.directory(id);
        let settings = Settings {
            origin,
            db_password: Uuid::new_v4().simple().to_string(),
            auth_secret: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
        };
        let bytes =
            Zeroizing::new(serde_json::to_vec(&settings).map_err(|_| BackendFailure::Storage)?);
        let sealed = self
            .cipher
            .seal(&[SERVICE, "backend", &id.to_string()], &bytes)
            .map_err(|_| BackendFailure::Storage)?;
        let root = self.work.clone();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            fs_create_private(&dir)?;
            let result = (|| -> io::Result<()> {
                fs_create_private(&dir.join("data"))?;
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(dir.join(METADATA))?;
                file.write_all(&sealed)?;
                file.sync_all()?;
                File::open(&dir)?.sync_all()?;
                File::open(root)?.sync_all()
            })();
            if result.is_err() {
                let _ = std::fs::remove_dir_all(dir);
            }
            result
        })
        .await
        .map_err(|_| BackendFailure::Storage)?
        .map_err(|_| BackendFailure::Storage)
    }

    async fn load_settings(&self, id: Uuid) -> Result<Settings, BackendFailure> {
        let dir = self.directory(id);
        if !has_directory(&dir).await? {
            return Err(BackendFailure::Missing);
        }
        let path = dir.join(METADATA);
        let metadata = fs::symlink_metadata(&path)
            .await
            .map_err(|_| BackendFailure::Storage)?;
        if !metadata.is_file() || metadata.len() > MAX_METADATA {
            return Err(BackendFailure::Storage);
        }
        let file = fs::File::open(path)
            .await
            .map_err(|_| BackendFailure::Storage)?;
        let mut bytes = Vec::new();
        file.take(MAX_METADATA + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| BackendFailure::Storage)?;
        if bytes.len() as u64 > MAX_METADATA {
            return Err(BackendFailure::Storage);
        }
        let plaintext = self
            .cipher
            .open(&[SERVICE, "backend", &id.to_string()], &bytes)
            .map_err(|_| BackendFailure::Storage)?;
        let settings: Settings =
            serde_json::from_slice(&plaintext).map_err(|_| BackendFailure::Storage)?;
        validate_origin(&settings.origin)?;
        Ok(settings)
    }

    async fn remove_storage(&self, id: Uuid) -> Result<(), BackendFailure> {
        let dir = self.directory(id);
        if has_directory(&dir).await? {
            fs::remove_dir_all(dir)
                .await
                .map_err(|_| BackendFailure::Cleanup)?;
        }
        Ok(())
    }
}

fn task_id(id: Uuid) -> String {
    format!("{TASK_PREFIX}{}", id.simple())
}

fn fs_create_private(path: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

async fn has_directory(path: &Path) -> Result<bool, BackendFailure> {
    match fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(BackendFailure::Storage),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(BackendFailure::Storage),
    }
}

fn validate_origin(origin: &str) -> Result<(), BackendFailure> {
    let uri: Uri = origin.parse().map_err(|_| BackendFailure::InvalidOrigin)?;
    if uri.scheme_str() != Some("https")
        || uri
            .host()
            .is_none_or(|host| !host.ends_with(".aws.localhost"))
        || origin.len() > MAX_ORIGIN
        || origin.contains('@')
        || uri.path() != "/"
        || uri.query().is_some()
    {
        return Err(BackendFailure::InvalidOrigin);
    }
    Ok(())
}

struct Layout {
    image: String,
    mounts: Vec<TaskMount>,
}

fn prepare_layout(workload: &Path, storage: &Path, pack: &RuntimePack) -> io::Result<Layout> {
    private_dir::ensure(&storage.join("data"))?;
    fs_create_private(workload)?;
    let rootfs = workload.join("rootfs");
    fs_create_private(&rootfs)?;
    pack.install(&rootfs)?;
    let logs = workload.join("logs");
    fs_create_private(&logs)?;
    let telemetry = logs.join("telemetry");
    fs_create_private(&telemetry)?;
    // The dev gateway requires these sinks. Resolve the links inside the guest so
    // it cannot grow or rotate file-backed logs in a long-lived mounted directory.
    for file in TELEMETRY_FILES {
        symlink(NULL_DEVICE, telemetry.join(file))?;
    }
    let config = workload.join("amplify.json");
    std::fs::write(&config, GUEST_CONFIG)?;
    let sockets = workload.join("postgres-sockets");
    fs_create_private(&sockets)?;
    Ok(Layout {
        image: rootfs.to_string_lossy().into_owned(),
        mounts: vec![
            TaskMount {
                source: storage.join("data"),
                destination: DB_MOUNT.into(),
                read_only: false,
            },
            TaskMount {
                source: sockets,
                destination: DB_SOCKET_MOUNT.into(),
                read_only: false,
            },
            TaskMount {
                source: config,
                destination: CONFIG_MOUNT.into(),
                read_only: true,
            },
            TaskMount {
                source: logs,
                destination: LOG_MOUNT.into(),
                read_only: true,
            },
        ],
    })
}

fn environment(pack: &RuntimePack, settings: &Settings) -> HashMap<String, String> {
    // Match the official local launcher. Any forwarded traffic remains outside
    // this adapter so the gateway's development management surface stays private.
    let mut env: HashMap<_, _> = pack.environment.clone().into_iter().collect();
    let postgres_uri = format!(
        "postgresql://{REST_LOGIN}:{}@{LOCAL_HOST}:{DATABASE_PORT}/{DATABASE_NAME}?sslmode=disable",
        settings.db_password.as_str()
    );
    let signing_secrets = serde_json::json!({
        "secrets": [{"version": 2, "value": settings.auth_secret.as_str()}]
    })
    .to_string();
    env.extend([
        ("POSTGRES_DB".into(), DATABASE_NAME.into()),
        ("POSTGRES_USER".into(), DATABASE_LOGIN.into()),
        (
            "POSTGRES_PASSWORD".into(),
            settings.db_password.as_str().into(),
        ),
        ("AUTH_SECRETS".into(), signing_secrets),
        ("EMAIL_PROVIDER".into(), "local".into()),
        ("AMPLIFY_CONFIG_PATH".into(), CONFIG_MOUNT.into()),
        ("AUTH_CONFIG_POINTER".into(), "/backend/auth".into()),
        ("AWS_AMPLIFY_LOCAL_PGDATA".into(), DB_MOUNT.into()),
        ("DB_ENGINE".into(), "local".into()),
        ("DB_ENDPOINT".into(), LOCAL_HOST.into()),
        ("DB_PORT".into(), DATABASE_PORT.to_string()),
        ("DB_NAME".into(), DATABASE_NAME.into()),
        ("PGRST_DB_URI".into(), postgres_uri),
        ("DB_USER".into(), AUTH_LOGIN.into()),
        ("AUTH_BASE_URL".into(), settings.origin.clone()),
        (
            "AWS_AMPLIFY_LOCAL_TRUSTED_ORIGINS".into(),
            settings.origin.clone(),
        ),
        ("LISTEN_PORT".into(), GATEWAY_PORT.to_string()),
        ("LOCAL_GUI_ENABLED".into(), "false".into()),
        ("HOME".into(), GUEST_HOME.into()),
    ]);
    env
}

async fn wait_healthy(oci: &YoukiRuntime, task: &str) -> Result<(), BackendFailure> {
    timeout(HEALTH_TIMEOUT, async {
        while matches!(oci.task_state(task).await, Ok(TaskState::Running)) {
            if healthy(oci, task, "/health").await && healthy(oci, task, "/auth/health").await {
                return Ok(());
            }
            sleep(HEALTH_INTERVAL).await;
        }
        Err(BackendFailure::Startup)
    })
    .await
    .map_err(|_| BackendFailure::Startup)?
}

async fn healthy(oci: &YoukiRuntime, task: &str, endpoint: &str) -> bool {
    matches!(
        timeout(CONNECT_TIMEOUT, async {
            let mut stream = oci.connect_isolated_tcp(task, GATEWAY_PORT, CONNECT_TIMEOUT).await.ok()?;
            let request = format!("GET {endpoint} HTTP/1.1\r\nHost: {LOCAL_HOST}:{GATEWAY_PORT}\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.ok()?;
            let mut line = Vec::new();
            BufReader::new(stream.take(MAX_HEALTH_STATUS)).read_until(b'\n', &mut line).await.ok()?;
            let status = std::str::from_utf8(&line).ok()?.split_ascii_whitespace().nth(1)?;
            Some(status == "200")
        }).await,
        Ok(Some(true))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://amplifygen3-backend-test.aws.localhost:4566";

    #[test]
    fn gateway_trust_requires_a_local_https_origin() {
        assert!(validate_origin(ORIGIN).is_ok());
        for origin in [
            "http://amp.aws.localhost",
            "https://amp.aws.localhost.example",
            "https://user@amp.aws.localhost",
            "https://amp.aws.localhost/auth",
            "https://amp.aws.localhost/?query=1",
        ] {
            assert!(matches!(
                validate_origin(origin),
                Err(BackendFailure::InvalidOrigin)
            ));
        }
    }

    #[tokio::test]
    async fn durable_settings_are_private_and_bound_to_the_backend_generation() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("backend");
        let cipher = Arc::new(StateCipher::with_key(&[9; 32]));
        let packs = Arc::new(RuntimePacks::new(temp.path().join("packs")));
        let runtime = BackendRuntime::new(packs.clone(), root.clone(), cipher.clone());
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        runtime.lock_root().await.unwrap();
        runtime.create_storage(first, ORIGIN.into()).await.unwrap();
        runtime.create_storage(second, ORIGIN.into()).await.unwrap();

        let settings = runtime.load_settings(first).await.unwrap();
        let second_settings = runtime.load_settings(second).await.unwrap();
        assert!(settings.db_password != second_settings.db_password);
        assert!(settings.auth_secret != second_settings.auth_secret);
        let original = fs::read(runtime.directory(first).join(METADATA))
            .await
            .unwrap();
        assert!(cipher
            .open(&[SERVICE, "backend", &second.to_string()], &original)
            .is_err());
        drop(runtime);

        let reopened = BackendRuntime::new(packs, root, cipher);
        reopened.lock_root().await.unwrap();
        let restored = reopened.load_settings(first).await.unwrap();
        assert!(settings.db_password == restored.db_password);
        assert!(settings.auth_secret == restored.auth_secret);
        assert_eq!(restored.origin, ORIGIN);
    }

    #[tokio::test]
    async fn removing_a_generation_is_idempotent_and_leaves_other_storage_intact() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("backend");
        let runtime = Arc::new(BackendRuntime::new(
            Arc::new(RuntimePacks::new(temp.path().join("packs"))),
            root.clone(),
            Arc::new(StateCipher::with_key(&[7; 32])),
        ));
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        runtime.delete(first).await.unwrap();
        assert!(!root.exists());
        runtime.lock_root().await.unwrap();
        runtime.create_storage(first, ORIGIN.into()).await.unwrap();
        runtime.create_storage(second, ORIGIN.into()).await.unwrap();

        runtime.delete(first).await.unwrap();
        runtime.delete(first).await.unwrap();
        assert!(matches!(
            runtime.load_settings(first).await,
            Err(BackendFailure::Missing)
        ));
        assert!(runtime.load_settings(second).await.is_ok());
        assert!(runtime.oci.get().is_none());
    }
}
