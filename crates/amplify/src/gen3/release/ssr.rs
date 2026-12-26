use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, response::Response};
use http::{Request, StatusCode};
use locallycloud_compute::{
    private_dir,
    runtime::{ComputeRuntime, TaskMount, TaskSpec, TaskUser},
    runtime_pack::RuntimePacks,
    youki::YoukiRuntime,
};
use tokio::{
    fs,
    sync::{oneshot, OnceCell, OwnedSemaphorePermit, Semaphore},
};

use super::{manifest::Compute, mint_token};
use crate::gen3::{guest_http, oci};

const PACK: &str = "nodejs24.x";
const NODE: &str = "/var/lang/bin/node";
const APP: &str = "/var/task";
const TASK_PREFIX: &str = "amplifygen3-";
const LOOPBACK: &str = "127.0.0.1";
const PORT: u16 = 3000;
const STARTUP_LIMIT: Duration = Duration::from_secs(15);
const CONNECT_LIMIT: Duration = Duration::from_secs(2);
const MAX_GUESTS: u32 = 4;
const GUEST_MEMORY_MB: u32 = 512;
const GUEST_USER: TaskUser = TaskUser {
    uid: 1000,
    gid: 1000,
};
pub(super) const NOT_CONFIGURED: &str = "Amplify Gen 3 SSR requires a rootless OCI runtime";

pub struct SsrRuntime {
    oci: OnceCell<YoukiRuntime>,
    packs: Arc<RuntimePacks>,
    work: PathBuf,
    recovered: OnceCell<()>,
    guests: Arc<Semaphore>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Failure {
    Unavailable,
    Pack,
    Startup,
    Busy,
}

impl Failure {
    pub(super) fn reason(self) -> &'static str {
        match self {
            Self::Unavailable => NOT_CONFIGURED,
            Self::Pack => "Amplify Gen 3 SSR requires an installed nodejs24.x runtime pack",
            Self::Startup => "Amplify Gen 3 SSR compute could not start",
            Self::Busy => "Amplify Gen 3 SSR has reached the local compute limit",
        }
    }
}

impl SsrRuntime {
    pub fn new(packs: PathBuf, work: PathBuf) -> Self {
        Self {
            oci: OnceCell::new(),
            packs: Arc::new(RuntimePacks::new(packs)),
            work,
            recovered: OnceCell::new(),
            guests: Arc::new(Semaphore::new(MAX_GUESTS as usize)),
        }
    }

    pub async fn shutdown(&self) {
        let _idle = self.guests.acquire_many(MAX_GUESTS).await;
    }

    pub(super) fn admit(&self) -> Result<OwnedSemaphorePermit, Failure> {
        self.guests
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Busy)
    }

    pub(super) async fn probe(self: &Arc<Self>, compute: Compute) -> Result<(), Failure> {
        let permit = self.admit()?;
        let runtime = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            runtime.with_guest(compute, |_oci, _id| async {}).await
        })
        .await
        .map_err(|_| Failure::Startup)?
    }

    pub(super) async fn serve(
        self: &Arc<Self>,
        compute: Compute,
        request: Request<Body>,
        permit: OwnedSemaphorePermit,
    ) -> Result<Response, StatusCode> {
        let request = guest_http::request_to_guest(request).await?;
        let runtime = self.clone();
        let (headers, response) = oneshot::channel();
        tokio::spawn(async move {
            let _permit = permit;
            if headers.is_closed() {
                return;
            }
            let _ = runtime
                .with_guest(compute, async move |oci: YoukiRuntime, id: String| {
                    let socket = async {
                        oci.connect_isolated_tcp(&id, PORT, CONNECT_LIMIT)
                            .await
                            .map_err(|_| StatusCode::BAD_GATEWAY)
                    };
                    guest_http::serve(socket, request, headers).await;
                })
                .await;
        });
        response
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    }

    async fn with_guest<T>(
        &self,
        compute: Compute,
        use_guest: impl AsyncFnOnce(YoukiRuntime, String) -> T,
    ) -> Result<T, Failure> {
        let oci = oci::discover(&self.oci, YoukiRuntime::discover)
            .await
            .map_err(|_| Failure::Unavailable)?;
        self.recovered
            .get_or_try_init(|| async { self.recover(oci).await.map_err(|_| Failure::Startup) })
            .await?;
        let architecture = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            architecture => architecture,
        };
        let pack = self
            .packs
            .load(PACK, architecture)
            .await
            .map_err(|_| Failure::Pack)?;
        let id = format!("{TASK_PREFIX}{}", mint_token());
        let dir = self.work.join(&id);
        let oci = oci.clone().with_bundle_root(dir.join("oci"));
        let rootfs = dir.join("rootfs");
        let app = dir.join("app");
        let source = app.clone();
        let guest = rootfs.clone();
        let pack_for_install = pack.clone();
        let entrypoint = compute.entrypoint;
        let prepared = tokio::task::spawn_blocking(move || {
            private_dir::ensure(&dir)?;
            pack_for_install.install(&guest)?;
            std::fs::remove_dir(guest.join("tmp"))?;
            std::fs::create_dir(&source)?;
            for (name, bytes) in compute.files {
                let destination = source.join(name);
                if let Some(parent) = destination.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                use std::io::Write;
                std::fs::File::create_new(destination)?.write_all(&bytes)?;
            }
            Ok::<(), io::Error>(())
        })
        .await;
        if !matches!(prepared, Ok(Ok(()))) {
            if remove(&self.work.join(&id)).await.is_err() {
                tracing::warn!(service = "amplifygen3", cause_code = "ssr_cleanup_failed", task_id = %id);
            }
            return Err(Failure::Startup);
        }
        let mut env = pack.environment.clone();
        env.insert(
            "AWS_LAMBDA_HTTP_ENDPOINT".into(),
            format!("{LOOPBACK}:{PORT}"),
        );
        let spec = TaskSpec {
            mounts: vec![TaskMount {
                source: app,
                destination: APP.into(),
                read_only: true,
            }],
            user: Some(GUEST_USER),
            name: id.clone(),
            image: rootfs.to_string_lossy().into_owned(),
            command: vec![NODE.into(), format!("./{entrypoint}")],
            working_dir: Some(APP.into()),
            env: env.into_iter().collect(),
            memory_mb: GUEST_MEMORY_MB,
            vcpu_count: 1,
        };
        let startup = oci
            .start_isolated_service(&id, &spec, PORT, STARTUP_LIMIT)
            .await;
        let result = match startup {
            Ok(_) => Ok(use_guest(oci.clone(), id.clone()).await),
            Err(_) => {
                tracing::warn!(service = "amplifygen3", cause_code = "ssr_startup_failed", task_id = %id);
                Err(Failure::Startup)
            }
        };
        if oci.release_task(&id).await.is_err() || remove(&self.work.join(&id)).await.is_err() {
            tracing::warn!(service = "amplifygen3", cause_code = "ssr_cleanup_failed", task_id = %id);
            return Err(Failure::Startup);
        }
        result
    }

    async fn recover(&self, oci: &YoukiRuntime) -> io::Result<()> {
        let work = self.work.clone();
        tokio::task::spawn_blocking(move || private_dir::ensure(&work)).await??;
        let mut entries = fs::read_dir(&self.work).await?;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            let Some(id) = name.to_str().filter(|id| {
                id.strip_prefix(TASK_PREFIX).is_some_and(|suffix| {
                    suffix.len() == 32 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            }) else {
                continue;
            };
            if !entry.file_type().await?.is_dir() {
                continue;
            }
            let owner = oci.clone().with_bundle_root(entry.path().join("oci"));
            if !matches!(owner.reconcile_orphaned_task(id).await, Ok(true)) {
                return Err(io::Error::other(
                    "Unable to reconcile Amplify Gen 3 SSR compute",
                ));
            }
            remove(&entry.path()).await?;
        }
        Ok(())
    }
}

async fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path).await {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen3::guest_http::{request_to_guest, scope_site_cookies, REQUEST_LIMIT};
    use axum::body::to_bytes;
    use http::{header, HeaderMap, Version};

    #[tokio::test]
    async fn proxy_preserves_application_data_and_scopes_transport_headers() {
        let request = Request::post("https://site.aws.localhost/api?a=1")
            .version(Version::HTTP_2)
            .header(header::CONNECTION, "x-remove")
            .header("x-remove", "must not reach Node")
            .header("x-forwarded-host", "untrusted hostname")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let request = request_to_guest(request).await.unwrap();
        assert_eq!(request.uri(), "/api?a=1");
        assert_eq!(request.headers()[header::HOST], "site.aws.localhost");
        assert_eq!(request.headers()["x-forwarded-proto"], "https");
        assert!(!request.headers().contains_key("x-remove"));
        assert!(!request.headers().contains_key("x-forwarded-host"));
        assert_eq!(
            to_bytes(request.into_body(), REQUEST_LIMIT).await.unwrap(),
            "{}"
        );

        let mut headers = HeaderMap::new();
        headers.append(
            header::SET_COOKIE,
            "session=abc; Domain=.aws.localhost; Path=/; Secure"
                .parse()
                .unwrap(),
        );
        headers.append(header::SET_COOKIE, "theme=dark; Path=/".parse().unwrap());
        headers.insert("clear-site-data", "\"cookies\"".parse().unwrap());
        scope_site_cookies(&mut headers);
        let cookies: Vec<_> = headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(
            cookies,
            ["session=abc; Path=/; Secure", "theme=dark; Path=/"]
        );
        assert!(!headers.contains_key("clear-site-data"));
    }

    #[tokio::test]
    #[ignore = "requires rootless OCI and LOCALLYCLOUD_TEST_AMPLIFY_PACKS_DIR"]
    async fn node_guest_captures_output_and_releases_its_work_directory() {
        let packs = std::env::var_os("LOCALLYCLOUD_TEST_AMPLIFY_PACKS_DIR")
            .expect("test runtime packs directory");
        let work = tempfile::tempdir().unwrap();
        let work_dir = work.path().join("guests");
        let runtime = SsrRuntime::new(packs.into(), work_dir.clone());
        let server = format!(
            "console.log('amplify-ssr-stdout'); console.error('amplify-ssr-stderr'); \
             require('node:http').createServer((_, res) => res.end('ready')).listen({PORT}, '{LOOPBACK}');"
        );
        let output = runtime
            .with_guest(
                Compute {
                    entrypoint: "index.cjs".into(),
                    files: [("index.cjs".into(), server.into_bytes())].into(),
                },
                async |oci: YoukiRuntime, id: String| oci.get_output(&id).await,
            )
            .await
            .expect("start and clean Node guest")
            .expect("captured guest output");
        assert!(output.contains("amplify-ssr-stdout"));
        assert!(output.contains("amplify-ssr-stderr"));
        assert!(fs::read_dir(work_dir)
            .await
            .unwrap()
            .next_entry()
            .await
            .unwrap()
            .is_none());
    }
}
