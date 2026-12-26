use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::GzDecoder;
use locallycloud_core::egress::{EgressClient, EgressSettings};
use reqwest::{Method, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const NAME: &str = "duckdb";
pub const EXECUTABLE: &str = "duckdb";
pub const EXTENSIONS: &str = "extensions";
const VERSION: &str = "v1.5.4";
const EXTENSION_FILES: [&str; 2] = ["avro.duckdb_extension", "iceberg.duckdb_extension"];
const MAX_ARTIFACT_BYTES: u64 = 128 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_REDIRECTS: usize = 3;

struct Release {
    platform: &'static str,
    hashes: [&'static str; 3],
}

// CLI hashes from the official GitHub release. Extension hashes pin the published signed
// artifacts for that exact CLI version and platform.
fn release(arch: &str) -> Release {
    if arch == "x86_64" {
        Release {
            platform: "amd64",
            hashes: [
                "1f2fa724fb054b3dbe1a9cbd13de5b76997d850e7087ec762ba88db04e0180cf",
                "c7ff57a487acd0790c116c72144ea8d5a8f64bf8e70ca2c1ca1509dc58f3bbae",
                "92ab8783f73432e267f00d34e66e84891b5aa58b73c3c8cd49f24d363646b326",
            ],
        }
    } else {
        Release {
            platform: "arm64",
            hashes: [
                "377f03fb9f17ab5a78f28f829cbfcb5333da8ab3c2d0788f27694f81df77ed29",
                "ca496ae0e77c597a39a47d3e654e2f81f4858801ada19f6936782ceb32a9b1b2",
                "7fd0f550c8e280154387b42561c52ff2008b6c9e852ade1abbd2d85ae1f9cb55",
            ],
        }
    }
}

pub fn digest(arch: &str) -> String {
    format!("sha256:{:x}", Sha256::digest(release(arch).hashes.concat()))
}

async fn download(client: &EgressClient, mut url: Url, hash: &str) -> io::Result<Vec<u8>> {
    for _ in 0..=MAX_REDIRECTS {
        if url.scheme() != "https"
            || !matches!(
                url.host_str(),
                Some(
                    "github.com" | "release-assets.githubusercontent.com" | "extensions.duckdb.org"
                )
            )
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(io::Error::other("unexpected DuckDB artifact origin"));
        }
        let mut response = client
            .request(Method::GET, url.as_str())
            .map_err(io::Error::other)?
            .send()
            .await
            .map_err(|err| io::Error::other(err.without_url()))?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| io::Error::other("missing DuckDB artifact redirect"))?;
            url = url.join(location).map_err(io::Error::other)?;
            continue;
        }
        if !response.status().is_success() {
            return Err(io::Error::other(format!(
                "DuckDB artifact download returned HTTP {}",
                response.status()
            )));
        }
        let mut bytes = Vec::new();
        let mut digest = Sha256::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| io::Error::other(err.without_url()))?
        {
            if (bytes.len() + chunk.len()) as u64 > MAX_ARTIFACT_BYTES {
                return Err(io::Error::other(
                    "DuckDB artifact exceeds its download limit",
                ));
            }
            digest.update(&chunk);
            bytes.extend_from_slice(&chunk);
        }
        if format!("{:x}", digest.finalize()) != hash {
            return Err(io::Error::other("DuckDB artifact checksum mismatch"));
        }
        return Ok(bytes);
    }
    Err(io::Error::other("too many DuckDB artifact redirects"))
}

fn unpack(input: impl Read, path: &Path, mode: u32) -> io::Result<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    let n = io::copy(&mut input.take(MAX_ARTIFACT_BYTES + 1), &mut output)?;
    if n == 0 || n > MAX_ARTIFACT_BYTES {
        return Err(io::Error::other("invalid unpacked DuckDB artifact size"));
    }
    output.set_permissions(fs::Permissions::from_mode(mode))?;
    output.sync_all()
}

fn open_artifact(path: &Path) -> io::Result<(File, u64)> {
    let input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = input.metadata()?;
    if !meta.is_file()
        || meta.len() == 0
        || meta.len() > MAX_ARTIFACT_BYTES
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o222 != 0
    {
        return Err(io::Error::other("invalid unpacked DuckDB artifact"));
    }
    Ok((input, meta.len()))
}

fn unpacked_digest(path: &Path) -> io::Result<String> {
    let (input, size) = open_artifact(path)?;
    let mut hash = Sha256::new();
    if io::copy(&mut input.take(MAX_ARTIFACT_BYTES + 1), &mut hash)? != size {
        return Err(io::Error::other(
            "unpacked DuckDB artifact changed while reading",
        ));
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn paths(stage: &Path) -> [PathBuf; 3] {
    let [avro, iceberg] = EXTENSION_FILES;
    let extensions = stage.join(EXTENSIONS);
    [
        stage.join(EXECUTABLE),
        extensions.join(avro),
        extensions.join(iceberg),
    ]
}

fn check_extensions_dir(stage: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(stage.join(EXTENSIONS))?.is_dir() {
        return Err(io::Error::other(
            "DuckDB extensions must occupy a real directory",
        ));
    }
    Ok(())
}

pub fn check_files(stage: &Path) -> io::Result<()> {
    check_extensions_dir(stage)?;
    for path in paths(stage) {
        open_artifact(&path)?;
    }
    Ok(())
}

pub fn validate(stage: &Path, manifest: &Value) -> io::Result<()> {
    check_extensions_dir(stage)?;
    let hashes = manifest["files"]
        .as_array()
        .filter(|files| files.len() == 3)
        .ok_or_else(|| io::Error::other("DuckDB pack file manifest is invalid"))?;
    for (path, expected) in paths(stage).into_iter().zip(hashes) {
        if unpacked_digest(&path)? != *expected {
            return Err(io::Error::other(
                "installed DuckDB artifact checksum mismatch",
            ));
        }
    }
    Ok(())
}

pub async fn prepare(stage: &Path, arch: &str) -> io::Result<()> {
    let Release { platform, hashes } = release(arch);
    let client = EgressClient::new(
        EgressSettings {
            request_timeout: Some(DOWNLOAD_TIMEOUT),
            ..Default::default()
        },
        &[],
    )
    .map_err(io::Error::other)?;
    let cli = format!("https://github.com/duckdb/duckdb/releases/download/{VERSION}/duckdb_cli-linux-{platform}.zip");
    let binary = download(
        &client,
        Url::parse(&cli).map_err(io::Error::other)?,
        hashes[0],
    )
    .await?;
    let [executable, avro, iceberg] = paths(stage);
    tokio::task::spawn_blocking(move || {
        let mut zip = zip::ZipArchive::new(io::Cursor::new(binary))?;
        let entry = zip.by_name(EXECUTABLE)?;
        unpack(entry, &executable, 0o500)
    })
    .await??;
    tokio::fs::create_dir(stage.join(EXTENSIONS)).await?;
    for ((name, path), hash) in EXTENSION_FILES
        .into_iter()
        .zip([avro, iceberg])
        .zip(&hashes[1..])
    {
        let url = format!("https://extensions.duckdb.org/{VERSION}/linux_{platform}/{name}.gz");
        let artifact = download(&client, Url::parse(&url).map_err(io::Error::other)?, hash).await?;
        tokio::task::spawn_blocking(move || unpack(GzDecoder::new(&artifact[..]), &path, 0o400))
            .await??;
    }
    let stage = stage.to_owned();
    let arch = arch.to_owned();
    tokio::task::spawn_blocking(move || {
        let files = paths(&stage)
            .iter()
            .map(|path| unpacked_digest(path))
            .collect::<io::Result<Vec<_>>>()?;
        let manifest = json!({
            "runtime": NAME,
            "architecture": arch,
            "source": {"artifactDigest": digest(&arch), "version": VERSION},
            "files": files,
        });
        File::create(stage.join("manifest.json"))?.write_all(&serde_json::to_vec(&manifest)?)?;
        Ok(())
    })
    .await?
}
