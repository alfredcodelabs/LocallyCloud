//! Persistent local trust anchor; only public CA material is exported to the filesystem.
use super::{io, tls_config, TlsIdentity, Zeroizing};
use base64::Engine;
use locallycloud_state::{StateCipher, StateDb};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use time::{Duration, OffsetDateTime};
use tokio_rustls::rustls::pki_types::PrivateKeyDer;

const MAX_CERTIFICATE: usize = 32_768;
const MAX_KEY_ENVELOPE: usize = 16_384;
const CA_NAME: &str = "LocalCloud development CA";

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "automatic TLS CA state is invalid or cannot be decrypted with this master key",
    )
}

fn ca_parameters() -> io::Result<CertificateParams> {
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|_| invalid())?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, CA_NAME);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::Sha256;
    Ok(params)
}

fn binding(certificate: &[u8], expires: i64) -> String {
    format!(
        "{}:{expires}",
        base64::engine::general_purpose::STANDARD.encode(certificate)
    )
}

pub(super) fn identity(
    state: &StateDb,
    cipher: &StateCipher,
) -> io::Result<(TlsIdentity, PathBuf)> {
    identity_with_names(state, cipher, &[])
}

fn identity_with_names(
    state: &StateDb,
    cipher: &StateCipher,
    extra_names: &[String],
) -> io::Result<(TlsIdentity, PathBuf)> {
    let mut connection = state.connection().map_err(|_| invalid())?;
    connection
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS control_plane_ca_v1 (
        singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
        certificate BLOB NOT NULL, private_key BLOB NOT NULL, expires INTEGER NOT NULL
    );",
        )
        .map_err(|_| invalid())?;
    let transaction = connection.transaction().map_err(|_| invalid())?;
    let saved = {
        let mut statement = transaction.prepare("SELECT certificate, private_key, expires FROM control_plane_ca_v1 WHERE singleton = 1").map_err(|_| invalid())?;
        let mut rows = statement.query([]).map_err(|_| invalid())?;
        rows.next()
            .map_err(|_| invalid())?
            .map(|row| {
                Ok::<_, io::Error>((
                    row.get::<_, Vec<u8>>(0).map_err(|_| invalid())?,
                    row.get::<_, Vec<u8>>(1).map_err(|_| invalid())?,
                    row.get::<_, i64>(2).map_err(|_| invalid())?,
                ))
            })
            .transpose()?
    };
    let now = OffsetDateTime::now_utc();
    let (certificate, ca_key, expires) = match saved {
        Some((certificate, encrypted_key, expires)) => {
            if certificate.is_empty()
                || certificate.len() > MAX_CERTIFICATE
                || encrypted_key.len() > MAX_KEY_ENVELOPE
            {
                return Err(invalid());
            }
            let bound = binding(&certificate, expires);
            let key = cipher
                .open(&["tls", "control-plane-ca-v1", &bound], &encrypted_key)
                .map_err(|_| invalid())?;
            let key = KeyPair::try_from(key.as_slice()).map_err(|_| invalid())?;
            (certificate, key, expires)
        }
        None => {
            let ca_key = KeyPair::generate().map_err(|_| invalid())?;
            let mut params = ca_parameters()?;
            params.not_before = now - Duration::minutes(5);
            params.not_after = now + Duration::days(3650);
            let expires = params.not_after.unix_timestamp();
            let certificate = params
                .self_signed(&ca_key)
                .map_err(|_| invalid())?
                .der()
                .to_vec();
            let key = Zeroizing::new(ca_key.serialize_der());
            let encrypted_key = cipher
                .seal(
                    &[
                        "tls",
                        "control-plane-ca-v1",
                        &binding(&certificate, expires),
                    ],
                    &key,
                )
                .map_err(|_| invalid())?;
            transaction.execute("INSERT INTO control_plane_ca_v1 (singleton, certificate, private_key, expires) VALUES (1, ?1, ?2, ?3)", (&certificate, &encrypted_key, expires)).map_err(|_| invalid())?;
            (certificate, ca_key, expires)
        }
    };
    transaction.commit().map_err(|_| invalid())?;
    let expires = OffsetDateTime::from_unix_timestamp(expires).map_err(|_| invalid())?;
    if expires <= now + Duration::minutes(5) {
        return Err(io::Error::other(
            "automatic TLS CA has expired; configure an explicit TLS certificate",
        ));
    }
    let mut names = vec![
        "aws.localhost".into(),
        "*.aws.localhost".into(),
        "*.execute-api.localhost".into(),
        "*.cloudfront.localhost".into(),
        "sync-aws.localhost".into(),
        "localhost".into(),
        "*.localhost".into(),
        "127.0.0.1".into(),
        "::1".into(),
    ];
    names.extend_from_slice(extra_names);
    let mut leaf = CertificateParams::new(names).map_err(|_| invalid())?;
    leaf.distinguished_name = DistinguishedName::new();
    leaf.distinguished_name
        .push(DnType::CommonName, "aws.localhost");
    leaf.not_before = now - Duration::minutes(5);
    leaf.not_after = (now + Duration::days(365)).min(expires);
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    let leaf_key = KeyPair::generate().map_err(|_| invalid())?;
    let ca_params = ca_parameters()?;
    let leaf = leaf
        .signed_by(&leaf_key, &Issuer::from_params(&ca_params, &ca_key))
        .map_err(|_| invalid())?;
    // rcgen owns raw key storage; rustls's PrivateKeyDer zeroizes serialized keys on drop.
    let ca_private: PrivateKeyDer<'static> = ca_key.into();
    drop(ca_private);
    let leaf_private: PrivateKeyDer<'static> = leaf_key.into();
    let identity = TlsIdentity {
        certificate_der: leaf.der().to_vec(),
        private_key_der: Zeroizing::new(leaf_private.secret_der().to_vec()),
    };
    tls_config(&identity)?;
    let mut name = state.path().as_os_str().to_os_string();
    name.push(".ca.pem");
    let path = PathBuf::from(name);
    export_ca(
        &path,
        pem::encode(&pem::Pem::new("CERTIFICATE", certificate)).as_bytes(),
    )?;
    Ok((identity, path))
}

// Defensive bound on certificates and concurrent issuance, not an AWS region quota.
const MAX_DYNAMIC_IDENTITIES: usize = 64;

type IdentityCell = std::sync::Arc<tokio::sync::OnceCell<std::sync::Arc<TlsIdentity>>>;

pub(super) struct RegionIdentities {
    state: std::sync::Arc<StateDb>,
    cipher: std::sync::Arc<StateCipher>,
    scope: Option<super::InvokeScope>,
    cache: tokio::sync::Mutex<std::collections::BTreeMap<String, IdentityCell>>,
}

impl RegionIdentities {
    pub(super) fn new(
        state: std::sync::Arc<StateDb>,
        cipher: StateCipher,
        scope: Option<super::InvokeScope>,
    ) -> Self {
        Self {
            state,
            cipher: std::sync::Arc::new(cipher),
            scope,
            cache: tokio::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    pub(super) async fn get(&self, region: &str) -> Option<TlsIdentity> {
        {
            let (handler, account) = self.scope.as_ref()?;
            if !handler
                .resource_regions(account)
                .await
                .ok()?
                .iter()
                .any(|owned| owned == region)
            {
                return None;
            }
        }
        self.get_hostname(&format!("*.execute-api.{region}.amazonaws.localhost"))
            .await
    }

    pub(super) async fn get_hostname(&self, name: &str) -> Option<TlsIdentity> {
        let cell = {
            let mut cache = self.cache.lock().await;
            if let Some(cell) = cache.get(name) {
                cell.clone()
            } else {
                if cache.len() >= MAX_DYNAMIC_IDENTITIES {
                    let ready = cache
                        .iter()
                        .find(|(_, cell)| cell.initialized())
                        .map(|(name, _)| name.clone())?;
                    cache.remove(&ready);
                }
                let cell = std::sync::Arc::new(tokio::sync::OnceCell::new());
                cache.insert(name.to_owned(), cell.clone());
                cell
            }
        };
        let state = self.state.clone();
        let cipher = self.cipher.clone();
        let name = name.to_string();
        let identity = cell
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || {
                    identity_with_names(&state, &cipher, &[name])
                        .map(|(identity, _)| std::sync::Arc::new(identity))
                })
                .await
                .map_err(|_| io::Error::other("API endpoint certificate worker failed"))?
            })
            .await
            .ok()?;
        Some(TlsIdentity {
            certificate_der: identity.certificate_der.clone(),
            private_key_der: Zeroizing::new(identity.private_key_der.to_vec()),
        })
    }
}

fn export_ca(path: &Path, certificate: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or_else(invalid)?;
    let metadata = fs::symlink_metadata(parent)?;
    // SAFETY: geteuid takes no pointers and has no memory safety preconditions.
    let owner = unsafe { libc::geteuid() };
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != owner
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TLS CA export requires a user-owned directory that other users cannot modify",
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.uid() != owner {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "TLS CA export must be a regular file owned by this user",
                ));
            }
            let mut existing = Vec::new();
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?
                .take((MAX_CERTIFICATE + 1) as u64)
                .read_to_end(&mut existing)?;
            if existing == certificate && metadata.permissions().mode() & 0o777 == 0o600 {
                return Ok(());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let temporary = parent.join(format!(".locallycloud-ca-{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(certificate)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        std::fs::File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{ConnectionInfo, ControlPlaneResolver, DomainListener};
    use std::{os::unix::fs::DirBuilderExt, sync::Arc};

    struct ApiRegions;

    #[async_trait::async_trait]
    impl locallycloud_core::handler::NativeHandler for ApiRegions {
        async fn handle(
            &self,
            _: locallycloud_core::handler::ServiceRequest,
        ) -> axum::response::Response {
            panic!("region lookup fixture does not dispatch requests")
        }

        async fn global_endpoint_region(&self, host: &str) -> Option<String> {
            matches!(
                host,
                "s3.amazonaws.com"
                    | "existing.s3.amazonaws.com"
                    | "example.mrap.accesspoint.s3-global.amazonaws.com"
                    | "primary.secondary.endpoint.events.amazonaws.com"
            )
            .then(|| "us-east-1".into())
        }

        async fn resource_regions(&self, _: &str) -> Result<Vec<String>, &'static str> {
            Ok(vec!["us-east-1".into(), "us-west-2".into()])
        }
    }

    fn state() -> (StateDb, PathBuf) {
        let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility-tests/.work")
            .join(format!("automatic-tls-{}", uuid::Uuid::new_v4()));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&directory)
            .unwrap();
        (
            StateDb::open(directory.join("state.sqlite3")).unwrap(),
            directory,
        )
    }

    #[test]
    fn persistent_ca_trusts_restarted_tls_for_endpoint_aliases_and_http_stays_closed() {
        let (state, directory) = state();
        let cipher = StateCipher::with_key(&[19; 32]);
        let (_, path) = identity(&state, &cipher).unwrap();
        let ca = fs::read(&path).unwrap();
        let (restored, restored_path) = identity(&state, &cipher).unwrap();
        // DER OID 2.5.29.35 is required on issuer-signed leaves by strict X.509 clients.
        assert!(restored
            .certificate_der
            .windows(5)
            .any(|oid| oid == [0x06, 0x03, 0x55, 0x1d, 0x23]));
        assert_eq!(path, restored_path);
        assert_eq!(fs::read(&path).unwrap(), ca);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let connection = state.connection().unwrap();
        let encrypted: Vec<u8> = connection
            .query_row("SELECT private_key FROM control_plane_ca_v1", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(!encrypted
            .windows(b"PRIVATE KEY".len())
            .any(|window| window == b"PRIVATE KEY"));
        assert!(identity(&state, &StateCipher::with_key(&[20; 32])).is_err());
        assert_eq!(fs::read(&path).unwrap(), ca);
        drop(connection);
        let state = Arc::new(state);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let resolver = Arc::new(ControlPlaneResolver {
                    hostname: "aws.localhost".into(),
                    identity: restored,
                    domains: None,
                    global_scopes: vec![Arc::new(ApiRegions)],
                    regions: Some(RegionIdentities::new(
                        state,
                        cipher,
                        Some((Arc::new(ApiRegions), "000000000000".into())),
                    )),
                });
                assert!(crate::tls::TlsIdentityResolver::resolve(
                    resolver.as_ref(),
                    "example.execute-api.eu-central-1.amazonaws.localhost"
                )
                .await
                .is_none());
                let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = tcp.local_addr().unwrap();
                let app = axum::Router::new().route(
                    "/",
                    axum::routing::get(
                        |axum::extract::ConnectInfo(info): axum::extract::ConnectInfo<
                            ConnectionInfo,
                        >| async move {
                            assert!(info.secure_transport);
                            info.server_name.unwrap()
                        },
                    ),
                );
                let server = tokio::spawn(async move {
                    axum::serve(
                        DomainListener::new(tcp, Some(resolver)).with_plain_http(false),
                        app.into_make_service_with_connect_info::<ConnectionInfo>(),
                    )
                    .await
                    .unwrap();
                });
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .resolve("aws.localhost", address)
                    .resolve("localhost", address)
                    .resolve("bucket.aws.localhost", address)
                    .resolve("sync-aws.localhost", address)
                    .resolve("example.execute-api.localhost", address)
                    .resolve("e123.cloudfront.localhost", address)
                    .resolve("example.execute-api.us-east-1.amazonaws.localhost", address)
                    .resolve("example.execute-api.us-west-2.amazonaws.localhost", address)
                    .resolve("example.mrap.accesspoint.s3-global.amazonaws.com", address)
                    .resolve("primary.secondary.endpoint.events.amazonaws.com", address)
                    .resolve("s3.amazonaws.com", address)
                    .resolve("existing.s3.amazonaws.com", address)
                    .resolve("unknown.s3.amazonaws.com", address)
                    .resolve("unknown.mrap.accesspoint.s3-global.amazonaws.com", address)
                    .resolve("foreign.invalid", address)
                    .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap())
                    .timeout(std::time::Duration::from_secs(2))
                    .build()
                    .unwrap();
                for hostname in [
                    "aws.localhost",
                    "localhost",
                    "bucket.aws.localhost",
                    "sync-aws.localhost",
                    "example.execute-api.localhost",
                    "e123.cloudfront.localhost",
                    "example.execute-api.us-east-1.amazonaws.localhost",
                    "example.execute-api.us-west-2.amazonaws.localhost",
                    "example.mrap.accesspoint.s3-global.amazonaws.com",
                    "primary.secondary.endpoint.events.amazonaws.com",
                    "s3.amazonaws.com",
                    "existing.s3.amazonaws.com",
                ] {
                    assert_eq!(
                        client
                            .get(format!("https://{hostname}:{}/", address.port()))
                            .send()
                            .await
                            .unwrap()
                            .text()
                            .await
                            .unwrap(),
                        hostname
                    );
                }
                assert!(client
                    .get(format!(
                        "https://unknown.s3.amazonaws.com:{}/",
                        address.port()
                    ))
                    .send()
                    .await
                    .is_err());
                assert!(client
                    .get(format!(
                        "https://unknown.mrap.accesspoint.s3-global.amazonaws.com:{}/",
                        address.port()
                    ))
                    .send()
                    .await
                    .is_err());
                assert!(client
                    .get(format!("https://foreign.invalid:{}/", address.port()))
                    .send()
                    .await
                    .is_err());
                assert!(client
                    .get(format!("http://{address}/"))
                    .send()
                    .await
                    .is_err());
                server.abort();
            });
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn ca_export_rejects_symlinks_and_database_certificate_substitution() {
        let (state, directory) = state();
        let cipher = StateCipher::with_key(&[21; 32]);
        let (_, path) = identity(&state, &cipher).unwrap();
        let original = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let sentinel = directory.join("untouched");
        fs::write(&sentinel, b"untouched").unwrap();
        std::os::unix::fs::symlink(&sentinel, &path).unwrap();
        assert!(identity(&state, &cipher).is_err());
        assert_eq!(fs::read(&sentinel).unwrap(), b"untouched");
        fs::remove_file(&path).unwrap();
        identity(&state, &cipher).unwrap();
        assert_eq!(fs::read(&path).unwrap(), original);
        state
            .connection()
            .unwrap()
            .execute(
                "UPDATE control_plane_ca_v1 SET certificate = ?1",
                [vec![1_u8, 2, 3]],
            )
            .unwrap();
        assert!(identity(&state, &cipher).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_dir_all(directory).unwrap();
    }
}
