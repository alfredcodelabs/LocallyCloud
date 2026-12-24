//! Bounded anonymous Docker Hub pulls for ECS. Local ECR uses its own IAM adapter.
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use locallycloud_compute::oci_image::{linux_oci_architecture, ImageDigest};
use locallycloud_core::egress::{EgressClient, EgressError, EgressSettings};
use locallycloud_core::integration::ecs::{
    execution_layer_compressed, DOCKER_HUB_REGISTRY, DOCKER_IMAGE_CONFIG, MAX_EXECUTION_BLOB_BYTES,
    MAX_EXECUTION_LAYERS, MAX_IMAGE_CONFIG_BYTES, OCI_IMAGE_CONFIG,
};
use locallycloud_ecr::ImageBlobs;
use reqwest::{header, Method, Response, StatusCode, Url};
use serde::Deserialize;
use tokio::sync::OnceCell;

const HUB_TOKEN_URL: &str = "https://auth.docker.io/token";
const HUB_AUTH_SERVICE: &str = "registry.docker.io";
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_TOKEN_RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_BLOB_REDIRECTS: usize = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const PULL_TIMEOUT: Duration = Duration::from_secs(90);

const ACCEPT_MANIFESTS: &str = concat!(
    "application/vnd.oci.image.index.v1+json,",
    "application/vnd.docker.distribution.manifest.list.v2+json,",
    "application/vnd.oci.image.manifest.v1+json,",
    "application/vnd.docker.distribution.manifest.v2+json",
);

#[derive(Debug, thiserror::Error)]
pub(super) enum PullError {
    #[error("Unsupported or invalid ECS image reference")]
    Reference,
    #[error("Public image pull denied")]
    Denied,
    #[error("Public image registry request failed")]
    Unavailable,
    #[error("Invalid public image manifest or configuration")]
    Manifest,
    #[error("Public image exceeds execution limits")]
    Limit,
    #[error("Public image digest or size mismatch")]
    Integrity,
    #[error("Public image registry redirect is not permitted")]
    Redirect,
    #[error(transparent)]
    Transport(#[from] EgressError),
}

#[derive(Default)]
pub(super) struct DockerHub {
    client: OnceCell<EgressClient>,
}

impl DockerHub {
    pub(super) async fn pull(
        &self,
        repository: &str,
        reference: &str,
    ) -> Result<ImageBlobs, PullError> {
        let client = self
            .client
            .get_or_try_init(|| async {
                EgressClient::new(
                    EgressSettings {
                        connect_timeout: Some(CONNECT_TIMEOUT),
                        request_timeout: Some(REQUEST_TIMEOUT),
                        ..EgressSettings::default()
                    },
                    &[],
                )
                .map_err(|_| PullError::Unavailable)
            })
            .await?;
        let registry = Registry {
            client,
            base: Url::parse(&format!("https://{DOCKER_HUB_REGISTRY}"))
                .map_err(|_| PullError::Unavailable)?,
            tokens: Url::parse(HUB_TOKEN_URL).map_err(|_| PullError::Unavailable)?,
        };
        tokio::time::timeout(PULL_TIMEOUT, registry.pull(repository, reference))
            .await
            .map_err(|_| EgressError::Timeout)?
    }
}

struct Registry<'a> {
    client: &'a EgressClient,
    base: Url,
    tokens: Url,
}

impl Registry<'_> {
    async fn pull(&self, repository: &str, reference: &str) -> Result<ImageBlobs, PullError> {
        let token = self.token(repository).await?;
        let pinned = ImageDigest::parse(reference).ok();
        let manifest = self
            .manifest(repository, reference, pinned, None, &token)
            .await?;
        let image = match manifest {
            Document::Image {
                schema_version: 2,
                config,
                layers,
            } => (config, layers),
            Document::Index {
                schema_version: 2,
                manifests,
            } => {
                let arch = linux_oci_architecture().ok_or(PullError::Manifest)?;
                let platform = manifests
                    .into_iter()
                    .find(|manifest| {
                        manifest
                            .platform
                            .as_ref()
                            .is_some_and(|p| p.os == "linux" && p.architecture == arch)
                    })
                    .ok_or(PullError::Manifest)?;
                let digest = platform.descriptor.digest()?;
                let size = platform.descriptor.size;
                if size > MAX_MANIFEST_BYTES {
                    return Err(PullError::Limit);
                }
                match self
                    .manifest(
                        repository,
                        &platform.descriptor.digest,
                        Some(digest),
                        Some(size),
                        &token,
                    )
                    .await?
                {
                    Document::Image {
                        schema_version: 2,
                        config,
                        layers,
                    } => (config, layers),
                    _ => return Err(PullError::Manifest),
                }
            }
            _ => return Err(PullError::Manifest),
        };
        let (config, layers) = checked_image(image.0, image.1)?;
        let config = self.blob(repository, config, &token).await?;
        let mut result = Vec::with_capacity(layers.len());
        for (descriptor, compressed) in layers {
            result.push((self.blob(repository, descriptor, &token).await?, compressed));
        }
        Ok((config, result))
    }

    async fn token(&self, repository: &str) -> Result<String, PullError> {
        #[derive(Deserialize)]
        struct TokenResponse {
            token: Option<String>,
            access_token: Option<String>,
        }
        let response = self
            .client
            .request(Method::GET, self.tokens.as_str())?
            .query(&[
                ("service", HUB_AUTH_SERVICE),
                ("scope", &format!("repository:{repository}:pull")),
            ])
            .send()
            .await
            .map_err(|error| EgressError::from_request(&error))?;
        let body = body(response, MAX_TOKEN_RESPONSE_BYTES).await?;
        let token: TokenResponse = serde_json::from_slice(&body).map_err(|_| PullError::Denied)?;
        token
            .token
            .or(token.access_token)
            .filter(|token| !token.is_empty())
            .ok_or(PullError::Denied)
    }

    async fn manifest(
        &self,
        repository: &str,
        reference: &str,
        expected: Option<ImageDigest>,
        size: Option<u64>,
        token: &str,
    ) -> Result<Document, PullError> {
        let url = self.endpoint(repository, "manifests", reference)?;
        let response = self
            .client
            .request(Method::GET, url.as_str())?
            .header(header::ACCEPT, ACCEPT_MANIFESTS)
            .bearer_auth(token)
            .send()
            .await
            .map_err(|error| EgressError::from_request(&error))?;
        let reported = response
            .headers()
            .get("Docker-Content-Digest")
            .map(|value| {
                value
                    .to_str()
                    .ok()
                    .and_then(|text| ImageDigest::parse(text).ok())
                    .ok_or(PullError::Integrity)
            })
            .transpose()?;
        if let (Some(expected), Some(reported)) = (&expected, &reported) {
            if expected != reported {
                return Err(PullError::Integrity);
            }
        }
        let bytes = body(response, size.unwrap_or(MAX_MANIFEST_BYTES)).await?;
        let bytes = verified(
            bytes,
            expected.or(reported).ok_or(PullError::Integrity)?,
            size,
        )
        .await?;
        serde_json::from_slice(&bytes).map_err(|_| PullError::Manifest)
    }

    async fn blob(
        &self,
        repository: &str,
        descriptor: Descriptor,
        token: &str,
    ) -> Result<Bytes, PullError> {
        let digest = descriptor.digest()?;
        let mut url = self.endpoint(repository, "blobs", &descriptor.digest)?;
        let mut redirects = MAX_BLOB_REDIRECTS;
        let mut bearer = Some(token);
        loop {
            let mut request = self.client.request(Method::GET, url.as_str())?;
            if let Some(token) = bearer.take() {
                request = request.bearer_auth(token);
            }
            let response = request
                .send()
                .await
                .map_err(|error| EgressError::from_request(&error))?;
            if !response.status().is_redirection() {
                return verified(
                    body(response, descriptor.size).await?,
                    digest,
                    Some(descriptor.size),
                )
                .await;
            }
            redirects = redirects.checked_sub(1).ok_or(PullError::Redirect)?;
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|header| header.to_str().ok())
                .ok_or(PullError::Redirect)?;
            url = redirect(&url, location)?;
        }
    }

    fn endpoint(&self, repository: &str, kind: &str, reference: &str) -> Result<Url, PullError> {
        self.base
            .join(&format!("/v2/{repository}/{kind}/{reference}"))
            .map_err(|_| PullError::Reference)
    }
}

fn redirect(from: &Url, location: &str) -> Result<Url, PullError> {
    let target = from.join(location).map_err(|_| PullError::Redirect)?;
    if target.scheme() != "https"
        || target.port_or_known_default() != Some(443)
        || !target.username().is_empty()
        || target.password().is_some()
        || target.fragment().is_some()
    {
        return Err(PullError::Redirect);
    }
    Ok(target)
}

async fn body(mut response: Response, max: u64) -> Result<Bytes, PullError> {
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(PullError::Denied),
        status if status.is_redirection() => return Err(PullError::Redirect),
        _ => return Err(PullError::Unavailable),
    }
    if response.content_length().is_some_and(|length| length > max) {
        return Err(PullError::Limit);
    }
    let mut body = BytesMut::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| EgressError::from_request(&error))?
    {
        if (body.len() as u64).saturating_add(chunk.len() as u64) > max {
            return Err(PullError::Limit);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body.freeze())
}

async fn verified(
    bytes: Bytes,
    digest: ImageDigest,
    size: Option<u64>,
) -> Result<Bytes, PullError> {
    if size.is_some_and(|size| size != bytes.len() as u64) {
        return Err(PullError::Integrity);
    }
    tokio::task::spawn_blocking(move || {
        digest
            .matches(&bytes)
            .then_some(bytes)
            .ok_or(PullError::Integrity)
    })
    .await
    .map_err(|_| PullError::Unavailable)?
}

#[derive(Deserialize)]
#[serde(tag = "mediaType", rename_all_fields = "camelCase")]
enum Document {
    #[serde(
        rename = "application/vnd.oci.image.index.v1+json",
        alias = "application/vnd.docker.distribution.manifest.list.v2+json"
    )]
    Index {
        schema_version: u32,
        manifests: Vec<PlatformManifest>,
    },
    #[serde(
        rename = "application/vnd.oci.image.manifest.v1+json",
        alias = "application/vnd.docker.distribution.manifest.v2+json"
    )]
    Image {
        schema_version: u32,
        config: Descriptor,
        layers: Vec<Descriptor>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Descriptor {
    media_type: String,
    digest: String,
    size: u64,
}

impl Descriptor {
    fn digest(&self) -> Result<ImageDigest, PullError> {
        ImageDigest::parse(&self.digest).map_err(|_| PullError::Manifest)
    }
}

#[derive(Deserialize)]
struct PlatformManifest {
    #[serde(flatten)]
    descriptor: Descriptor,
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    os: String,
    architecture: String,
}

fn checked_image(
    config: Descriptor,
    layers: Vec<Descriptor>,
) -> Result<(Descriptor, Vec<(Descriptor, bool)>), PullError> {
    if config.size > MAX_IMAGE_CONFIG_BYTES || layers.len() > MAX_EXECUTION_LAYERS {
        return Err(PullError::Limit);
    }
    if !matches!(
        config.media_type.as_str(),
        OCI_IMAGE_CONFIG | DOCKER_IMAGE_CONFIG
    ) {
        return Err(PullError::Manifest);
    }
    config.digest()?;
    let mut total = config.size;
    let layers = layers
        .into_iter()
        .map(|layer| -> Result<_, PullError> {
            total = total
                .checked_add(layer.size)
                .filter(|size| *size <= MAX_EXECUTION_BLOB_BYTES)
                .ok_or(PullError::Limit)?;
            layer.digest()?;
            let compressed =
                execution_layer_compressed(&layer.media_type).ok_or(PullError::Manifest)?;
            Ok((layer, compressed))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((config, layers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Request,
        response::{IntoResponse, Response as AxumResponse},
        Router,
    };
    use locallycloud_core::integration::ecs::{ImageReferenceError, ImageSource};
    use serde_json::json;
    use sha2::{Digest, Sha256};

    const ACCOUNT: &str = "111122223333";
    const REGION: &str = "us-east-1";

    #[test]
    fn image_references_choose_the_right_registry_and_cannot_supply_an_origin() {
        assert_eq!(
            ImageSource::parse("alpine", ACCOUNT, REGION).unwrap(),
            ImageSource::DockerHub {
                repository: "library/alpine".to_owned(),
                reference: "latest",
            }
        );
        let digest = digest(b"pinned");
        let pinned = format!("docker.io/valkey/valkey:8@{digest}");
        assert_eq!(
            ImageSource::parse(&pinned, ACCOUNT, REGION).unwrap(),
            ImageSource::DockerHub {
                repository: "valkey/valkey".to_owned(),
                reference: &digest,
            }
        );
        let local = format!("{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/team/app@{digest}");
        assert_eq!(
            ImageSource::parse(&local, ACCOUNT, REGION).unwrap(),
            ImageSource::LocalEcr {
                repository: "team/app",
                reference: &digest
            }
        );
        for image in [
            "127.0.0.1:8080/library/alpine",
            "https://docker.io/library/alpine",
            "999999999999.dkr.ecr.us-east-1.amazonaws.com/alpine:latest",
            "docker.io/../alpine",
            "library/%2e%2e/alpine",
            "docker.io/library/alpine:",
            "alpine@sha256:bad",
            "docker.io/library/alpine?x=1",
        ] {
            assert!(
                matches!(
                    ImageSource::parse(image, ACCOUNT, REGION),
                    Err(ImageReferenceError)
                ),
                "{image}"
            );
        }
    }

    #[derive(Clone, Copy)]
    enum Fixture {
        Good,
        Corrupt,
        Denied,
        PrivateRedirect,
    }

    fn digest(payload: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(payload))
    }

    fn descriptor(media_type: &str, payload: &[u8]) -> serde_json::Value {
        json!({"mediaType": media_type, "digest": digest(payload), "size": payload.len()})
    }

    fn mock_registry(request: Request, fixture: Fixture) -> AxumResponse {
        const CONFIG: &[u8] = b"sample-config";
        const LAYER: &[u8] = b"sample-layer";
        const MANIFEST_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
        if request.uri().path() == "/token" {
            assert_eq!(
                request.uri().query(),
                Some("service=registry.docker.io&scope=repository%3Alibrary%2Falpine%3Apull")
            );
            assert!(!request.headers().contains_key(header::AUTHORIZATION));
            return axum::Json(json!({"token": "fixture-token", "access_token": "fixture-token"}))
                .into_response();
        }
        assert_eq!(
            request.headers()[header::AUTHORIZATION],
            "Bearer fixture-token"
        );
        if matches!(fixture, Fixture::Denied) {
            return StatusCode::FORBIDDEN.into_response();
        }
        let manifest = json!({
            "schemaVersion": 2, "mediaType": MANIFEST_TYPE,
            "config": descriptor(OCI_IMAGE_CONFIG, CONFIG),
            "layers": [descriptor("application/vnd.oci.image.layer.v1.tar+gzip", LAYER)]
        })
        .to_string();
        let path = request
            .uri()
            .path()
            .strip_prefix("/v2/library/alpine/")
            .unwrap();
        if path == "manifests/latest" {
            let mut linux = descriptor(MANIFEST_TYPE, manifest.as_bytes());
            linux["platform"] =
                json!({"os": "linux", "architecture": linux_oci_architecture().unwrap()});
            let index = json!({
                "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                "manifests": [linux]
            })
            .to_string();
            return ([("Docker-Content-Digest", digest(index.as_bytes()))], index).into_response();
        }
        if path == format!("manifests/{}", digest(manifest.as_bytes())) {
            return manifest.into_response();
        }
        if path == format!("blobs/{}", digest(CONFIG)) {
            return CONFIG.into_response();
        }
        assert_eq!(path, format!("blobs/{}", digest(LAYER)));
        match fixture {
            Fixture::Good => LAYER.into_response(),
            Fixture::Corrupt => (&b"bogus--layer"[..]).into_response(),
            Fixture::PrivateRedirect => (
                StatusCode::TEMPORARY_REDIRECT,
                [(header::LOCATION, "https://127.0.0.1/registry-private")],
            )
                .into_response(),
            Fixture::Denied => unreachable!("handled at registry admission"),
        }
    }

    #[tokio::test]
    async fn anonymous_pull_checks_platform_blob_integrity_and_egress_policy() {
        for fixture in [
            Fixture::Good,
            Fixture::Corrupt,
            Fixture::Denied,
            Fixture::PrivateRedirect,
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let app = Router::new()
                    .fallback(move |request| async move { mock_registry(request, fixture) });
                axum::serve(listener, app).await.unwrap();
            });
            let origin = format!("http://{address}");
            let client = EgressClient::new(
                EgressSettings {
                    local_origins: vec![origin.clone()],
                    request_timeout: Some(Duration::from_secs(2)),
                    ..EgressSettings::default()
                },
                &[],
            )
            .unwrap();
            let registry = Registry {
                client: &client,
                base: origin.parse().unwrap(),
                tokens: format!("{origin}/token").parse().unwrap(),
            };
            let result = registry.pull("library/alpine", "latest").await;
            server.abort();
            let _ = server.await;
            match fixture {
                Fixture::Good => {
                    let (config, layers) = result.unwrap();
                    assert_eq!(config, "sample-config");
                    assert_eq!(layers, vec![(Bytes::from_static(b"sample-layer"), true)]);
                }
                Fixture::Corrupt => assert!(matches!(result, Err(PullError::Integrity))),
                Fixture::Denied => assert!(matches!(result, Err(PullError::Denied))),
                Fixture::PrivateRedirect => assert!(matches!(
                    result,
                    Err(PullError::Transport(EgressError::DestinationDenied))
                )),
            }
        }
    }
}
