//! Layer download links are bearer capabilities issued after GetLayerVersion authorization.
//! AWS contract: https://docs.aws.amazon.com/lambda/latest/api/API_GetLayerVersion.html
use std::sync::OnceLock;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use locallycloud_state::StateCipher;
use serde::{Deserialize, Serialize};

use super::*;
use crate::layer_policy::LayerReference;

const LINK_LIFETIME_SECONDS: i64 = 10 * 60;
// Native transport safeguard, independent of AWS layer or IAM quotas.
const MAX_DOWNLOAD_TOKEN_LENGTH: usize = 1024;
const MAX_ENCODED_LAYER_ARN_LENGTH: usize = 1024;
const CIPHER_CONTEXT: &str = "lambda-layer-download-v1";

pub(super) struct LayerDownloads {
    endpoint: Mutex<String>,
    ephemeral_cipher: OnceLock<Result<StateCipher, LambdaError>>,
}

impl Default for LayerDownloads {
    fn default() -> Self {
        let config = locallycloud_core::config::LocallyCloudConfig::resolve(&|_| None)
            .expect("core configuration defaults are valid");
        let endpoint =
            locallycloud_core::endpoint::EndpointResolver::resolve(None, config.listen_addr);
        Self {
            endpoint: Mutex::new(endpoint.guest_endpoint().into()),
            ephemeral_cipher: OnceLock::new(),
        }
    }
}

pub(super) fn validate_endpoint(endpoint: &str) -> Result<String, String> {
    let uri: http::Uri = endpoint
        .parse()
        .map_err(|_| "invalid Lambda download endpoint")?;
    let authority = uri
        .authority()
        .ok_or("Lambda download endpoint requires a host")?
        .as_str();
    let invalid_port = !authority.ends_with(']')
        && authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>().ok().is_none_or(|port| port == 0));
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.host().is_none()
        || authority.contains('@')
        || invalid_port
        || uri.query().is_some()
        || !matches!(uri.path(), "" | "/")
        || endpoint.contains('#')
    {
        return Err("Lambda download endpoint requires an HTTP origin without credentials, path, query or fragment".into());
    }
    Ok(endpoint.trim_end_matches('/').into())
}

impl LayerDownloads {
    pub(super) fn set_endpoint(&self, endpoint: String) {
        *self.endpoint.lock().unwrap() = endpoint;
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DownloadClaim {
    issued_at: i64,
    expires_at: i64,
    code_sha256: String,
}

fn unavailable() -> LambdaError {
    LambdaError::InternalError("Lambda layer download signing is unavailable".into())
}
fn denied() -> LambdaError {
    LambdaError::AccessDenied("The layer download link is invalid or expired".into())
}

impl LambdaHandler {
    /// Set the advertised HTTP origin. Downloads use the same endpoint as the AWS APIs.
    pub fn set_layer_download_endpoint(&self, endpoint: &str) -> Result<(), String> {
        self.layer_download
            .set_endpoint(validate_endpoint(endpoint)?);
        Ok(())
    }

    fn with_download_cipher<T>(
        &self,
        operation: impl FnOnce(&StateCipher) -> Result<T, LambdaError>,
    ) -> Result<T, LambdaError> {
        let persistence = self.persistence.lock().unwrap().clone();
        if let Some(persistence) = persistence {
            return operation(persistence.layer_download_cipher());
        }
        match self
            .layer_download
            .ephemeral_cipher
            .get_or_init(|| StateCipher::ephemeral().map_err(|_| unavailable()))
        {
            Ok(cipher) => operation(cipher),
            Err(error) => Err(error.clone()),
        }
    }

    fn layer_download_token(
        &self,
        reference: &LayerReference,
        region: &str,
        code_sha256: &str,
        now: i64,
    ) -> Result<String, LambdaError> {
        let claim = DownloadClaim {
            issued_at: now,
            expires_at: now
                .checked_add(LINK_LIFETIME_SECONDS)
                .ok_or_else(unavailable)?,
            code_sha256: code_sha256.into(),
        };
        let plaintext = serde_json::to_vec(&claim).map_err(|_| unavailable())?;
        self.with_download_cipher(|cipher| {
            cipher
                .seal(&[CIPHER_CONTEXT, &reference.arn(region)], &plaintext)
                .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
                .map_err(|_| unavailable())
        })
    }

    pub(super) fn layer_download_location(
        &self,
        req: &ServiceRequest,
        body: &mut Option<Value>,
    ) -> Result<(), LambdaError> {
        let Some(body) = body else {
            return Ok(());
        };
        let Some(arn) = body
            .get("LayerVersionArn")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return Ok(());
        };
        let Some(content) = body.get_mut("Content").and_then(Value::as_object_mut) else {
            return Ok(());
        };
        let reference = LayerReference::parse(&arn, &req.region)?;
        let hash = content
            .get("CodeSha256")
            .and_then(Value::as_str)
            .ok_or_else(unavailable)?;
        let token = self.layer_download_token(
            &reference,
            &req.region,
            hash,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )?;
        let layer_arn = crate::model::layer_arn(&req.region, &reference.owner, &reference.name);
        let endpoint = self.layer_download.endpoint.lock().unwrap();
        let location = format!(
            "{endpoint}/2018-10-31/layers/{}/versions/{}/content?token={token}",
            encode_path(&layer_arn, false),
            reference.version
        );
        content.insert("Location".into(), Value::String(location));
        Ok(())
    }

    pub(super) fn download_layer(&self, req: &ServiceRequest) -> Response {
        match self.layer_download_bytes(req, time::OffsetDateTime::now_utc().unix_timestamp()) {
            Ok(bytes) => {
                let mut response = Response::new(Body::from(bytes));
                let headers = response.headers_mut();
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/zip"),
                );
                headers.insert(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                );
                headers.insert(
                    "x-content-type-options",
                    HeaderValue::from_static("nosniff"),
                );
                response
            }
            Err(error) => error.into_response(&req.request_id, None),
        }
    }

    fn layer_download_bytes(&self, req: &ServiceRequest, now: i64) -> Result<Vec<u8>, LambdaError> {
        if req.method != Method::GET {
            return Err(denied());
        }
        let segments: Vec<_> = req.uri.path().split('/').collect();
        let ["", "2018-10-31", "layers", name, "versions", version, "content"] =
            segments.as_slice()
        else {
            return Err(denied());
        };
        if name.len() > MAX_ENCODED_LAYER_ARN_LENGTH {
            return Err(denied());
        }
        let decoded = percent_decode_path(name);
        let arn =
            locallycloud_core::integration::arn::Arn::parse(&decoded).map_err(|_| denied())?;
        let reference = LayerReference::parse(&format!("{decoded}:{version}"), &arn.region)
            .map_err(|_| denied())?;
        let query = req.uri.query().ok_or_else(denied)?;
        let (key, token) = query.split_once('=').ok_or_else(denied)?;
        if key != "token"
            || token.is_empty()
            || token.len() > MAX_DOWNLOAD_TOKEN_LENGTH
            || token.contains('&')
        {
            return Err(denied());
        }
        let encrypted = URL_SAFE_NO_PAD.decode(token).map_err(|_| denied())?;
        let claim: DownloadClaim = self.with_download_cipher(|cipher| {
            let plain = cipher
                .open(&[CIPHER_CONTEXT, &reference.arn(&arn.region)], &encrypted)
                .map_err(|_| denied())?;
            serde_json::from_slice(&plain).map_err(|_| denied())
        })?;
        if claim.issued_at > now
            || claim.expires_at <= now
            || claim.expires_at.checked_sub(claim.issued_at) != Some(LINK_LIFETIME_SECONDS)
        {
            return Err(denied());
        }
        let layer = self
            .layers
            .get_version_for_execution(
                &reference.owner,
                &arn.region,
                &reference.name,
                reference.version,
            )
            .ok_or_else(denied)?;
        if layer.code_sha256 != claim.code_sha256 {
            return Err(denied());
        }
        Ok(layer.code_zip)
    }
}

#[cfg(test)]
mod tests;
