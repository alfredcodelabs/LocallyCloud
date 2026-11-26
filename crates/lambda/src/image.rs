//! Container image (`PackageType=Image`) code: `ImageUri` and `ImageConfig` parsing, and
//! resolution against the local ECR through its typed integration capability.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use locallycloud_compute::oci_image::LayerCompression;
use locallycloud_core::integration::ecr::{
    EcrImage, EcrImageError, EcrImageLayer, EcrImageReference,
};

use crate::error::LambdaError;

/// AWS quota: maximum uncompressed image size, including all layers.
pub const MAX_IMAGE_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// AWS API limits for `ImageConfig.EntryPoint` and `ImageConfig.Command`.
const MAX_IMAGE_COMMAND_ITEMS: usize = 1500;
const MAX_WORKING_DIRECTORY_CHARS: usize = 1000;
const MAX_TAG_CHARS: usize = 128;

/// A parsed `ImageUri`: `<account>.dkr.ecr.<region>.<amazonaws.com|localhost>[:port]/<repo>`
/// followed by `:<tag>` or `@sha256:<digest>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageUri {
    host: String,
    account: String,
    region: String,
    repository: String,
    reference: EcrImageReference,
}

impl ImageUri {
    pub fn parse(uri: &str) -> Result<Self, LambdaError> {
        let invalid = || {
            LambdaError::InvalidParameterValue(format!(
                "Source image {uri} is not valid. Provide a valid source image."
            ))
        };
        let (host, path) = uri.split_once('/').ok_or_else(invalid)?;
        let (domain, port) = match host.split_once(':') {
            Some((domain, port)) => (domain, Some(port)),
            None => (host, None),
        };
        if port.is_some_and(|port| port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit())) {
            return Err(invalid());
        }
        let (account, rest) = domain.split_once(".dkr.ecr.").ok_or_else(invalid)?;
        let region = rest
            .strip_suffix(".amazonaws.com")
            .or_else(|| rest.strip_suffix(".localhost"))
            .ok_or_else(invalid)?;
        let valid_account = account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit());
        let valid_region = !region.is_empty()
            && region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !valid_account || !valid_region {
            return Err(invalid());
        }
        let (repository, reference) = match path.split_once('@') {
            Some((repository, digest)) => {
                let hex = digest.strip_prefix("sha256:").ok_or_else(invalid)?;
                if hex.len() != 64
                    || !hex
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(invalid());
                }
                (repository, EcrImageReference::Digest(digest.to_owned()))
            }
            None => {
                let (repository, tag) = path.rsplit_once(':').ok_or_else(invalid)?;
                let valid_tag = !tag.is_empty()
                    && tag.len() <= MAX_TAG_CHARS
                    && tag.bytes().enumerate().all(|(index, b)| {
                        b.is_ascii_alphanumeric() || b == b'_' || (index > 0 && b".-".contains(&b))
                    });
                if !valid_tag {
                    return Err(invalid());
                }
                (repository, EcrImageReference::Tag(tag.to_owned()))
            }
        };
        if repository.is_empty() || repository.contains(':') {
            return Err(invalid());
        }
        Ok(Self {
            host: host.to_owned(),
            account: account.to_owned(),
            region: region.to_owned(),
            repository: repository.to_owned(),
            reference,
        })
    }

    /// Lambda pulls only from the function's own account and region.
    pub fn check_scope(&self, uri: &str, account: &str, region: &str) -> Result<(), LambdaError> {
        if self.region != region {
            return Err(LambdaError::InvalidParameterValue(format!(
                "Source image {uri} must be in the same region as the function ({region})."
            )));
        }
        if self.account != account {
            return Err(LambdaError::NotImplemented(
                "Cross-account container images are not supported".into(),
            ));
        }
        Ok(())
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn reference(&self) -> &EcrImageReference {
        &self.reference
    }
}

/// `ImageConfig` overrides supplied by the caller.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub struct ImageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
}

impl ImageConfig {
    /// Parse `ImageConfig` from a request, if present.
    pub fn from_input(input: &Value) -> Result<Option<Self>, LambdaError> {
        let Some(value) = input.get("ImageConfig") else {
            return Ok(None);
        };
        let config: Self = serde_json::from_value(value.clone()).map_err(|error| {
            LambdaError::InvalidParameterValue(format!("Invalid ImageConfig: {error}"))
        })?;
        for (field, items) in [
            ("EntryPoint", &config.entry_point),
            ("Command", &config.command),
        ] {
            if items
                .as_ref()
                .is_some_and(|items| items.len() > MAX_IMAGE_COMMAND_ITEMS)
            {
                return Err(LambdaError::InvalidParameterValue(format!(
                    "ImageConfig.{field} must contain at most {MAX_IMAGE_COMMAND_ITEMS} items"
                )));
            }
        }
        if config
            .working_directory
            .as_ref()
            .is_some_and(|directory| directory.chars().count() > MAX_WORKING_DIRECTORY_CHARS)
        {
            return Err(LambdaError::InvalidParameterValue(format!(
                "ImageConfig.WorkingDirectory must contain at most {MAX_WORKING_DIRECTORY_CHARS} characters"
            )));
        }
        Ok(Some(config))
    }

    fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Process defaults recorded in the image configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageDefaults {
    pub architecture: Option<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: Option<String>,
    pub env: Vec<String>,
}

impl ImageDefaults {
    fn from_config(config: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(config).ok()?;
        let process = &value["config"];
        let strings = |field: &str| -> Option<Vec<String>> {
            match &process[field] {
                Value::Null => Some(Vec::new()),
                Value::Array(items) => items
                    .iter()
                    .map(|item| item.as_str().map(String::from))
                    .collect(),
                _ => None,
            }
        };
        let architecture = match value["architecture"].as_str() {
            Some("amd64") => Some("x86_64".to_owned()),
            Some(other) => Some(other.to_owned()),
            None => None,
        };
        Some(Self {
            architecture,
            entrypoint: strings("Entrypoint")?,
            cmd: strings("Cmd")?,
            working_dir: process["WorkingDir"]
                .as_str()
                .filter(|dir| !dir.is_empty())
                .map(String::from),
            env: strings("Env")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageLayer {
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}

impl From<EcrImageLayer> for ImageLayer {
    fn from(layer: EcrImageLayer) -> Self {
        Self {
            digest: layer.digest,
            media_type: layer.media_type,
            size: layer.size,
        }
    }
}

/// The resolved image of an Image package function, persisted with the function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionImage {
    pub image_uri: String,
    pub resolved_image_uri: String,
    pub repository: String,
    pub manifest_digest: String,
    #[serde(default)]
    pub config: ImageConfig,
    pub defaults: ImageDefaults,
    pub layers: Vec<ImageLayer>,
}

impl FunctionImage {
    /// Validate a resolved ECR image the way Lambda does before accepting it.
    pub fn from_ecr(
        uri: &str,
        parsed: &ImageUri,
        image: EcrImage,
        config: ImageConfig,
    ) -> Result<Self, LambdaError> {
        let unsupported = || {
            LambdaError::InvalidParameterValue(format!(
                "The image manifest, config or layer media type for the source image {uri} is not supported."
            ))
        };
        let defaults = ImageDefaults::from_config(&image.config).ok_or_else(unsupported)?;
        if image
            .layers
            .iter()
            .any(|layer| LayerCompression::from_media_type(&layer.media_type).is_none())
        {
            return Err(unsupported());
        }
        let compressed = image
            .layers
            .iter()
            .try_fold(0u64, |total, layer| total.checked_add(layer.size));
        // Layers never shrink when unpacked, so a larger compressed image cannot fit.
        if compressed.is_none_or(|total| total > MAX_IMAGE_BYTES) {
            return Err(LambdaError::InvalidParameterValue(format!(
                "Image size exceeds the maximum allowed uncompressed size of {MAX_IMAGE_BYTES} bytes."
            )));
        }
        Ok(Self {
            image_uri: uri.to_owned(),
            resolved_image_uri: format!(
                "{}/{}@{}",
                parsed.host, parsed.repository, image.manifest_digest
            ),
            repository: parsed.repository.clone(),
            manifest_digest: image.manifest_digest,
            config,
            defaults,
            layers: image.layers.into_iter().map(ImageLayer::from).collect(),
        })
    }

    /// `CodeSha256` of an Image function: the manifest digest without its algorithm.
    pub fn code_sha256(&self) -> String {
        self.manifest_digest
            .strip_prefix("sha256:")
            .unwrap_or(&self.manifest_digest)
            .to_owned()
    }

    pub fn code_location(&self) -> Value {
        json!({
            "RepositoryType": "ECR",
            "ImageUri": self.image_uri,
            "ResolvedImageUri": self.resolved_image_uri,
        })
    }

    /// `ImageConfigResponse`, present only when the caller set an override.
    pub fn config_response(&self) -> Option<Value> {
        (!self.config.is_empty()).then(|| json!({ "ImageConfig": self.config }))
    }
}

/// Map ECR capability failures to the Lambda error a real pull failure returns.
pub fn ecr_error(uri: &str, error: EcrImageError) -> LambdaError {
    match error {
        EcrImageError::RepositoryNotFound | EcrImageError::ImageNotFound => {
            LambdaError::InvalidParameterValue(format!(
                "Source image {uri} does not exist. Provide a valid source image."
            ))
        }
        EcrImageError::AccessDenied => LambdaError::AccessDenied(
            "Lambda does not have permission to access the ECR image. Check the ECR permissions."
                .into(),
        ),
        EcrImageError::UnsupportedManifest(_) => LambdaError::InvalidParameterValue(format!(
            "The image manifest, config or layer media type for the source image {uri} is not supported."
        )),
        EcrImageError::Unavailable => {
            LambdaError::InternalError("The local ECR image store is unavailable".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn image(config: Value, media_type: &str) -> EcrImage {
        EcrImage {
            manifest_digest: DIGEST.into(),
            config: config.to_string().into(),
            layers: vec![EcrImageLayer {
                digest: "sha256:layer".into(),
                media_type: media_type.into(),
                size: 10,
            }],
        }
    }

    #[test]
    fn image_uris_parse_tags_digests_and_local_hosts() {
        let tagged =
            ImageUri::parse("000000000000.dkr.ecr.us-east-1.amazonaws.com/team/app:v1.2_x")
                .unwrap();
        assert_eq!(tagged.repository(), "team/app");
        assert_eq!(tagged.reference(), &EcrImageReference::Tag("v1.2_x".into()));
        let local = ImageUri::parse(&format!(
            "000000000000.dkr.ecr.eu-west-1.localhost:4566/app@{DIGEST}"
        ))
        .unwrap();
        assert_eq!(local.reference(), &EcrImageReference::Digest(DIGEST.into()));
        local
            .check_scope("uri", "000000000000", "eu-west-1")
            .unwrap();
        assert!(matches!(
            local.check_scope("uri", "000000000000", "us-east-1"),
            Err(LambdaError::InvalidParameterValue(_))
        ));
        assert!(matches!(
            local.check_scope("uri", "111111111111", "eu-west-1"),
            Err(LambdaError::NotImplemented(_))
        ));
        for invalid in [
            "app:latest",
            "docker.io/library/app:latest",
            "00000000000.dkr.ecr.us-east-1.amazonaws.com/app:latest",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/app",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:.bad",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/app@sha256:abc",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com:/app:latest",
            "000000000000.dkr.ecr.us-east-1.amazonaws.com/:latest",
        ] {
            assert!(ImageUri::parse(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn image_config_enforces_api_limits() {
        let config = ImageConfig::from_input(
            &json!({"ImageConfig":{"EntryPoint":["/bin/app"],"WorkingDirectory":"/var/task"}}),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            config.entry_point.as_deref(),
            Some(&["/bin/app".to_owned()][..])
        );
        assert!(ImageConfig::from_input(&json!({})).unwrap().is_none());
        for invalid in [
            json!({"ImageConfig":{"Command":vec!["x"; MAX_IMAGE_COMMAND_ITEMS + 1]}}),
            json!({"ImageConfig":{"WorkingDirectory":"d".repeat(MAX_WORKING_DIRECTORY_CHARS + 1)}}),
            json!({"ImageConfig":{"EntryPoint":"/bin/app"}}),
            json!({"ImageConfig":{"Unknown":true}}),
        ] {
            assert!(ImageConfig::from_input(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn resolved_images_record_defaults_and_reject_unsupported_layers() {
        let uri = "000000000000.dkr.ecr.us-east-1.amazonaws.com/app:latest";
        let parsed = ImageUri::parse(uri).unwrap();
        let config = json!({"architecture":"amd64","config":{"Entrypoint":["/lambda-entrypoint.sh"],"Cmd":["index.handler"],"WorkingDir":"/var/task","Env":["PATH=/usr/bin"]}});
        let resolved = FunctionImage::from_ecr(
            uri,
            &parsed,
            image(
                config.clone(),
                "application/vnd.docker.image.rootfs.diff.tar.gzip",
            ),
            ImageConfig::default(),
        )
        .unwrap();
        assert_eq!(resolved.defaults.architecture.as_deref(), Some("x86_64"));
        assert_eq!(resolved.defaults.cmd, ["index.handler"]);
        assert_eq!(resolved.defaults.working_dir.as_deref(), Some("/var/task"));
        assert_eq!(resolved.code_sha256(), DIGEST.trim_start_matches("sha256:"));
        assert_eq!(
            resolved.resolved_image_uri,
            format!("000000000000.dkr.ecr.us-east-1.amazonaws.com/app@{DIGEST}")
        );
        assert!(resolved.config_response().is_none());
        assert_eq!(resolved.code_location()["RepositoryType"], "ECR");

        let unsupported = FunctionImage::from_ecr(
            uri,
            &parsed,
            image(config, "application/vnd.oci.image.layer.v1.tar+bzip2"),
            ImageConfig::default(),
        );
        assert!(matches!(
            unsupported,
            Err(LambdaError::InvalidParameterValue(_))
        ));
        let malformed = FunctionImage::from_ecr(
            uri,
            &parsed,
            image(
                json!({"config":{"Cmd":"not a list"}}),
                "application/vnd.oci.image.layer.v1.tar",
            ),
            ImageConfig::default(),
        );
        assert!(matches!(
            malformed,
            Err(LambdaError::InvalidParameterValue(_))
        ));
    }
}
