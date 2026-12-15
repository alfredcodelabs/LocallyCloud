use serde::Deserialize;

use crate::{archive::Archive, deployment::Files};

const MANIFEST: &str = "deploy-manifest.json";
const WRAPPED_MANIFEST: &str = ".amplify-hosting/deploy-manifest.json";
const MAX_MANIFEST: usize = 64 * 1024;
const STATIC_MANIFEST_VERSION: u32 = 1;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    version: u32,
    routes: Vec<Route>,
    #[serde(default)]
    compute_resources: Vec<serde_json::Value>,
    #[serde(rename = "framework")]
    _framework: Option<serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    path: String,
    target: RouteTarget,
}

#[derive(Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
enum RouteTarget {
    Static,
}

pub(super) fn read(bytes: &[u8]) -> Result<Files, &'static str> {
    let mut files = Archive::extract(bytes)?;
    let manifest = files.remove(MANIFEST);
    let wrapped = files.remove(WRAPPED_MANIFEST);
    let (manifest, prefix) = match (manifest, wrapped) {
        (Some(manifest), None) => (manifest, "static/"),
        (None, Some(manifest)) => (manifest, ".amplify-hosting/static/"),
        (Some(_), Some(_)) => return Err("ZIP contains multiple deployment manifests"),
        (None, None) => {
            for config in ["amplify.jsonc", "amplify.json"] {
                files.remove(config);
            }
            return require_index(files);
        }
    };
    if manifest.len() > MAX_MANIFEST {
        return Err("Deployment manifest exceeds the local limit");
    }
    let settings: Manifest = serde_json::from_slice(&manifest)
        .map_err(|_| "Unsupported or invalid deployment manifest")?;
    let [Route {
        path,
        target: RouteTarget::Static,
    }] = settings.routes.as_slice()
    else {
        return Err("Deployment manifest must have one static catch-all route");
    };
    if settings.version != STATIC_MANIFEST_VERSION
        || !settings.compute_resources.is_empty()
        || path != "/*"
    {
        return Err("Only version 1 static catch-all deployments are supported");
    }
    require_index(
        files
            .into_iter()
            .filter_map(|(path, bytes)| {
                let path = path.strip_prefix(prefix)?;
                Some((path.to_owned(), bytes))
            })
            .collect(),
    )
}

fn require_index(files: Files) -> Result<Files, &'static str> {
    if !files.contains_key("index.html") {
        return Err("The static deployment must contain index.html");
    }
    Ok(files)
}
