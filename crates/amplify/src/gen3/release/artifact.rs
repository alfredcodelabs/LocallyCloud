use serde::Deserialize;

use crate::{
    archive::{valid_path, Archive},
    deployment::Files,
};

use super::manifest::{Compute, HostingManifest, MANIFEST_NAME};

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

pub(super) struct Artifact {
    pub files: Files,
    pub compute: Option<Compute>,
    pub manifest: Option<Vec<u8>>,
}

pub(super) fn read(bytes: &[u8]) -> Result<Artifact, &'static str> {
    from_files(Archive::extract(bytes)?)
}

pub(super) fn from_files(mut files: Files) -> Result<Artifact, &'static str> {
    let manifest = files.remove(MANIFEST);
    let wrapped = files.remove(WRAPPED_MANIFEST);
    let modern = files.remove(MANIFEST_NAME);
    let modern_wrapped = files.remove(&format!(".amplify/{MANIFEST_NAME}"));
    if let Some((modern, prefix)) = match (modern, modern_wrapped) {
        (Some(manifest), None) => Some((manifest, "")),
        (None, Some(manifest)) => Some((manifest, ".amplify/")),
        (Some(_), Some(_)) => return Err("ZIP contains multiple deployment manifests"),
        (None, None) => None,
    } {
        if manifest.is_some() || wrapped.is_some() {
            return Err("ZIP contains multiple deployment manifests");
        }
        return read_modern(files, modern, prefix);
    }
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

fn require_index(files: Files) -> Result<Artifact, &'static str> {
    if !files.contains_key("index.html") {
        return Err("The static deployment must contain index.html");
    }
    Ok(Artifact {
        files,
        compute: None,
        manifest: None,
    })
}

fn read_modern(files: Files, document: Vec<u8>, prefix: &str) -> Result<Artifact, &'static str> {
    if document.len() > MAX_MANIFEST {
        return Err("Deployment manifest exceeds the local limit");
    }
    let manifest = HostingManifest::parse(&document)?;
    let compute_prefix = format!("{prefix}{}/", manifest.compute.directory);
    let static_prefix = (!manifest.static_assets.is_empty())
        .then(|| format!("{prefix}{}/", manifest.static_assets));
    let mut assets = Files::new();
    let mut code = Files::new();
    for (path, bytes) in files {
        if let Some(path) = path.strip_prefix(&compute_prefix) {
            code.insert(path.to_owned(), bytes);
        } else if let Some(path) = static_prefix
            .as_ref()
            .and_then(|root| path.strip_prefix(root))
        {
            assets.insert(path.to_owned(), bytes);
        }
    }
    if !code.contains_key(&manifest.compute.entrypoint) {
        return Err("Deployment compute entrypoint is missing");
    }
    if code.keys().any(|path| {
        let mut parent = path.as_str();
        while let Some((directory, _)) = parent.rsplit_once('/') {
            if code.contains_key(directory) {
                return true;
            }
            parent = directory;
        }
        !valid_path(path)
    }) {
        return Err("Conflicting deployment compute paths");
    }
    if static_prefix.is_some() && assets.is_empty() {
        return Err("Deployment static assets are missing");
    }
    Ok(Artifact {
        files: assets,
        compute: Some(Compute {
            entrypoint: manifest.compute.entrypoint,
            files: code,
        }),
        manifest: Some(document),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gen3::{release::manifest::Target, tests::zip};

    // Shape emitted by @aws-amplifygen3/adapter-nodejs 1.0.0 (static-with-api build).
    const ADAPTER_MANIFEST: &str = r#"{
      "version":1,
      "routes":[
        {"source":"^/api(?:/.*)?$", "target":{"kind":"compute","computeName":"default"},
         "fallback":{"kind":"compute","computeName":"default"}},
        {"source":"^/.*$", "target":{"kind":"static"}, "fallback":{"kind":"static"}}
      ],
      "compute":{"default":{"runtime":"NodeJs-24.x","directory":"compute/default","entrypoint":"index.js"}},
      "staticAssets":"static"
    }"#;

    #[test]
    fn gen3_adapter_routes_follow_manifest_order_and_never_publish_compute_files_as_assets() {
        let archive = zip(&[
            (
                ".amplify/deployment-manifest.json",
                ADAPTER_MANIFEST.as_bytes(),
            ),
            (".amplify/static/index.html", b"static"),
            (".amplify/static/api/index.html", b"shadowed"),
            (".amplify/compute/default/index.js", b"server"),
        ]);
        let artifact = read(&archive).unwrap();
        let manifest = HostingManifest::parse(&artifact.manifest.unwrap()).unwrap();
        assert!(matches!(
            manifest.target("/api"),
            Some(Target::Compute { .. })
        ));
        assert!(matches!(
            manifest.target("/api/index.html"),
            Some(Target::Compute { .. })
        ));
        assert!(matches!(manifest.target("/apix"), Some(Target::Static)));
        assert_eq!(
            artifact
                .files
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["api/index.html", "index.html"]
        );
        let compute = artifact.compute.unwrap();
        assert_eq!(compute.entrypoint, "index.js");
        assert_eq!(compute.files["index.js"], b"server");
    }

    #[test]
    fn gen3_adapter_rejects_escaping_and_ambiguous_compute_paths() {
        for document in [
            ADAPTER_MANIFEST.replace("compute/default", "../outside"),
            ADAPTER_MANIFEST.replace("index.js", "../index.js"),
            ADAPTER_MANIFEST.replace(
                "\"staticAssets\":\"static\"",
                "\"staticAssets\":\"compute\"",
            ),
        ] {
            assert!(HostingManifest::parse(document.as_bytes()).is_err());
        }
        let archive = zip(&[
            (MANIFEST_NAME, ADAPTER_MANIFEST.as_bytes()),
            ("static/index.html", b"static"),
            ("compute/default/index.js", b"server"),
            ("compute/default/index.js/file", b"child"),
        ]);
        assert!(matches!(
            read(&archive),
            Err("Conflicting deployment compute paths")
        ));
    }
}
