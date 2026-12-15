use std::collections::BTreeMap;

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::{archive::valid_path, deployment::Files};

// @aws-amplifygen3/deployment-manifest 1.0.0 and adapter-nodejs 1.0.0.
pub(super) const MANIFEST_NAME: &str = "deployment-manifest.json";
const VERSION: u32 = 1;
const CATCH_ALL: &str = "^/.*$";
const MAX_ROUTES: usize = 25;
const MAX_PATTERN: usize = 1024;
const MAX_REGEX_SIZE: usize = 64 * 1024;

pub(super) struct Compute {
    pub entrypoint: String,
    pub files: Files,
}

pub(super) struct HostingManifest {
    routes: Vec<(Regex, Target)>,
    pub compute: Resource,
    pub static_assets: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    version: u32,
    routes: Vec<Route>,
    compute: BTreeMap<String, Resource>,
    static_assets: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    source: String,
    target: Target,
    fallback: Option<Target>,
}

#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum Target {
    Compute { compute_name: String },
    Static,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Resource {
    runtime: Runtime,
    pub directory: String,
    pub entrypoint: String,
}

#[derive(Deserialize, PartialEq, Eq)]
enum Runtime {
    #[serde(rename = "NodeJs-24.x")]
    Node24,
}

fn overlapping(left: &str, right: &str) -> bool {
    left == right
        || left
            .strip_prefix(right)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl HostingManifest {
    pub(super) fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let Document {
            version,
            routes,
            compute,
            static_assets,
        } = serde_json::from_slice(bytes)
            .map_err(|_| "Unsupported or invalid Gen 3 deployment manifest")?;
        if version != VERSION
            || routes.len() > MAX_ROUTES
            || !routes.last().is_some_and(|route| route.source == CATCH_ALL)
            || compute.len() != 1
        {
            return Err("Gen 3 deployments require version 1, one compute resource and a final catch-all route");
        }
        let Some((name, compute)) = compute.into_iter().next() else {
            return Err("Missing Gen 3 deployment compute");
        };
        if !valid_path(&compute.directory)
            || !valid_path(&compute.entrypoint)
            || !matches!(compute.runtime, Runtime::Node24)
            || (!static_assets.is_empty()
                && (!valid_path(&static_assets)
                    || overlapping(&static_assets, &compute.directory)
                    || overlapping(&compute.directory, &static_assets)))
        {
            return Err("Invalid Gen 3 deployment asset paths");
        }
        let mut uses_compute = false;
        let mut compiled = Vec::with_capacity(routes.len());
        for Route {
            source,
            target,
            fallback,
        } in routes
        {
            if source.len() > MAX_PATTERN || fallback.is_some_and(|fallback| fallback != target) {
                return Err("Unsupported Gen 3 deployment route");
            }
            match &target {
                Target::Compute { compute_name } if compute_name == &name => uses_compute = true,
                Target::Static if !static_assets.is_empty() => {}
                Target::Compute { .. } | Target::Static => {
                    return Err("Gen 3 route has no matching resource")
                }
            }
            let pattern = RegexBuilder::new(&source)
                .size_limit(MAX_REGEX_SIZE)
                .build()
                .map_err(|_| "Unsupported or invalid Gen 3 route pattern")?;
            compiled.push((pattern, target));
        }
        if !uses_compute {
            return Err("Gen 3 deployment compute is not targeted by any route");
        }
        Ok(Self {
            routes: compiled,
            compute,
            static_assets,
        })
    }

    pub(super) fn target(&self, path: &str) -> Option<&Target> {
        self.routes
            .iter()
            .find_map(|(pattern, target)| pattern.is_match(path).then_some(target))
    }
}
