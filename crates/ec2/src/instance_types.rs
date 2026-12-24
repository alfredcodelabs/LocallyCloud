//! Instance shapes from https://docs.aws.amazon.com/ec2/latest/instancetypes/gp.html.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

pub(super) const UNLIMITED_CPU_CREDITS: &str = "unlimited";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Architecture {
    X86_64,
    Arm64,
}

impl Architecture {
    pub const NATIVE: Self = if cfg!(target_arch = "aarch64") {
        Self::Arm64
    } else {
        Self::X86_64
    };

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Arm64 => "arm64",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct InstanceCapacity {
    pub architecture: Architecture,
    pub vcpus: u32,
    pub memory_mib: u32,
}

impl InstanceCapacity {
    // Persisted records from before the catalog ran the native demo with this capacity.
    pub(crate) const fn legacy_demo() -> Self {
        Self {
            architecture: Architecture::NATIVE,
            vcpus: 2,
            memory_mib: 1024,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct InstanceType {
    pub capacity: InstanceCapacity,
    pub burstable: bool,
}

pub(super) fn catalog() -> &'static BTreeMap<String, InstanceType> {
    static TYPES: LazyLock<BTreeMap<String, InstanceType>> = LazyLock::new(|| {
        resolve(include_str!("instance_types.json")).expect("valid embedded EC2 instance catalog")
    });
    &TYPES
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Graph {
    profiles: BTreeMap<String, Profile>,
    variants: Vec<Variants>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Variants {
    families: BTreeMap<String, String>,
    sizes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    #[serde(default)]
    extends: Vec<String>,
    architecture: Option<Architecture>,
    vcpus: Option<u32>,
    memory_mib: Option<u32>,
    burstable: Option<bool>,
}

impl Profile {
    fn merge(&mut self, other: &Self) -> Result<(), &'static str> {
        fn field<T: Copy + Eq>(
            current: &mut Option<T>,
            incoming: Option<T>,
        ) -> Result<(), &'static str> {
            if let Some(value) = incoming {
                if current.is_some_and(|previous| previous != value) {
                    return Err("conflicting inherited values");
                }
                *current = Some(value);
            }
            Ok(())
        }
        field(&mut self.architecture, other.architecture)?;
        field(&mut self.vcpus, other.vcpus)?;
        field(&mut self.memory_mib, other.memory_mib)?;
        field(&mut self.burstable, other.burstable)
    }

    fn properties(&self) -> Self {
        Self {
            extends: Vec::new(),
            architecture: self.architecture,
            vcpus: self.vcpus,
            memory_mib: self.memory_mib,
            burstable: self.burstable,
        }
    }

    fn shape(self) -> Option<InstanceType> {
        Some(InstanceType {
            capacity: InstanceCapacity {
                architecture: self.architecture?,
                vcpus: self.vcpus.filter(|count| *count > 0)?,
                memory_mib: self.memory_mib.filter(|size| *size > 0)?,
            },
            burstable: self.burstable?,
        })
    }
}

fn resolve(json: &str) -> Result<BTreeMap<String, InstanceType>, String> {
    let graph: Graph = serde_json::from_str(json).map_err(|error| error.to_string())?;
    let mut ready = BTreeMap::<&str, Profile>::new();
    let mut pending = BTreeSet::new();
    for (name, profile) in &graph.profiles {
        if profile
            .extends
            .iter()
            .any(|base| !graph.profiles.contains_key(base))
        {
            return Err(format!("missing base profile for {name}"));
        }
        pending.insert(name.as_str());
    }
    while !pending.is_empty() {
        let available: Vec<_> = pending
            .iter()
            .copied()
            .filter(|name| {
                graph.profiles[*name]
                    .extends
                    .iter()
                    .all(|base| ready.contains_key(base.as_str()))
            })
            .collect();
        if available.is_empty() {
            return Err(format!("cyclic profiles: {pending:?}"));
        }
        for name in available {
            let profile = &graph.profiles[name];
            let mut properties = profile.properties();
            for base in &profile.extends {
                properties
                    .merge(&ready[base.as_str()])
                    .map_err(|error| format!("{name}: {error}"))?;
            }
            ready.insert(name, properties);
            pending.remove(name);
        }
    }
    let mut types = BTreeMap::new();
    for variants in graph.variants {
        for (family, base) in variants.families {
            let family_profile = ready
                .get(base.as_str())
                .ok_or_else(|| format!("unknown family profile {base}"))?;
            for size in &variants.sizes {
                let name = format!("{family}.{size}");
                let mut properties = family_profile.properties();
                let size_profile = ready
                    .get(size.as_str())
                    .ok_or_else(|| format!("unknown size profile {size}"))?;
                properties
                    .merge(size_profile)
                    .map_err(|error| format!("{name}: {error}"))?;
                let shape = properties
                    .shape()
                    .ok_or_else(|| format!("incomplete capacity for {name}"))?;
                if types.insert(name.clone(), shape).is_some() {
                    return Err(format!("duplicate instance type {name}"));
                }
            }
        }
    }
    Ok(types)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_t_series_matrix_covers_every_declared_shape() {
        let expected = [
            ("nano", 2, 512),
            ("micro", 2, 1024),
            ("small", 2, 2048),
            ("medium", 2, 4096),
            ("large", 2, 8192),
            ("xlarge", 4, 16384),
            ("2xlarge", 8, 32768),
        ];
        let types = catalog();
        assert_eq!(types.len(), 3 * expected.len());
        for (family, architecture) in [
            ("t3", Architecture::X86_64),
            ("t3a", Architecture::X86_64),
            ("t4g", Architecture::Arm64),
        ] {
            for (size, vcpus, memory_mib) in expected {
                let shape = types[&format!("{family}.{size}")];
                assert_eq!(
                    shape.capacity,
                    InstanceCapacity {
                        architecture,
                        vcpus,
                        memory_mib
                    }
                );
                assert!(shape.burstable);
            }
        }
        assert!(!types.contains_key("t5.micro"));
    }

    #[test]
    fn invalid_graphs_cannot_publish_a_catalog() {
        let source = include_str!("instance_types.json");
        for (from, to, error) in [
            (
                "\"extends\": [\"burstable\"]",
                "\"extends\": [\"burstable-x86\"]",
                "cyclic profiles",
            ),
            (
                "\"extends\": [\"burstable\"]",
                "\"extends\": [\"missing\"]",
                "missing base",
            ),
            (
                "\"extends\": [\"two-vcpus\"], \"memory_mib\": 1024",
                "\"extends\": [\"two-vcpus\"], \"vcpus\": 3, \"memory_mib\": 1024",
                "conflicting inherited values",
            ),
            (
                "\"memory_mib\": 1024",
                "\"memory_mib\": 0",
                "incomplete capacity",
            ),
            (
                "\"nano\", \"micro\"",
                "\"nano\", \"micro\", \"micro\"",
                "duplicate instance type",
            ),
            (
                "\"nano\", \"micro\"",
                "\"nano\", \"unknown\"",
                "unknown size profile",
            ),
        ] {
            let altered = source.replacen(from, to, 1);
            assert_ne!(source, altered, "invalid mutation");
            let actual = resolve(&altered).err().expect("invalid catalog rejected");
            assert!(actual.contains(error), "expected {error}, got {actual}");
        }
    }
}
