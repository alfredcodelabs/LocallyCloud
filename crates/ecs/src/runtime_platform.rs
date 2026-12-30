use locallycloud_core::integration::ecr::linux_oci_architecture;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::EcsError;

pub(super) const MEMBER: &str = "runtimePlatform";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PlatformCompatibility {
    Native,
    Foreign,
}

impl PlatformCompatibility {
    pub(super) fn require_native(self) -> Result<(), EcsError> {
        match self {
            Self::Native => Ok(()),
            Self::Foreign => Err(EcsError::UnsupportedMember(
                "runtimePlatform.cpuArchitecture on this host",
            )),
        }
    }
}

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum OperatingSystemFamily {
    Linux,
    #[serde(rename = "WINDOWS_SERVER_2016_FULL")]
    WindowsServer2016Full,
    #[serde(rename = "WINDOWS_SERVER_2019_CORE")]
    WindowsServer2019Core,
    #[serde(rename = "WINDOWS_SERVER_2019_FULL")]
    WindowsServer2019Full,
    #[serde(rename = "WINDOWS_SERVER_2004_CORE")]
    WindowsServer2004Core,
    #[serde(rename = "WINDOWS_SERVER_20H2_CORE")]
    WindowsServer20H2Core,
    #[serde(rename = "WINDOWS_SERVER_2022_CORE")]
    WindowsServer2022Core,
    #[serde(rename = "WINDOWS_SERVER_2022_FULL")]
    WindowsServer2022Full,
    #[serde(rename = "WINDOWS_SERVER_2025_CORE")]
    WindowsServer2025Core,
    #[serde(rename = "WINDOWS_SERVER_2025_FULL")]
    WindowsServer2025Full,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
enum CpuArchitecture {
    #[serde(rename = "ARM64")]
    Arm64,
    #[serde(rename = "X86_64")]
    X86_64,
}

impl CpuArchitecture {
    fn oci_name(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "amd64",
        }
    }
}

/// ECS task definitions retain optional members as submitted.
/// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RuntimePlatform.html
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct RuntimePlatform {
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu_architecture: Option<CpuArchitecture>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operating_system_family: Option<OperatingSystemFamily>,
}

impl RuntimePlatform {
    pub(super) fn validate(&self) -> Result<(), EcsError> {
        if self
            .operating_system_family
            .is_some_and(|family| family != OperatingSystemFamily::Linux)
        {
            return Err(EcsError::UnsupportedMember(
                "runtimePlatform.operatingSystemFamily other than LINUX",
            ));
        }
        Ok(())
    }

    pub(super) fn compatibility(definition: &Value) -> Result<PlatformCompatibility, EcsError> {
        let Some(platform) = definition.get(MEMBER) else {
            return Ok(PlatformCompatibility::Native);
        };
        let platform = Self::deserialize(platform).map_err(|_| EcsError::Internal)?;
        Ok(match platform.cpu_architecture {
            Some(architecture) if linux_oci_architecture() != Some(architecture.oci_name()) => {
                PlatformCompatibility::Foreign
            }
            Some(_) | None => PlatformCompatibility::Native,
        })
    }
}
