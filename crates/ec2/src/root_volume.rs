//! Durable control-plane configuration for the bundled ECS image's root volume.
use super::*;
use std::fmt::Write as _;

const DEVICE_NAME: &str = "BlockDeviceMapping.1.DeviceName";
const VOLUME_SIZE: &str = "BlockDeviceMapping.1.Ebs.VolumeSize";
const VOLUME_TYPE: &str = "BlockDeviceMapping.1.Ebs.VolumeType";
const DELETE_ON_TERMINATION: &str = "BlockDeviceMapping.1.Ebs.DeleteOnTermination";
pub(super) const LAUNCH_FIELDS: &[&str] =
    &[DEVICE_NAME, VOLUME_SIZE, VOLUME_TYPE, DELETE_ON_TERMINATION];
const FILTERS: &[&str] = &[
    "volume-id",
    "attachment.instance-id",
    "availability-zone",
    "volume-type",
    "status",
];
const ATTACHED: &str = "attached";
const IN_USE: &str = "in-use";
// https://docs.aws.amazon.com/ebs/latest/userguide/general-purpose.html#gp3-performance
const GP3_BASELINE_IOPS: u32 = 3_000;
const GP3_BASELINE_THROUGHPUT_MIB_PER_SECOND: u32 = 125;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct RootVolumeConfig {
    pub(super) size_gib: u32,
    pub(super) volume_type: VolumeType,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum VolumeType {
    Gp2,
    Gp3,
}

impl VolumeType {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Gp2 => "gp2",
            Self::Gp3 => "gp3",
        }
    }

    // https://docs.aws.amazon.com/ebs/latest/userguide/ebs-volume-types.html
    fn maximum_size_gib(self) -> u32 {
        match self {
            Self::Gp2 => 16_384,
            Self::Gp3 => 65_536,
        }
    }
}

pub(super) fn parse_launch(
    input: &Input,
    image: &LocalImage,
) -> Result<Option<RootVolumeConfig>, Ec2Error> {
    if LAUNCH_FIELDS
        .iter()
        .all(|name| !input.fields.contains_key(*name))
    {
        return Ok(None);
    }
    let (name, defaults) = image
        .root_volume()
        .ok_or_else(|| Ec2Error::unsupported("BlockDeviceMapping"))?;
    if input.required(DEVICE_NAME)? != name {
        return Err(Ec2Error::unsupported("A non-root block device mapping"));
    }
    match input.one(DELETE_ON_TERMINATION)? {
        None | Some("true") => {}
        Some("false") => return Err(Ec2Error::unsupported(DELETE_ON_TERMINATION)),
        Some(_) => {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "DeleteOnTermination must be a boolean",
            ))
        }
    }
    let volume_type = match input.one(VOLUME_TYPE)? {
        None => defaults.volume_type,
        Some("gp2") => VolumeType::Gp2,
        Some("gp3") => VolumeType::Gp3,
        Some(_) => return Err(Ec2Error::unsupported(VOLUME_TYPE)),
    };
    let maximum = volume_type.maximum_size_gib();
    let size_gib = input
        .one(VOLUME_SIZE)?
        .map(|requested| {
            requested
                .parse::<u32>()
                .ok()
                .filter(|size| (defaults.size_gib..=maximum).contains(size))
                .ok_or_else(|| {
                    Ec2Error::new(
                        "InvalidParameterValue",
                        format!(
                            "Root volume size must be between {} and {maximum} GiB",
                            defaults.size_gib,
                        ),
                    )
                })
        })
        .transpose()?
        .unwrap_or(defaults.size_gib);
    Ok(Some(RootVolumeConfig {
        size_gib,
        volume_type,
    }))
}

pub(super) fn volume_id(instance_id: &str) -> Option<String> {
    let suffix = ec2_id_suffix(instance_id, "i-")?;
    Some(format!("vol-{suffix}"))
}

pub(super) fn fingerprint(
    input: &Input,
    image: &LocalImage,
    params: &mut BTreeMap<String, String>,
) {
    for field in LAUNCH_FIELDS {
        params.remove(*field);
    }
    if let Some(config) = input.root_volume.filter(|config| {
        image
            .root_volume()
            .is_some_and(|(_, defaults)| *config != defaults)
    }) {
        params.insert(VOLUME_SIZE.into(), config.size_gib.to_string());
        params.insert(VOLUME_TYPE.into(), config.volume_type.as_str().into());
    }
}

fn attached_volume(instance: &Instance) -> Option<(&'static str, RootVolumeConfig, String)> {
    if instance.state == InstanceState::Terminated {
        return None;
    }
    let (name, defaults) = local_image(&instance.spec.image_id)?.root_volume()?;
    Some((
        name,
        instance.root_volume.unwrap_or(defaults),
        volume_id(&instance.spec.instance_id)?,
    ))
}

pub(super) fn instance_mapping_xml(instance: &Instance) -> String {
    attached_volume(instance).map_or_else(String::new, |(name, _, id)| {
        format!(
            "<rootDeviceType>ebs</rootDeviceType><rootDeviceName>{name}</rootDeviceName>\
         <blockDeviceMapping><item><deviceName>{name}</deviceName><ebs><volumeId>{id}</volumeId>\
         <status>{ATTACHED}</status><deleteOnTermination>true</deleteOnTermination>\
         </ebs></item></blockDeviceMapping>"
        )
    })
}

impl Ec2Handler {
    pub(super) fn describe_root_volumes(
        &self,
        request: &ServiceRequest,
        input: &Input,
    ) -> Result<String, Ec2Error> {
        input.validate_describe(&["VolumeId"], FILTERS, &["MaxResults", "NextToken"])?;
        let ids = input
            .indexed("VolumeId")?
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        for id in &ids {
            if ec2_id_suffix(id, "vol-").is_none() {
                return Err(Ec2Error::new(
                    "InvalidVolumeID.Malformed",
                    format!("Invalid volume ID: {id}"),
                ));
            }
        }
        let page = QueryPage::parse(
            request,
            input,
            !ids.is_empty(),
            QueryPageResource::RootVolumes,
        )?;
        let filters = input.filters()?;
        let states = self
            .scopes
            .lock()
            .map_err(|_| Self::sharing_unavailable())?;
        let mut matches = BTreeMap::new();
        let mut found = std::collections::BTreeSet::new();
        for (_, scope) in states
            .iter()
            .filter(|((_, region), _)| region == &request.region)
        {
            for instance in scope
                .instances
                .values()
                .filter(|instance| instance.owner == request.account_id)
            {
                let Some((name, config, id)) = attached_volume(instance) else {
                    continue;
                };
                if !ids.is_empty() {
                    if !ids.contains(&id) {
                        continue;
                    }
                    found.insert(id.clone());
                }
                let zone = scope
                    .subnets
                    .get(&instance.spec.subnet_id)
                    .map_or("", |subnet| subnet.zone.as_str());
                if page.after.is_some_and(|after| id.as_str() <= after)
                    || !filters.iter().all(|(key, values)| {
                        let actual = match key.as_str() {
                            "volume-id" => &id,
                            "attachment.instance-id" => &instance.spec.instance_id,
                            "availability-zone" => zone,
                            "volume-type" => config.volume_type.as_str(),
                            "status" => IN_USE,
                            _ => return false,
                        };
                        values
                            .iter()
                            .any(|value| images::filter_matches(value, actual))
                    })
                {
                    continue;
                }
                matches.insert(id, (instance, name, config, zone));
                if matches.len().saturating_sub(1) > page.limit {
                    matches.pop_last();
                }
            }
        }
        if let Some(id) = ids.difference(&found).next() {
            return Err(Ec2Error::new(
                "InvalidVolume.NotFound",
                format!("The volume '{id}' does not exist"),
            ));
        }
        let truncated = matches.len() > page.limit;
        if truncated {
            matches.pop_last();
        }
        let mut body = String::from("<volumeSet>");
        for (id, (instance, device, config, zone)) in &matches {
            let _ = write!(
                body,
                "<item><volumeId>{id}</volumeId><size>{}</size><availabilityZone>{}</availabilityZone>\
                 <status>{IN_USE}</status><volumeType>{}</volumeType><encrypted>false</encrypted>",
                config.size_gib,
                escape(zone),
                config.volume_type.as_str(),
            );
            if config.volume_type == VolumeType::Gp3 {
                let _ = write!(
                    body,
                    "<iops>{GP3_BASELINE_IOPS}</iops><throughput>{GP3_BASELINE_THROUGHPUT_MIB_PER_SECOND}</throughput>"
                );
            }
            let _ = write!(
                body,
                "<attachmentSet><item><volumeId>{id}</volumeId><instanceId>{}</instanceId>\
                 <device>{device}</device><status>{ATTACHED}</status><deleteOnTermination>true</deleteOnTermination>\
                 </item></attachmentSet></item>",
                escape(&instance.spec.instance_id),
            );
        }
        body.push_str("</volumeSet>");
        if let Some((id, _)) = matches.last_key_value().filter(|_| truncated) {
            let _ = write!(body, "<nextToken>{}{id}</nextToken>", escape(&page.prefix));
        }
        Ok(body)
    }
}
