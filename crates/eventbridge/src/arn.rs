use std::fmt;

use crate::error::EventsError;

const MAX_EVENT_BUS_SELECTOR_LENGTH: usize = 1600;
const AWS_ACCOUNT_ID_LENGTH: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EbArn {
    EventBus {
        region: String,
        account: String,
        name: String,
    },
    Rule {
        region: String,
        account: String,
        bus: String,
        name: String,
    },
    Archive {
        region: String,
        account: String,
        name: String,
    },
    Connection {
        region: String,
        account: String,
        name: String,
    },
    ApiDestination {
        region: String,
        account: String,
        name: String,
    },
    Schedule {
        region: String,
        account: String,
        group: String,
        name: String,
    },
    ScheduleGroup {
        region: String,
        account: String,
        name: String,
    },
    Pipe {
        region: String,
        account: String,
        name: String,
    },
}

impl EbArn {
    pub(crate) fn event_bus(value: &str, account: &str, region: &str) -> Result<Self, EventsError> {
        let invalid = || EventsError::Validation("EventBusName must identify an event bus".into());
        if value.is_empty() || value.len() > MAX_EVENT_BUS_SELECTOR_LENGTH {
            return Err(invalid());
        }
        let bus = if value.starts_with("arn:") {
            match Self::parse(value)? {
                bus @ Self::EventBus { .. }
                    if bus.account().len() == AWS_ACCOUNT_ID_LENGTH
                        && bus.account().bytes().all(|byte| byte.is_ascii_digit())
                        && bus
                            .region()
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') =>
                {
                    bus
                }
                _ => return Err(invalid()),
            }
        } else {
            Self::EventBus {
                region: region.into(),
                account: account.into(),
                name: value.into(),
            }
        };
        let Self::EventBus { name, .. } = &bus else {
            return Err(invalid());
        };
        let valid_segment = |segment: &str| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
        };
        let valid_name = match name.strip_prefix("aws.partner/") {
            Some(partner) => {
                partner.split('/').count() >= 2 && partner.split('/').all(valid_segment)
            }
            None => valid_segment(name),
        };
        if !valid_name {
            return Err(invalid());
        }
        Ok(bus)
    }

    pub fn region(&self) -> &str {
        match self {
            Self::EventBus { region, .. }
            | Self::Rule { region, .. }
            | Self::Archive { region, .. }
            | Self::Connection { region, .. }
            | Self::ApiDestination { region, .. }
            | Self::Schedule { region, .. }
            | Self::ScheduleGroup { region, .. }
            | Self::Pipe { region, .. } => region,
        }
    }

    pub fn account(&self) -> &str {
        match self {
            Self::EventBus { account, .. }
            | Self::Rule { account, .. }
            | Self::Archive { account, .. }
            | Self::Connection { account, .. }
            | Self::ApiDestination { account, .. }
            | Self::Schedule { account, .. }
            | Self::ScheduleGroup { account, .. }
            | Self::Pipe { account, .. } => account,
        }
    }

    pub fn parse(value: &str) -> Result<Self, EventsError> {
        let mut parts = value.splitn(6, ':');
        if parts.next() != Some("arn") || parts.next() != Some("aws") {
            return Err(EventsError::Validation("invalid ARN".into()));
        }
        let service = parts.next().unwrap_or_default();
        let region = parts.next().unwrap_or_default().to_string();
        let account = parts.next().unwrap_or_default().to_string();
        let resource = parts.next().unwrap_or_default();
        if region.is_empty() || account.is_empty() || resource.is_empty() {
            return Err(EventsError::Validation("invalid ARN".into()));
        }
        let segments: Vec<&str> = resource.split('/').collect();
        let invalid = || EventsError::Validation("invalid EventBridge ARN".into());
        match (service, segments.as_slice()) {
            ("events", ["event-bus", names @ ..]) if !names.is_empty() => Ok(Self::EventBus {
                region,
                account,
                name: names.join("/"),
            }),
            ("events", ["rule", name]) => Ok(Self::Rule {
                region,
                account,
                bus: "default".into(),
                name: (*name).into(),
            }),
            ("events", ["rule", bus @ .., name]) if !bus.is_empty() => Ok(Self::Rule {
                region,
                account,
                bus: bus.join("/"),
                name: (*name).into(),
            }),
            ("events", ["archive", name]) => Ok(Self::Archive {
                region,
                account,
                name: (*name).into(),
            }),
            ("events", ["connection", name, _]) | ("events", ["connection", name]) => {
                Ok(Self::Connection {
                    region,
                    account,
                    name: (*name).into(),
                })
            }
            ("events", ["api-destination", name, _]) | ("events", ["api-destination", name]) => {
                Ok(Self::ApiDestination {
                    region,
                    account,
                    name: (*name).into(),
                })
            }
            ("scheduler", ["schedule", group, name]) => Ok(Self::Schedule {
                region,
                account,
                group: (*group).into(),
                name: (*name).into(),
            }),
            ("scheduler", ["schedule-group", name]) => Ok(Self::ScheduleGroup {
                region,
                account,
                name: (*name).into(),
            }),
            ("pipes", ["pipe", name]) => Ok(Self::Pipe {
                region,
                account,
                name: (*name).into(),
            }),
            _ => Err(invalid()),
        }
    }
}
impl fmt::Display for EbArn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EventBus {
                region,
                account,
                name,
            } => write!(f, "arn:aws:events:{region}:{account}:event-bus/{name}"),
            Self::Rule {
                region,
                account,
                bus,
                name,
            } if bus == "default" => write!(f, "arn:aws:events:{region}:{account}:rule/{name}"),
            Self::Rule {
                region,
                account,
                bus,
                name,
            } => write!(f, "arn:aws:events:{region}:{account}:rule/{bus}/{name}"),
            Self::Archive {
                region,
                account,
                name,
            } => write!(f, "arn:aws:events:{region}:{account}:archive/{name}"),
            Self::Connection {
                region,
                account,
                name,
            } => write!(f, "arn:aws:events:{region}:{account}:connection/{name}"),
            Self::ApiDestination {
                region,
                account,
                name,
            } => write!(
                f,
                "arn:aws:events:{region}:{account}:api-destination/{name}"
            ),
            Self::Schedule {
                region,
                account,
                group,
                name,
            } => write!(
                f,
                "arn:aws:scheduler:{region}:{account}:schedule/{group}/{name}"
            ),
            Self::ScheduleGroup {
                region,
                account,
                name,
            } => write!(
                f,
                "arn:aws:scheduler:{region}:{account}:schedule-group/{name}"
            ),
            Self::Pipe {
                region,
                account,
                name,
            } => write!(f, "arn:aws:pipes:{region}:{account}:pipe/{name}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PutEventsRequestEntry.EventBusName and CreateEventBus.Name / EventSourceName:
    // https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_PutEventsRequestEntry.html
    // https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_CreateEventBus.html
    #[test]
    fn event_bus_selector_validates_resource_boundaries_and_preserves_partner_names() {
        let account = "111111111111";
        let region = "us-east-1";
        for name in [
            "default",
            "shared.bus-1_v2",
            "aws.partner/vendor.example/customer",
            "aws.partner/vendor/customer/subscription",
        ] {
            let arn = format!("arn:aws:events:{region}:{account}:event-bus/{name}");
            for selector in [name, arn.as_str()] {
                assert_eq!(
                    EbArn::event_bus(selector, account, region)
                        .unwrap()
                        .to_string(),
                    arn
                );
            }
        }
        for selector in [
            "",
            "shared/name",
            "shared name",
            "aws.partner/vendor",
            "aws.partner/vendor/",
            "aws.partner//customer",
            "arn:aws:events:us-east-1:111111111111:event-bus/",
            "arn:aws:events:us-east-1:123:event-bus/shared",
            "arn:aws:events:us-east-1:11111111111x:event-bus/shared",
            "arn:aws:events:us-east-1:1111111111111:event-bus/shared",
            "arn:aws:sns:us-east-1:111111111111:event-bus/shared",
            "arn:other:events:us-east-1:111111111111:event-bus/shared",
            "arn:aws:events:us-east-1:111111111111:rule/shared",
            "arn:aws:events:us/east-1:111111111111:event-bus/shared",
            "arn:aws:events:us east-1:111111111111:event-bus/shared",
            "arn:aws:events:us:east-1:111111111111:event-bus/shared",
        ] {
            assert!(
                EbArn::event_bus(selector, account, region).is_err(),
                "{selector}"
            );
        }
        let future = "arn:aws:events:future-region-99:111111111111:event-bus/shared";
        assert_eq!(
            EbArn::event_bus(future, account, region)
                .unwrap()
                .to_string(),
            future
        );
        assert!(
            EbArn::event_bus(&"a".repeat(MAX_EVENT_BUS_SELECTOR_LENGTH), account, region).is_ok()
        );
        assert!(EbArn::event_bus(
            &"a".repeat(MAX_EVENT_BUS_SELECTOR_LENGTH + 1),
            account,
            region
        )
        .is_err());
    }

    #[test]
    fn round_trips_all_public_arn_shapes() {
        let arns = [
            "arn:aws:events:eu-west-1:123456789012:event-bus/custom",
            "arn:aws:events:eu-west-1:123456789012:rule/default-rule",
            "arn:aws:events:eu-west-1:123456789012:rule/custom/rule",
            "arn:aws:events:eu-west-1:123456789012:archive/history",
            "arn:aws:scheduler:eu-west-1:123456789012:schedule/group/job",
            "arn:aws:scheduler:eu-west-1:123456789012:schedule-group/group",
            "arn:aws:pipes:eu-west-1:123456789012:pipe/pipe",
        ];
        for arn in arns {
            assert_eq!(EbArn::parse(arn).unwrap().to_string(), arn);
        }
    }
}
