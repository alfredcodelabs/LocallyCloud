//! Commercial EC2 endpoints and regional opt-in defaults.
use super::{escape, Ec2Error, Input};

// https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html
// https://docs.aws.amazon.com/general/latest/gr/ec2-service.html
const REGIONS: &[(&str, bool)] = &[
    ("af-south-1", true),
    ("ap-east-1", true),
    ("ap-east-2", true),
    ("ap-northeast-1", false),
    ("ap-northeast-2", false),
    ("ap-northeast-3", false),
    ("ap-south-1", false),
    ("ap-south-2", true),
    ("ap-southeast-1", false),
    ("ap-southeast-2", false),
    ("ap-southeast-3", true),
    ("ap-southeast-4", true),
    ("ap-southeast-5", true),
    ("ap-southeast-6", true),
    ("ap-southeast-7", true),
    ("ca-central-1", false),
    ("ca-west-1", true),
    ("eu-central-1", false),
    ("eu-central-2", true),
    ("eu-north-1", false),
    ("eu-south-1", true),
    ("eu-south-2", true),
    ("eu-west-1", false),
    ("eu-west-2", false),
    ("eu-west-3", false),
    ("il-central-1", true),
    ("me-central-1", true),
    ("me-south-1", true),
    ("mx-central-1", true),
    ("sa-east-1", false),
    ("us-east-1", false),
    ("us-east-2", false),
    ("us-west-1", false),
    ("us-west-2", false),
];

pub(super) fn describe(input: &Input) -> Result<String, Ec2Error> {
    // https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html
    input.allow_describe_with_members(
        "RegionName",
        &["endpoint", "opt-in-status", "region-name"],
        &["AllRegions"],
    )?;
    let all = match input.one("AllRegions")? {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(Ec2Error::new(
                "InvalidParameterValue",
                "AllRegions must be boolean",
            ))
        }
    };
    let names = input.indexed("RegionName")?;
    if let Some(unknown) = names
        .iter()
        .find(|name| !REGIONS.iter().any(|(known, _)| known == name))
    {
        return Err(Ec2Error::new(
            "InvalidParameterValue",
            format!("The region '{unknown}' does not exist"),
        ));
    }
    let filters = input.filters()?;
    let mut body = String::from("<regionInfo>");
    for &(name, requires_opt_in) in REGIONS {
        if (requires_opt_in && !all) || (!names.is_empty() && !names.iter().any(|n| n == name)) {
            continue;
        }
        let endpoint = format!("ec2.{name}.amazonaws.com");
        // Local accounts currently have no Region opt-in state.
        let status = if requires_opt_in {
            "not-opted-in"
        } else {
            "opt-in-not-required"
        };
        if filters.iter().all(|(key, values)| {
            let field = match key.as_str() {
                "endpoint" => endpoint.as_str(),
                "opt-in-status" => status,
                "region-name" => name,
                _ => return false,
            };
            values.iter().any(|value| value == field)
        }) {
            body.push_str(&format!(
                "<item><regionName>{}</regionName><regionEndpoint>{}</regionEndpoint><optInStatus>{}</optInStatus></item>",
                escape(name), escape(&endpoint), escape(status)
            ));
        }
    }
    body.push_str("</regionInfo>");
    Ok(body)
}
