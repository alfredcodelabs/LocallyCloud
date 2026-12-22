//! Legacy S3 addressing. Custom emulator endpoints retain their single-endpoint routing.
//! https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html#VirtualHostingBackwardsCompatibility
use crate::addr::Shape;
use crate::error::S3Error;

const LEGACY_GLOBAL_HOST: &str = "s3.amazonaws.com";
pub(crate) const LEGACY_GLOBAL_REGION: &str = "us-east-1";
const MAX_REGION_LENGTH: usize = 32;

#[derive(Default)]
pub(crate) struct BucketCreation {
    pub(crate) location: Option<String>,
    pub(crate) tags: Option<std::collections::BTreeMap<String, String>>,
}

pub(crate) fn create_configuration(body: &[u8]) -> Result<BucketCreation, S3Error> {
    if body.is_empty() {
        return Ok(BucketCreation::default());
    }
    let root = crate::xml::parse(body)?;
    if root.name != "CreateBucketConfiguration" || !root.text.trim().is_empty() {
        return Err(S3Error::MalformedXML);
    }
    let mut configuration = BucketCreation::default();
    for child in &root.children {
        match child.name.as_str() {
            "LocationConstraint"
                if configuration.location.is_none() && child.children.is_empty() =>
            {
                configuration.location = Some(parse_location(&child.text)?);
            }
            "Tags" if configuration.tags.is_none() => {
                configuration.tags = Some(crate::ops::parse_tag_elements(
                    child,
                    crate::ops::MAX_BUCKET_TAGS,
                )?);
            }
            "LocationConstraint" | "Tags" => return Err(S3Error::MalformedXML),
            other => {
                return Err(S3Error::NotImplemented(format!(
                    "CreateBucketConfiguration.{other} is unsupported",
                )))
            }
        }
    }
    Ok(configuration)
}

fn parse_location(region: &str) -> Result<String, S3Error> {
    let region = match region {
        "EU" => "eu-west-1",
        LEGACY_GLOBAL_REGION => return Err(S3Error::InvalidLocationConstraint),
        region => region,
    };
    if region.is_empty()
        || region.len() > MAX_REGION_LENGTH
        || !region.contains('-')
        || !region
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        || !region.as_bytes().last().is_some_and(u8::is_ascii_digit)
    {
        return Err(S3Error::InvalidLocationConstraint);
    }
    Ok(region.into())
}

enum Endpoint<'a> {
    GlobalPath,
    GlobalVirtual,
    Regional {
        region: &'a str,
        virtual_hosted: bool,
    },
}

impl<'a> Endpoint<'a> {
    fn parse(host: &'a str) -> Option<Self> {
        if host == LEGACY_GLOBAL_HOST {
            return Some(Self::GlobalPath);
        }
        if host
            .strip_suffix(".s3.amazonaws.com")
            .is_some_and(|bucket| !bucket.is_empty())
        {
            return Some(Self::GlobalVirtual);
        }
        let host = host.strip_suffix(".amazonaws.com")?;
        let (region, virtual_hosted) = if let Some(region) = host
            .strip_prefix("s3.")
            .or_else(|| host.strip_prefix("s3-"))
        {
            (region, false)
        } else {
            let (bucket, region) = host
                .rsplit_once(".s3.")
                .or_else(|| host.rsplit_once(".s3-"))?;
            if bucket.is_empty() {
                return None;
            }
            (region, true)
        };
        if region.is_empty()
            || !region
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return None;
        }
        Some(Self::Regional {
            region,
            virtual_hosted,
        })
    }
}

/// TLS ownership for the fixed service hostname and existing legacy virtual buckets.
pub(crate) async fn global_region(
    host: &str,
    store: &crate::store::AccountStore,
) -> Option<String> {
    match Endpoint::parse(host)? {
        Endpoint::GlobalPath => Some(LEGACY_GLOBAL_REGION.into()),
        Endpoint::GlobalVirtual => {
            let name = host.strip_suffix(".s3.amazonaws.com")?;
            let (_, bucket) = store.resource_bucket(name)?;
            let region = bucket.read().await.region.clone();
            Some(region)
        }
        Endpoint::Regional { .. } => None,
    }
}

pub(crate) fn redirect(host: Option<&str>, shape: &Shape, region: &str) -> Option<S3Error> {
    let authority = host?.parse::<http::uri::Authority>().ok()?;
    let hostname = authority.host().to_ascii_lowercase();
    let endpoint = Endpoint::parse(&hostname)?;
    let (requested, virtual_hosted) = match endpoint {
        Endpoint::GlobalPath => (LEGACY_GLOBAL_REGION, false),
        // Model the stable DNS route, not the temporary propagation window.
        Endpoint::GlobalVirtual => return None,
        Endpoint::Regional {
            region,
            virtual_hosted,
        } => (region, virtual_hosted),
    };
    if requested == region {
        return None;
    }
    let bucket = match shape {
        Shape::Bucket(bucket) | Shape::Object(bucket, _) => bucket,
        Shape::Service => return None,
    };
    let endpoint = if virtual_hosted {
        format!("{bucket}.s3.{region}.amazonaws.com")
    } else {
        format!("s3.{region}.amazonaws.com")
    };
    Some(S3Error::PermanentRedirect { endpoint })
}
