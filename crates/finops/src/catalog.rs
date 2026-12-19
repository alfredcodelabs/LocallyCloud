//! Selected public On-Demand dimensions. Use the first positive tier, excluding free allowances.
use crate::{
    store::{Dimension, Usage},
    Result,
};
use locallycloud_core::egress::{EgressClient, EgressSettings};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const BASE: &str = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws";
const MAX_OFFER_BYTES: usize = 16 * 1024 * 1024;
const OFFERS: &[(&str, &[&str])] = &[
    (
        "AWSLambda",
        &[
            "Request",
            "Lambda-GB-Second",
            "Request-ARM",
            "Lambda-GB-Second-ARM",
        ],
    ),
    ("AWSQueueService", &["Requests-RBP", "Requests-FIFO-RBP"]),
    ("AmazonSNS", &["Requests-Tier1"]),
    ("AmazonS3", &["Requests-Tier1", "Requests-Tier2"]),
    ("AmazonDynamoDB", &["ReadRequestUnits", "WriteRequestUnits"]),
];
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rate {
    pub service_code: String,
    pub usage_type: String,
    pub operation: String,
    pub unit: String,
    pub usd: f64,
    pub published: String,
}
#[derive(Serialize, Deserialize)]
pub struct Catalog {
    pub region: String,
    pub source: String,
    pub rates: Vec<Rate>,
}
fn matches_usage(actual: &str, kind: &str) -> bool {
    match kind {
        "Requests-RBP" => {
            matches_suffix(actual, "Requests-RBP") || matches_suffix(actual, "Requests-Tier1")
        }
        "Requests-FIFO-RBP" => {
            matches_suffix(actual, "Requests-FIFO-RBP")
                || matches_suffix(actual, "Requests-FIFO-Tier1")
        }
        _ => matches_suffix(actual, kind),
    }
}
fn matches_suffix(actual: &str, suffix: &str) -> bool {
    actual == suffix
        || actual
            .strip_suffix(suffix)
            .and_then(|v| v.strip_suffix('-'))
            .is_some_and(|prefix| {
                !prefix.is_empty()
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            })
}
impl Catalog {
    pub fn baseline(region: &str) -> Result<Self> {
        if region == "us-east-1" {
            return Ok(serde_json::from_str(include_str!("us-east-1.json"))?);
        }
        Ok(Self {
            region: region.into(),
            source: "unavailable".into(),
            rates: vec![],
        })
    }
    fn import(&mut self, offer: &str, types: &[&str], data: &[u8]) -> Result<()> {
        let doc: Value = serde_json::from_slice(data)?;
        if doc["offerCode"] != offer {
            return Err("unexpected AWS offer".into());
        }
        let published = doc["publicationDate"]
            .as_str()
            .ok_or("missing offer date")?;
        let products = doc["products"].as_object().ok_or("missing products")?;
        for kind in types {
            let mut candidates = products.iter().filter(|(_, p)| {
                let a = &p["attributes"];
                a["regionCode"] == self.region
                    && a["usagetype"]
                        .as_str()
                        .is_some_and(|v| matches_usage(v, kind))
            });
            let (sku, p) = candidates.next().ok_or("missing price dimension")?;
            if candidates.next().is_some() {
                return Err("ambiguous price dimension".into());
            }
            let terms = doc["terms"]["OnDemand"][sku]
                .as_object()
                .ok_or("missing On-Demand terms")?;
            let (_, usd, unit) = terms
                .values()
                .filter_map(|t| t["priceDimensions"].as_object())
                .flat_map(|m| m.values())
                .filter_map(|v| {
                    Some((
                        v["beginRange"].as_str()?.parse::<u64>().ok()?,
                        v["pricePerUnit"]["USD"].as_str()?.parse::<f64>().ok()?,
                        v["unit"].as_str()?,
                    ))
                })
                .filter(|(_, price, _)| price.is_finite() && *price > 0.0)
                .min_by_key(|(begin, _, _)| *begin)
                .ok_or("missing paid USD tier")?;
            self.rates.push(Rate {
                service_code: offer.into(),
                usage_type: p["attributes"]["usagetype"]
                    .as_str()
                    .ok_or("missing usage type")?
                    .into(),
                operation: p["attributes"]["operation"]
                    .as_str()
                    .ok_or("missing operation")?
                    .into(),
                unit: unit.into(),
                usd,
                published: published.into(),
            });
        }
        Ok(())
    }
    pub async fn download(region: &str) -> Result<Self> {
        if region.len() > 32
            || !region.contains('-')
            || !region
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err("invalid region".into());
        }
        let client = EgressClient::new(
            EgressSettings {
                connect_timeout: Some(Duration::from_secs(10)),
                request_timeout: Some(Duration::from_secs(45)),
                ..Default::default()
            },
            &[],
        )?;
        let mut catalog = Self {
            region: region.into(),
            source: "AWS Price List".into(),
            rates: Vec::new(),
        };
        for &(code, types) in OFFERS {
            let url = format!("{BASE}/{code}/current/{region}/index.json");
            let mut response = client
                .request(http::Method::GET, &url)?
                .send()
                .await?
                .error_for_status()?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                if bytes.len() + chunk.len() > MAX_OFFER_BYTES {
                    return Err("offer too large".into());
                }
                bytes.extend_from_slice(&chunk);
            }
            catalog = tokio::task::spawn_blocking(move || -> Result<Self> {
                catalog.import(code, types, &bytes)?;
                Ok(catalog)
            })
            .await??;
        }
        Ok(catalog)
    }
    pub(crate) fn scenario_rates(&self) -> Value {
        let lookup = |code, kind| {
            self.rates
                .iter()
                .find(|r| r.service_code == code && matches_usage(&r.usage_type, kind))
                .map(|r| r.usd)
        };
        serde_json::json!({
            "sqs":lookup("AWSQueueService","Requests-RBP"),
            "s3Write":lookup("AmazonS3","Requests-Tier1"),
            "s3Read":lookup("AmazonS3","Requests-Tier2"),
            "dbWrite":lookup("AmazonDynamoDB","WriteRequestUnits"),
            "dbRead":lookup("AmazonDynamoDB","ReadRequestUnits"),
            "lambda":lookup("AWSLambda","Request"),
            "lambdaTime":lookup("AWSLambda","Lambda-GB-Second"),
            "lambdaArm":lookup("AWSLambda","Request-ARM"),
            "lambdaArmTime":lookup("AWSLambda","Lambda-GB-Second-ARM"),
            "sns":lookup("AmazonSNS","Requests-Tier1")
        })
    }

    pub(crate) fn quote(&self, d: &Dimension, u: Usage) -> Option<f64> {
        let (code, kind) = match (d.service.as_str(), d.operation.as_str()) {
            ("lambda", "Invoke" | "InvokeArm") => {
                let (request, duration) = if d.operation == "InvokeArm" {
                    ("Request-ARM", "Lambda-GB-Second-ARM")
                } else {
                    ("Request", "Lambda-GB-Second")
                };
                let rate = |kind: &str| {
                    self.rates
                        .iter()
                        .find(|r| {
                            r.service_code == "AWSLambda" && matches_usage(&r.usage_type, kind)
                        })
                        .map(|r| r.usd)
                };
                return Some(
                    rate(request)? * u.requests as f64
                        + rate(duration)? * u.memory_mb_ms as f64 / (1024.0 * 1000.0),
                );
            }
            (
                "sqs",
                "SendMessage"
                | "SendMessageBatch"
                | "ReceiveMessage"
                | "DeleteMessage"
                | "DeleteMessageBatch"
                | "ChangeMessageVisibility"
                | "ChangeMessageVisibilityBatch",
            ) => {
                let fifo = d
                    .resource
                    .as_deref()
                    .is_some_and(|name| name.ends_with(".fifo"));
                (
                    "AWSQueueService",
                    if fifo {
                        "Requests-FIFO-RBP"
                    } else {
                        "Requests-RBP"
                    },
                )
            }
            ("sns", "Publish" | "PublishBatch") => ("AmazonSNS", "Requests-Tier1"),
            ("s3", _) if d.resource.is_none() => return None,
            ("s3", "GetObject" | "HeadObject") => ("AmazonS3", "Requests-Tier2"),
            ("s3", "PutObject" | "ListObjects" | "ListObjectsV2") => ("AmazonS3", "Requests-Tier1"),
            ("dynamodb", "GetItem" | "Query" | "Scan") => ("AmazonDynamoDB", "ReadRequestUnits"),
            ("dynamodb", "PutItem" | "UpdateItem" | "DeleteItem") => {
                ("AmazonDynamoDB", "WriteRequestUnits")
            }
            _ => return None,
        };
        let rate = self
            .rates
            .iter()
            .find(|r| r.service_code == code && matches_usage(&r.usage_type, kind))?;
        Some(rate.usd * u.requests as f64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regional_sqs_codes_distinguish_standard_fifo_and_fair() {
        for (kind, standard, fifo) in [
            ("Requests-RBP", "Requests-RBP", "Requests-FIFO-RBP"),
            (
                "Requests-RBP",
                "USE2-Requests-Tier1",
                "USE2-Requests-FIFO-Tier1",
            ),
        ] {
            assert!(matches_usage(standard, kind));
            assert!(!matches_usage(fifo, kind));
            assert!(matches_usage(fifo, "Requests-FIFO-RBP"));
        }
        assert!(!matches_usage("USE2-Requests-Fair-Tier1", "Requests-RBP"));
        assert!(!matches_usage(
            "USE2-IA-ReadRequestUnits",
            "ReadRequestUnits"
        ));
    }
}
