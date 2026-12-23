//! Selected public On-Demand dimensions. Use the first positive tier, excluding free allowances.
use crate::{
    aws_quote::{Charge, UsageQuote},
    store::{Dimension, Usage},
    Result,
};
use locallycloud_core::egress::{EgressClient, EgressSettings};
use locallycloud_core::metering::{ALB_LCU_USAGE, HOUR_MS};
use locallycloud_state::resource_lifetimes::ResourceKind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

const BASE: &str = "https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws";
const MAX_OFFER_BYTES: usize = 16 * 1024 * 1024;
const BYTES_PER_PRICED_GB: f64 = (1024 * 1024 * 1024) as f64;
const SECRETS_OFFER: &str = "AWSSecretsManager";
const STORED_SECRET: &str = "AWSSecretsManager-Secrets";
const ELB_OFFER: &str = "AWSELB";
const ALB_HOURS: &str = "LoadBalancerUsage";
const ALB_LCU: &str = "LCUUsage";
pub(crate) const LEGACY_ALB_BYTES: &str = "HttpTrafficBytes";
const ALB_NEW_CONNECTIONS_PER_SECOND: f64 = 25.0;
const ALB_ACTIVE_CONNECTIONS: f64 = 3_000.0;
const ALB_RULE_EVALUATIONS_PER_SECOND: f64 = 1_000.0;
const ALB_BYTES_PER_LCU: f64 = 1_000_000_000.0;
const VPC_OFFER: &str = "AmazonVPC";
const PUBLIC_IPV4_HOURS: &str = "PublicIPv4:IdleAddress";
const EC2_OFFER: &str = "AmazonEC2";
const NAT_HOURS: &str = "NatGateway-Hours";
const NAT_OPERATION: &str = "NatGateway";
const US_EAST_1_PREFIX: &str = "USE1-";
const BUNDLED_ONLY: &[(&str, &[&str])] = &[(EC2_OFFER, &[NAT_HOURS])];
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
    ("AWSEvents", &["Event-64K-Chunks"]),
    (
        "AmazonApiGateway",
        &["ApiGatewayRequest", "ApiGatewayHttpRequest"],
    ),
    (
        SECRETS_OFFER,
        &["AWSSecretsManagerAPIRequest", STORED_SECRET],
    ),
    ("awskms", &["KMS-Requests"]),
    ("AmazonCloudWatch", &["DataProcessing-Bytes"]),
    ("AmazonKinesisFirehose", &["BilledBytes"]),
    (ELB_OFFER, &[ALB_HOURS, ALB_LCU]),
    (VPC_OFFER, &[PUBLIC_IPV4_HOURS]),
];

fn priced_operation(code: &str, kind: &str) -> Option<&'static str> {
    match (code, kind) {
        ("AWSEvents", "Event-64K-Chunks") => Some("PutEvents"),
        ("AmazonApiGateway", "ApiGatewayRequest") => Some("ApiGatewayRequest"),
        ("AmazonApiGateway", "ApiGatewayHttpRequest") => Some("ApiGatewayHttpApi"),
        ("AmazonCloudWatch", "DataProcessing-Bytes") => Some("PutLogEvents"),
        ("AmazonKinesisFirehose", "BilledBytes") => Some("PutRecord"),
        (ELB_OFFER, ALB_HOURS | ALB_LCU) => Some("LoadBalancing:Application"),
        _ => None,
    }
}

fn regional_usage(actual: &str, kind: &str, region: &str) -> bool {
    matches_usage(actual, kind)
        || actual
            .strip_prefix(region)
            .and_then(|suffix| suffix.strip_prefix('-'))
            == Some(kind)
}

fn measured_rate(dimension: &Dimension) -> Option<(&'static str, &'static str)> {
    match (dimension.service.as_str(), dimension.operation.as_str()) {
        ("elasticloadbalancing", LEGACY_ALB_BYTES) => Some((ELB_OFFER, ALB_LCU)),
        ("events", "PutEvents") => Some(("AWSEvents", "Event-64K-Chunks")),
        ("apigateway" | "execute-api", "InvokeRestApi") => {
            Some(("AmazonApiGateway", "ApiGatewayRequest"))
        }
        ("apigateway" | "execute-api", "InvokeHttpApi") => {
            Some(("AmazonApiGateway", "ApiGatewayHttpRequest"))
        }
        ("secretsmanager", _) => Some(("AWSSecretsManager", "AWSSecretsManagerAPIRequest")),
        ("kms", _) => Some(("awskms", "KMS-Requests")),
        ("logs", "PutLogEvents") => Some(("AmazonCloudWatch", "DataProcessing-Bytes")),
        ("firehose", "PutRecord" | "PutRecordBatch") => {
            Some(("AmazonKinesisFirehose", "BilledBytes"))
        }
        _ => None,
    }
}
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
impl Rate {
    pub(crate) fn calculator_usage_type(&self, region: &str) -> &str {
        // The AWS quote API accepts the unprefixed zonal NAT usage type in us-east-1.
        if region == "us-east-1"
            && self.service_code == EC2_OFFER
            && self.operation == NAT_OPERATION
            && self.usage_type.strip_prefix(US_EAST_1_PREFIX) == Some(NAT_HOURS)
        {
            NAT_HOURS
        } else {
            &self.usage_type
        }
    }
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
        STORED_SECRET => {
            matches_suffix(actual, STORED_SECRET)
                || matches_suffix(actual, "AWSSecretsManager-Secret")
        }
        ALB_HOURS | ALB_LCU => actual == kind,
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
    pub(crate) fn resource_rate(&self, kind: ResourceKind) -> Option<&Rate> {
        let (offer, usage) = match kind {
            ResourceKind::Secret => (SECRETS_OFFER, STORED_SECRET),
            ResourceKind::ApplicationLoadBalancer => (ELB_OFFER, ALB_HOURS),
            ResourceKind::ZonalNatGateway => (EC2_OFFER, NAT_HOURS),
            ResourceKind::ElasticIpv4 => (VPC_OFFER, PUBLIC_IPV4_HOURS),
            ResourceKind::RegionalNatGateway => return None,
        };
        self.rate(offer, usage)
    }

    fn rate(&self, code: &str, kind: &str) -> Option<&Rate> {
        self.rates.iter().find(|rate| {
            rate.service_code == code
                && regional_usage(&rate.usage_type, kind, &self.region)
                && priced_operation(code, kind).is_none_or(|op| rate.operation == op)
        })
    }

    pub(crate) fn add_bundled_dimensions(&mut self) -> Result<()> {
        let bundled = Self::baseline(&self.region)?;
        for (code, kinds) in OFFERS.iter().chain(BUNDLED_ONLY) {
            for kind in *kinds {
                if self.rate(code, kind).is_none() {
                    if let Some(rate) = bundled.rate(code, kind) {
                        self.rates.push(rate.clone());
                        if !self.source.contains("bundled") {
                            self.source.push_str(" + bundled rates");
                        }
                    }
                }
            }
        }
        Ok(())
    }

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
                    && priced_operation(offer, kind).is_none_or(|op| a["operation"] == op)
                    && a["usagetype"]
                        .as_str()
                        .is_some_and(|v| regional_usage(v, kind, &self.region))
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
        let lookup = |code, kind| self.rate(code, kind).map(|r| r.usd);
        let kib_rate =
            |code, kind| lookup(code, kind).map(|usd| usd * 1024.0 / BYTES_PER_PRICED_GB);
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
            "sns":lookup("AmazonSNS","Requests-Tier1"),
            "eventChunks":lookup("AWSEvents","Event-64K-Chunks"),
            "restRequests":lookup("AmazonApiGateway","ApiGatewayRequest"),
            "httpRequests":lookup("AmazonApiGateway","ApiGatewayHttpRequest"),
            "secretCalls":lookup("AWSSecretsManager","AWSSecretsManagerAPIRequest"),
            "keyCalls":lookup("awskms","KMS-Requests"),
            "logKiB":kib_rate("AmazonCloudWatch","DataProcessing-Bytes"),
            "firehoseKiB":kib_rate("AmazonKinesisFirehose","BilledBytes")
        })
    }

    pub(crate) fn quote(&self, d: &Dimension, u: Usage) -> Option<UsageQuote<'_>> {
        if d.operation == ALB_LCU_USAGE && d.alb_epoch_hour.is_some() {
            let seconds = (HOUR_MS / 1000) as f64;
            let lcus = (u.billable_units as f64 / ALB_BYTES_PER_LCU)
                .max(u.new_connections as f64 / (ALB_NEW_CONNECTIONS_PER_SECOND * seconds))
                .max(u.connection_ms as f64 / (ALB_ACTIVE_CONNECTIONS * HOUR_MS as f64))
                .max(
                    u.billed_rule_evaluations as f64 / (ALB_RULE_EVALUATIONS_PER_SECOND * seconds),
                );
            return Some(UsageQuote::priced(
                self.rate(ELB_OFFER, ALB_LCU)?,
                lcus,
                u.measured_requests,
            ));
        }
        if let Some((code, kind)) = measured_rate(d) {
            if u.measured_requests == 0 {
                return None;
            }
            let rate = self.rate(code, kind)?;
            let units = u.billable_units as f64;
            let amount = match (kind, rate.unit.as_str()) {
                (ALB_LCU, _) => units / ALB_BYTES_PER_LCU,
                (_, "GB") => units / BYTES_PER_PRICED_GB,
                _ => units,
            };
            return Some(UsageQuote::priced(rate, amount, u.measured_requests));
        }
        let (code, kind) = match (d.service.as_str(), d.operation.as_str()) {
            ("lambda", "Invoke" | "InvokeArm") => {
                let (request, duration) = if d.operation == "InvokeArm" {
                    ("Request-ARM", "Lambda-GB-Second-ARM")
                } else {
                    ("Request", "Lambda-GB-Second")
                };
                let rate = |kind: &str| {
                    self.rates.iter().find(|r| {
                        r.service_code == "AWSLambda" && matches_usage(&r.usage_type, kind)
                    })
                };
                let mut quote = UsageQuote::priced(rate(request)?, u.requests as f64, u.requests);
                quote.secondary = Some(Charge {
                    rate: rate(duration)?,
                    amount: u.memory_mb_ms as f64 / (1024.0 * 1000.0),
                });
                return Some(quote);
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
        Some(UsageQuote::priced(
            self.rate(code, kind)?,
            u.requests as f64,
            u.requests,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_rates_choose_standard_alb_and_keep_nat_regional() {
        let mut catalog = Catalog::baseline("us-east-1").unwrap();
        let standard = catalog.rate(ELB_OFFER, ALB_HOURS).unwrap().clone();
        catalog.rates.splice(
            0..0,
            [
                Rate {
                    usage_type: "TS-LoadBalancerUsage".into(),
                    usd: 0.005,
                    ..standard.clone()
                },
                Rate {
                    operation: "LoadBalancing:Network".into(),
                    usd: 0.01,
                    ..standard
                },
            ],
        );
        assert_eq!(
            catalog
                .resource_rate(ResourceKind::ApplicationLoadBalancer)
                .map(|rate| rate.usd),
            Some(0.0225)
        );
        assert_eq!(
            catalog
                .resource_rate(ResourceKind::ElasticIpv4)
                .map(|rate| rate.usd),
            Some(0.005)
        );
        let mut downloaded = Catalog::baseline("us-east-1").unwrap();
        downloaded
            .rates
            .retain(|rate| rate.service_code != EC2_OFFER);
        downloaded.add_bundled_dimensions().unwrap();
        assert_eq!(
            downloaded
                .resource_rate(ResourceKind::ZonalNatGateway)
                .map(|rate| rate.usd),
            Some(0.045)
        );
        let mut other_region = Catalog::baseline("us-east-2").unwrap();
        other_region.add_bundled_dimensions().unwrap();
        assert_eq!(
            other_region
                .resource_rate(ResourceKind::ZonalNatGateway)
                .map(|rate| rate.usd),
            None
        );
    }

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
