//! Native read-only subset of the AWS Cost Explorer and Pricing Calculator JSON APIs.
use super::*;
use crate::aws_quote::{MAX_LINES, PUBLIC_RATES};
use axum::response::{IntoResponse, Response};
use locallycloud_core::{
    error_mapping::AwsError,
    handler::{NativeHandler, ServiceRequest},
    integration::authorization::authorize_native_read,
    registry::{AwsProtocol, ServiceName},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Weak,
};

const MAX_BODY: usize = 256 * 1024;
const MAX_GROUPS: usize = 5000;
#[derive(Clone, Copy)]
enum Api {
    Explorer,
    Calculator,
}
struct Handler {
    api: Api,
    registry: Weak<ServiceRegistry>,
    ledger: Arc<Ledger>,
}
impl Api {
    fn service(self) -> &'static str {
        match self {
            Self::Explorer => "ce",
            Self::Calculator => "bcm-pricing-calculator",
        }
    }
    fn operation(self) -> &'static str {
        match self {
            Self::Explorer => "GetCostAndUsage",
            Self::Calculator => "GetUsageLinesEstimatedCost",
        }
    }
    fn protocol(self) -> AwsProtocol {
        match self {
            Self::Explorer => AwsProtocol::Json11,
            Self::Calculator => AwsProtocol::Json10,
        }
    }
}
pub fn register(registry: &Arc<ServiceRegistry>, ledger: &Arc<Ledger>) -> Result<()> {
    for api in [Api::Explorer, Api::Calculator] {
        let service = ServiceName::new(api.service());
        let metadata = registry
            .lookup(&service)
            .ok_or("missing cost API metadata")?
            .metadata;
        registry.register_native(
            service,
            metadata,
            Arc::new(Handler {
                api,
                registry: Arc::downgrade(registry),
                ledger: ledger.clone(),
            }),
        );
    }
    Ok(())
}

#[derive(Debug)]
enum Error {
    Unknown,
    Invalid,
    Denied,
    Unavailable,
    Unsupported,
}
impl Error {
    fn aws(self) -> AwsError {
        match self {
            Self::Unknown => AwsError::new("UnknownOperationException", "Unknown operation", 400),
            Self::Invalid => AwsError::new("ValidationException", "Invalid cost request", 400),
            Self::Denied => {
                AwsError::new("AccessDeniedException", "Cost read is not authorized", 403)
            }
            Self::Unavailable => {
                AwsError::new("InternalServerException", "Cost data unavailable", 500)
            }
            Self::Unsupported => AwsError::new(
                "UnsupportedOperation",
                "Not supported by the local cost model",
                400,
            ),
        }
    }
}
type Reply<T> = std::result::Result<T, Error>;
#[async_trait::async_trait]
impl NativeHandler for Handler {
    async fn handle(&self, r: ServiceRequest) -> Response {
        match self.read(&r).await {
            Ok(value) => {
                let mime = match self.api {
                    Api::Calculator => "application/x-amz-json-1.0",
                    Api::Explorer => "application/x-amz-json-1.1",
                };
                (
                    [
                        ("content-type", mime),
                        ("x-amzn-requestid", r.request_id.as_str()),
                    ],
                    value.to_string(),
                )
                    .into_response()
            }
            Err(e) => e
                .aws()
                .with_request_id(r.request_id)
                .render(self.api.protocol())
                .into_response(),
        }
    }
}
impl Handler {
    async fn read(&self, r: &ServiceRequest) -> Reply<Value> {
        let registry = self.registry.upgrade().ok_or(Error::Unavailable)?;
        let service = self.api.service();
        let prefix = registry
            .lookup(&ServiceName::new(service))
            .and_then(|e| e.metadata.target_prefix)
            .ok_or(Error::Unavailable)?;
        let target = format!("{prefix}.{}", self.api.operation());
        if r.method != http::Method::POST
            || r.uri.path() != "/"
            || r.headers.get("x-amz-target").and_then(|h| h.to_str().ok()) != Some(target.as_str())
        {
            return Err(Error::Unknown);
        }
        if r.body.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        authorize_native_read(
            &self.registry,
            r,
            service,
            &format!("{service}:{}", self.api.operation()),
            "*",
        )
        .map_err(|_| Error::Denied)?;
        match self.api {
            Api::Calculator => {
                let input: Estimate =
                    serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
                let region = r.region.clone();
                let catalog = self
                    .ledger
                    .blocking(move |s| s.catalog(&region))
                    .await
                    .map_err(|_| Error::Unavailable)?;
                input.calculate(&catalog)
            }
            Api::Explorer => {
                let query: Query = serde_json::from_slice(&r.body).map_err(|_| Error::Invalid)?;
                let account = r.account_id.clone();
                self.ledger.flush().await.map_err(|_| Error::Unavailable)?;
                self.ledger
                    .blocking(move |s| Ok(query.run(s, &account)))
                    .await
                    .map_err(|_| Error::Unavailable)?
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Estimate {
    rate_type: String,
    usage: Vec<Line>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Line {
    key: String,
    service_code: String,
    operation: String,
    usage_type: String,
    amount: f64,
}
impl Estimate {
    fn calculate(self, catalog: &catalog::Catalog) -> Reply<Value> {
        if self.rate_type != PUBLIC_RATES {
            return Err(Error::Unsupported);
        }
        if !(1..=MAX_LINES).contains(&self.usage.len()) {
            return Err(Error::Invalid);
        }
        let mut keys = BTreeSet::new();
        let mut total = 0.0;
        let mut lines = Vec::new();
        let mut errors = Vec::new();
        for l in self.usage {
            let valid = |s: &str, max: usize| {
                s.len() <= max
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b".-_:, /()".contains(&b))
            };
            if l.key.len() > 10
                || !l.key.bytes().all(|b| b.is_ascii_alphanumeric())
                || !keys.insert(l.key.clone())
                || !valid(&l.operation, 32)
                || !valid(&l.service_code, 32)
                || !valid(&l.usage_type, 128)
                || l.amount < 0.0
            {
                return Err(Error::Invalid);
            }
            let mut line = json!({"key":l.key,"serviceCode":l.service_code,"operation":l.operation,"usageType":l.usage_type});
            if let Some(rate) = catalog.rates.iter().find(|r| {
                r.service_code == l.service_code
                    && r.operation == l.operation
                    && (r.usage_type == l.usage_type
                        || r.calculator_usage_type(&catalog.region) == l.usage_type)
            }) {
                let cost = l.amount * rate.usd;
                total += cost;
                if !total.is_finite() {
                    return Err(Error::Invalid);
                }
                line["estimatedCost"] = json!({"cost":cost,"currency":"USD","usageAmount":l.amount,"usageUnit":rate.unit});
                lines.push(line);
            } else {
                line["errorCode"] = json!("NOT_FOUND");
                line["errorMessage"] = json!("No matching rate in the local catalog");
                errors.push(line);
            }
        }
        Ok(
            json!({"currency":"USD","totalCost":total,"rateType":self.rate_type,"lineItems":lines,"errors":errors}),
        )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Query {
    time_period: Period,
    granularity: Granularity,
    metrics: Vec<String>,
    #[serde(default)]
    group_by: Vec<Group>,
}
#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Granularity {
    Daily,
    Monthly,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Period {
    start: String,
    end: String,
}
#[derive(Deserialize, serde::Serialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Group {
    key: String,
    #[serde(rename = "Type")]
    kind: String,
}
fn parse_day(v: &str) -> Reply<Date> {
    let fmt = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]")
        .map_err(|_| Error::Unavailable)?;
    Date::parse(v, &fmt).map_err(|_| Error::Invalid)
}
impl Query {
    fn run(self, store: &Store, account: &str) -> Reply<Value> {
        let start = parse_day(&self.time_period.start)?;
        let end = parse_day(&self.time_period.end)?;
        if end <= start
            || start < today() - time::Duration::days(store::HISTORY_DAYS - 1)
            || end > today() + time::Duration::DAY
        {
            return Err(Error::Invalid);
        }
        if self.metrics != ["UnblendedCost"]
            || self.group_by.len() > 2
            || self.group_by.iter().any(|g| {
                g.kind != "DIMENSION"
                    || !matches!(g.key.as_str(), "SERVICE" | "REGION" | "OPERATION")
            })
        {
            return Err(Error::Unsupported);
        }
        let mut rates = BTreeMap::new();
        let mut periods = BTreeMap::<Date, BTreeMap<Vec<String>, f64>>::new();
        let mut bounds = Vec::new();
        let mut day = start;
        while day < end {
            let mut next = day + time::Duration::DAY;
            if matches!(self.granularity, Granularity::Monthly) {
                while next < end && next.month() == day.month() {
                    next += time::Duration::DAY;
                }
            }
            bounds.push((day, next));
            periods.insert(day, BTreeMap::new());
            day = next;
        }
        let mut count = 0;
        for (k, u) in store
            .load(account, None, start, end)
            .map_err(|_| Error::Unavailable)?
        {
            let d = k.dimension;
            let catalog = match rates.entry(k.region.clone()) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(store.catalog(&k.region).map_err(|_| Error::Unavailable)?)
                }
                std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            };
            let Some(quote) = catalog.quote(&d, u) else {
                continue;
            };
            let keys: Vec<_> = self
                .group_by
                .iter()
                .map(|g| match g.key.as_str() {
                    "SERVICE" => d.service.clone(),
                    "REGION" => k.region.clone(),
                    _ => d.operation.clone(),
                })
                .collect();
            let (_, groups) = periods
                .range_mut(..=k.day)
                .next_back()
                .ok_or(Error::Invalid)?;
            if !groups.contains_key(&keys) {
                count += 1;
                if count > MAX_GROUPS {
                    return Err(Error::Unsupported);
                }
            }
            *groups.entry(keys).or_default() += quote.usd();
        }
        let metric =
            |amount: f64| json!({"UnblendedCost":{"Amount":format!("{amount:.12}"),"Unit":"USD"}});
        let mut results = Vec::new();
        for (day, next) in bounds {
            let amounts = periods.remove(&day).ok_or(Error::Unavailable)?;
            let mut item = json!({"TimePeriod":{"Start":day.to_string(),"End":next.to_string()},"Estimated":true});
            if self.group_by.is_empty() {
                item["Total"] = metric(amounts.values().sum());
            } else {
                item["Groups"] = Value::Array(
                    amounts
                        .into_iter()
                        .map(|(keys, cost)| json!({"Keys":keys,"Metrics":metric(cost)}))
                        .collect(),
                );
            }
            results.push(item);
        }
        Ok(json!({"ResultsByTime":results,"GroupDefinitions":self.group_by}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_AWSBCMPricingCalculator_GetUsageLinesEstimatedCost.html
    #[test]
    fn pricing_preserves_line_keys_and_rejects_invalid_inputs() {
        let rates = catalog::Catalog::baseline("us-east-1").unwrap();
        let line = |i: usize| json!({"key":i.to_string(),"operation":"","amount":1000000,"usageType":"Request","serviceCode":"AWSLambda"});
        let quote = |lines: Vec<Value>| {
            serde_json::from_value::<Estimate>(json!({"rateType":"BEFORE_DISCOUNTS","usage":lines}))
                .unwrap()
                .calculate(&rates)
        };
        let mut unknown = line(1);
        unknown["usageType"] = json!("Other");
        let result = quote(vec![line(0), unknown]).unwrap();
        assert_eq!(result["errors"][0]["key"], "1");
        assert_eq!(result["lineItems"][0]["key"], "0");
        assert!((result["totalCost"].as_f64().unwrap() - 0.2).abs() < 1e-10);
        assert!(quote(vec![]).is_err());
        assert!(quote(vec![line(1), line(1)]).is_err());
        assert!(quote((0..500).map(line).collect()).is_ok());
        assert!(quote((0..501).map(line).collect()).is_err());
        let mut negative = line(1);
        negative["amount"] = json!(-1);
        assert!(quote(vec![negative]).is_err());
    }
    #[test]
    fn prices_both_the_catalog_and_aws_nat_usage_identifiers() {
        let catalog = catalog::Catalog::baseline("us-east-1").unwrap();
        let request: Estimate = serde_json::from_value(json!({
            "rateType": PUBLIC_RATES,
            "usage": [
                {"key":"aws","operation":"NatGateway","amount":100,"usageType":"NatGateway-Hours","serviceCode":"AmazonEC2"},
                {"key":"catalog","operation":"NatGateway","amount":100,"usageType":"USE1-NatGateway-Hours","serviceCode":"AmazonEC2"}
            ]
        })).unwrap();
        let quote = request.calculate(&catalog).unwrap();
        assert_eq!(quote["totalCost"], 9.0);
        assert_eq!(quote["errors"], json!([]));
    }

    // https://docs.aws.amazon.com/aws-cost-management/latest/APIReference/API_GetCostAndUsage.html
    #[test]
    fn explorer_filters_account_and_respects_exclusive_end() {
        let (_tmp, db) = crate::tests::database();
        let store = Store::open(db, StateCipher::ephemeral().unwrap()).unwrap();
        let yesterday = today() - time::Duration::DAY;
        let mut batch = Batch::new();
        for (day, account) in [(yesterday, "a"), (yesterday, "b"), (today(), "a")] {
            batch.insert(
                Key {
                    account: account.into(),
                    region: "us-east-1".into(),
                    day,
                    dimension: Dimension {
                        service: "s3".into(),
                        operation: "PutObject".into(),
                        resource: Some("test-bucket".into()),
                        source_arn: None,
                        alb_epoch_hour: None,
                    },
                },
                Usage {
                    requests: 10,
                    ..Usage::default()
                },
            );
        }
        store.commit(&batch).unwrap();
        let q:Query=serde_json::from_value(json!({"TimePeriod":{"Start":yesterday.to_string(),"End":today().to_string()},"Granularity":"DAILY","Metrics":["UnblendedCost"],"GroupBy":[{"Key":"SERVICE","Type":"DIMENSION"}]})).unwrap();
        let r = q.run(&store, "a").unwrap();
        assert_eq!(
            r["ResultsByTime"][0]["Groups"][0]["Metrics"]["UnblendedCost"]["Amount"],
            "0.000050000000"
        );
    }
}
