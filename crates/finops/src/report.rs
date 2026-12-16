use super::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MIN_ERROR_SAMPLE: u64 = 10;
const HIGH_ERROR_RATIO: f64 = 0.1;
const SPIKE_FACTOR: f64 = 2.0;
const MIN_BASELINE_DAYS: usize = 3;
const MAX_GROUPS: usize = 2000;

#[derive(Default)]
struct StackResources {
    destinations: BTreeSet<(String, String)>,
    sources: BTreeSet<String>,
}

fn stack_resources(topology: &Value, account: &str, region: &str) -> Result<StackResources> {
    use locallycloud_core::integration::arn::Arn;
    let mut ids = StackResources::default();
    for node in topology["nodes"]
        .as_array()
        .ok_or("invalid stack snapshot")?
    {
        let service = match node["type"].as_str() {
            Some("AWS::Lambda::Function") => "lambda",
            Some("AWS::DynamoDB::Table" | "AWS::DynamoDB::GlobalTable") => "dynamodb",
            Some("AWS::SQS::Queue") => "sqs",
            Some("AWS::S3::Bucket") => "s3",
            Some("AWS::Logs::LogGroup") => "logs",
            Some("AWS::StepFunctions::StateMachine") => "states",
            Some("AWS::SNS::Topic") => "sns",
            Some("AWS::Events::Rule") => "events",
            Some("AWS::Pipes::Pipe") => "pipes",
            _ => continue,
        };
        if let Some(id) = node["physicalId"].as_str().filter(|id| !id.is_empty()) {
            ids.destinations.insert((service.into(), id.into()));
            let source = match service {
                "s3" => Arn::for_resource("s3", "", "", id).to_arn_string(),
                "pipes" => Arn::for_resource("pipes", region, account, &format!("pipe/{id}"))
                    .to_arn_string(),
                "events" => {
                    let Some(arn) = node["ruleArn"].as_str() else {
                        continue;
                    };
                    arn.to_owned()
                }
                "states" | "sns" => id.to_owned(),
                _ => continue,
            };
            ids.sources.insert(source);
        }
    }
    Ok(ids)
}
impl Ledger {
    pub async fn report(
        self: &Arc<Self>,
        account: String,
        region: String,
        days: u16,
        topology: Option<Value>,
    ) -> Result<Value> {
        if !(1..=store::HISTORY_DAYS as u16).contains(&days) {
            return Err("invalid period".into());
        }
        self.flush().await?;
        let omitted = self.omitted.load(Ordering::Relaxed);
        self.blocking(move |store| build(store, &account, &region, days, topology, omitted))
            .await
    }
}

fn build(
    store: &Store,
    account: &str,
    region: &str,
    days: u16,
    topology: Option<Value>,
    omitted: u64,
) -> Result<Value> {
    let end = today() + time::Duration::DAY;
    let start = end - time::Duration::days(i64::from(days));
    let catalog = store.catalog(region)?;
    let filter = topology
        .as_ref()
        .map(|t| stack_resources(t, account, region))
        .transpose()?;
    let mut groups = BTreeMap::<Dimension, Usage>::new();
    let mut daily = BTreeMap::<Date, f64>::new();
    let mut unassigned = 0;
    for (key, usage) in store.load(account, Some(region), start, end)? {
        let d = key.dimension;
        if let Some(ids) = &filter {
            // One owner per hop. A known caller takes precedence over a shared destination.
            let included = match (&d.source_arn, &d.resource) {
                (Some(source), _) => ids.sources.contains(source),
                (None, Some(resource)) => ids
                    .destinations
                    .contains(&(d.service.clone(), resource.clone())),
                (None, None) => {
                    unassigned += usage.requests;
                    false
                }
            };
            if !included {
                continue;
            }
        }
        if let Some(usd) = catalog.quote(&d, usage) {
            *daily.entry(key.day).or_default() += usd;
        }
        groups.entry(d).or_default().add(usage);
        if groups.len() > MAX_GROUPS {
            return Err("narrow report period".into());
        }
    }
    let mut rows = Vec::new();
    let mut total = 0.0;
    let mut priced = 0;
    let mut requests = 0;
    for (dimension, usage) in groups {
        let usd = catalog.quote(&dimension, usage);
        requests += usage.requests;
        if let Some(amount) = usd {
            total += amount;
            priced += usage.requests;
        }
        let advice = if usage.requests >= MIN_ERROR_SAMPLE
            && usage.errors as f64 / usage.requests as f64 >= HIGH_ERROR_RATIO
        {
            Some("errors")
        } else if dimension.service == "dynamodb" && dimension.operation == "Scan" {
            Some("scan")
        } else if dimension.service == "sqs"
            && dimension.operation == "SendMessage"
            && usage.requests >= MIN_ERROR_SAMPLE
        {
            Some("batch")
        } else {
            None
        };
        rows.push(json!({
         "service":dimension.service,
         "operation":dimension.operation,
         "resource":dimension.resource,
         "sourceArn":dimension.source_arn,
         "usage":usage,
         "usd":usd,
         "advice":advice
        }));
    }
    let current = today();
    let previous = daily.range(..current);
    let n = previous.clone().count();
    let mean = previous.map(|(_, v)| v).sum::<f64>() / n.max(1) as f64;
    let spike = n >= MIN_BASELINE_DAYS
        && mean > 0.0
        && daily
            .get(&current)
            .is_some_and(|v| *v > mean * SPIKE_FACTOR);
    let estimate = (priced > 0).then_some(total);
    let series = daily
        .into_iter()
        .map(|(day, usd)| json!({"day":day.to_string(),"usd":usd}))
        .collect::<Vec<_>>();
    let catalog_id = format!("{:x}", Sha256::digest(serde_json::to_vec(&catalog)?));
    Ok(json!({
        "accountId":account, "region":region, "days":days,
        "start":start.to_string(), "endExclusive":end.to_string(),
        "catalog":catalog.source, "published":catalog.rates.iter().map(|r|&r.published).min(),
        "stack":topology.as_ref().map(|t|&t["scope"]["stack"]),
        "unassigned":unassigned, "omitted":omitted,
        "requests":requests, "pricedRequests":priced, "usd":estimate,
        "catalogId":catalog_id,
        "spike":spike, "baselineUsd":mean, "daily":series, "rows":rows
    }))
}
