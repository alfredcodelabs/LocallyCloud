//! Explicit catalog maintenance and read-only access to the local workload report.
use crate::startup_config::StartupConfig;
use locallycloud_core::egress::{EgressClient, EgressSettings};
use locallycloud_finops::{catalog::Catalog, Store};
use locallycloud_state::StateCipher;
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};

const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
const MAX_MULTIPLIER: u32 = 10_000;
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Action {
    Status,
    Update,
    Estimate,
    Report,
    Optimize,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    action: Action,
    region: Option<String>,
    stack: Option<String>,
    profile: Option<String>,
    days: u16,
    multiplier: u32,
}
pub fn parse(group: &str, args: &[String]) -> Result<Options, String> {
    let Some((verb, mut rest)) = args.split_first() else {
        return Err("Missing cost or pricing command".into());
    };
    let action = match (group, verb.as_str()) {
        ("pricing", "status") => Action::Status,
        ("pricing", "update") => Action::Update,
        ("cost", "estimate") => Action::Estimate,
        ("cost", "report") => Action::Report,
        ("cost", "optimize") => Action::Optimize,
        _ => return Err("Unknown cost or pricing command".into()),
    };
    let mut opts = Options {
        action,
        region: None,
        stack: None,
        profile: None,
        days: 1,
        multiplier: 1,
    };
    let mut seen = std::collections::BTreeSet::new();
    while let [flag, value, tail @ ..] = rest {
        if !seen.insert(flag) || value.is_empty() || value.starts_with("--") || value.len() > 1024 {
            return Err("Invalid or duplicate option".into());
        }
        match (group, flag.as_str()) {
            (_, "--region") => opts.region = Some(value.clone()),
            ("cost", "--stack") => opts.stack = Some(value.clone()),
            ("cost", "--profile") => opts.profile = Some(value.clone()),
            ("cost", "--days") => {
                opts.days = value
                    .parse()
                    .ok()
                    .filter(|v| (1..=90).contains(v))
                    .ok_or("Use 1 to 90 days")?
            }
            ("cost", "--multiplier") if action == Action::Estimate => {
                opts.multiplier = value
                    .parse()
                    .ok()
                    .filter(|v| *v <= MAX_MULTIPLIER)
                    .ok_or("Use a multiplier between 0 and 10000")?
            }
            _ => return Err("Unknown option for this command".into()),
        }
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("Missing option value".into());
    }
    Ok(opts)
}

pub async fn execute(opts: Options, config: &StartupConfig) -> Result<(), &'static str> {
    let region = opts
        .region
        .as_ref()
        .unwrap_or(&config.common.default_region)
        .clone();
    let result = match opts.action {
        Action::Status | Action::Update => {
            let update =
                if opts.action == Action::Update {
                    Some(Catalog::download(&region).await.map_err(|_| {
                        "Could not verify all regional AWS prices. Catalog unchanged."
                    })?)
                } else {
                    None
                };
            let state = Arc::new(
                config
                    .state
                    .open()
                    .await
                    .map_err(|_| "Cannot open configured state")?,
            );
            tokio::task::spawn_blocking(move || -> locallycloud_finops::Result<Value> {
                let store = Store::open(state, StateCipher::from_env()?)?;
                if let Some(update) = update {
                    store.save_catalog(&update)?;
                }
                Ok(serde_json::to_value(store.catalog(&region)?)?)
            })
            .await
            .map_err(|_| "Pricing worker unavailable")?
            .map_err(|_| "Check the state database and configured master key")?
        }
        Action::Report | Action::Estimate | Action::Optimize => {
            let mut addr = config.common.listen_addr;
            if addr.ip().is_unspecified() {
                addr.set_ip(if addr.is_ipv4() {
                    std::net::Ipv4Addr::LOCALHOST.into()
                } else {
                    std::net::Ipv6Addr::LOCALHOST.into()
                });
            }
            if !addr.ip().is_loopback() {
                return Err("Cost reports require a loopback endpoint");
            }
            let base = format!("http://{addr}");
            let client = EgressClient::new(
                EgressSettings {
                    local_origins: vec![base.clone()],
                    request_timeout: Some(Duration::from_secs(30)),
                    ..Default::default()
                },
                &[],
            )
            .map_err(|_| "Invalid local endpoint")?;
            let mut response=client.request(http::Method::POST,&format!("{base}/_locallycloud/costs")).map_err(|_|"Invalid report endpoint")?
                .json(&json!({"profile":opts.profile,"region":region,"stack":opts.stack,"days":opts.days})).send().await.map_err(|_|"Start the local server with the dashboard enabled")?;
            if !response.status().is_success() {
                return Err("Report unavailable. Check the dashboard version, profile, permissions and stack.");
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| "Incomplete report")? {
                if bytes.len() + chunk.len() > MAX_REPORT_BYTES {
                    return Err("Report too large. Try fewer days.");
                }
                bytes.extend_from_slice(&chunk);
            }
            let mut report: Value = serde_json::from_slice(&bytes).map_err(|_| "Invalid report")?;
            if opts.action == Action::Estimate {
                report["multiplier"] = json!(opts.multiplier);
                let variable = if opts.multiplier == 0 {
                    Some(0.0)
                } else {
                    report["eventUsd"]
                        .as_f64()
                        .map(|v| v * f64::from(opts.multiplier))
                };
                let base = report["resourceMonthlyUsd"].as_f64();
                report["scenarioVariableUsd"] = json!(variable);
                report["scenarioUsd"] = json!(locallycloud_finops::sum_known([base, variable]));
                report
                    .as_object_mut()
                    .ok_or("Invalid report")?
                    .remove("rows");
            }
            if opts.action == Action::Optimize {
                report["rows"]
                    .as_array_mut()
                    .ok_or("Invalid report")?
                    .retain(|r| !r["advice"].is_null());
            }
            report
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|_| "Cannot format report")?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cost_commands_validate_limits_before_opening_state() {
        let options = |s: &str| {
            parse(
                "cost",
                &s.split_whitespace().map(String::from).collect::<Vec<_>>(),
            )
        };
        assert!(options("report --days 0").is_err());
        assert!(options("estimate --multiplier 10001").is_err());
        assert!(options("estimate --multiplier 0").is_ok());
        assert!(options("report --stack a --stack b").is_err());
        assert!(options("estimate --days 90 --multiplier 10000").is_ok());
    }
}
