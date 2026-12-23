use super::*;
use serde_json::{json, Value};
const ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";

#[tokio::test]
async fn prices_hourly_alb_maxima_after_aggregation_and_preserves_legacy_usage() {
    use locallycloud_core::metering::AlbCounters;
    let (_tmp, db) = database();
    let alb = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/metered/123";
    let other = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/other/456";
    let day = today() - time::Duration::DAY;
    let old = open(&db);
    let mut legacy = key("elasticloadbalancing", catalog::LEGACY_ALB_BYTES, Some(alb));
    legacy.day = day;
    old.store
        .commit(&Batch::from([(
            legacy,
            Usage {
                requests: 1,
                measured_requests: 1,
                billable_units: 1_000_000_000,
                ..Usage::default()
            },
        )]))
        .unwrap();
    drop(old);
    db.connection()
        .unwrap()
        .execute_batch(
            "ALTER TABLE finops_daily DROP COLUMN new_connections;
         ALTER TABLE finops_daily DROP COLUMN connection_ms;
         ALTER TABLE finops_daily DROP COLUMN billed_rule_evaluations;",
        )
        .unwrap();

    let ledger = open(&db);
    let observer = Collector(ledger.clone());
    let first_hour = day.midnight().assume_utc().unix_timestamp() as u64 / 3600;
    let record = |load_balancer_arn, hour, counters| {
        observer.alb_traffic(AlbTraffic {
            account: ACCOUNT,
            region: REGION,
            load_balancer_arn,
            epoch_hour: first_hour + hour,
            counters,
        });
    };
    let bytes = AlbCounters {
        requests: 4,
        received_bytes: 400_000_000,
        sent_bytes: 600_000_000,
        ..AlbCounters::default()
    };
    record(alb, 0, bytes);
    record(other, 0, bytes);
    record(
        alb,
        0,
        AlbCounters {
            new_connections: 90_000,
            ..AlbCounters::default()
        },
    );
    record(
        alb,
        1,
        AlbCounters {
            new_connections: 180_000,
            ..AlbCounters::default()
        },
    );
    record(
        alb,
        2,
        AlbCounters {
            connection_ms: 10_800_000_000,
            ..AlbCounters::default()
        },
    );
    record(
        alb,
        3,
        AlbCounters {
            billed_rule_evaluations: 3_600_000,
            ..AlbCounters::default()
        },
    );

    ledger.flush().await.unwrap();
    let reopened = open(&db);
    let topology = json!({"nodes":[
        {"type":"AWS::ElasticLoadBalancingV2::LoadBalancer", "physicalId":alb}
    ]});
    let report = reopened
        .report(ACCOUNT.into(), REGION.into(), 2, Some(topology))
        .await
        .unwrap();
    assert_eq!(report["albTrafficCoverage"], "mixed");
    assert_eq!(report["requests"], 5);
    assert!((report["eventUsd"].as_f64().unwrap() - 0.048).abs() < 1e-12);
    assert!((report["daily"][0]["usd"].as_f64().unwrap() - 0.048).abs() < 1e-12);
    let row = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["operation"] == ALB_LCU_USAGE)
        .unwrap();
    assert_eq!(row["resource"], alb);
    assert_eq!(row["usage"]["bytesIn"], 400_000_000);
    assert_eq!(row["usage"]["billableUnits"], 1_000_000_000);
    assert!((row["usd"].as_f64().unwrap() - 0.04).abs() < 1e-12);
    let basis = &report["awsQuoteBasis"];
    assert_eq!(basis["monthlyResources"], json!([]));
    assert_eq!(
        basis["observedUsage"][0]["usage"],
        json!([{
            "serviceCode":"AWSELB", "usageType":"LCUUsage",
            "operation":"LoadBalancing:Application", "amount":6.0, "key":"0"
        }])
    );
}

#[tokio::test]
async fn resource_time_is_independent_of_requests_and_survives_restart() {
    use locallycloud_state::resource_lifetimes::{now_ms, Resource, ResourceKind};
    let (_tmp, db) = database();
    let ledger = open(&db);
    let arn = "arn:aws:secretsmanager:us-east-1:111111111111:secret:metered-example";
    let secret = Resource {
        account: ACCOUNT,
        region: REGION,
        kind: ResourceKind::Secret,
        identity: arn,
    };
    let mut conn = db.connection().unwrap();
    let tx = conn.transaction().unwrap();
    let start = now_ms() - 1000;
    secret.start(&tx, start).unwrap();
    secret.start(&tx, now_ms()).unwrap();
    tx.commit().unwrap();
    let topology = json!({
        "nodes":[{"type":"AWS::SecretsManager::Secret","physicalId":arn}],
        "scope":{"stack":"metered"}
    });
    let idle = ledger
        .report(ACCOUNT.into(), REGION.into(), 2, Some(topology.clone()))
        .await
        .unwrap();
    assert_eq!(idle["requests"], 0);
    assert_eq!(idle["resourceMonthlyUsd"], 0.40);
    assert!(idle["resourceUsd"].as_f64().unwrap() > 0.0);
    let tx = conn.transaction().unwrap();
    secret.end(&tx, now_ms()).unwrap();
    tx.commit().unwrap();
    let after = open(&db)
        .report(ACCOUNT.into(), REGION.into(), 2, Some(topology))
        .await
        .unwrap();
    assert_eq!(after["resourceMonthlyUsd"], 0.0);
    assert!(after["resourceUsd"].as_f64().unwrap() >= idle["resourceUsd"].as_f64().unwrap());
}
pub(super) fn database() -> (tempfile::TempDir, Arc<StateDb>) {
    let tmp = tempfile::tempdir().unwrap();
    let db = StateDb::open(tmp.path().join("private/state.db")).unwrap();
    (tmp, Arc::new(db))
}

#[tokio::test]
async fn idle_network_report_prices_active_resources_and_explains_gaps() {
    use locallycloud_state::resource_lifetimes::{now_ms, Resource, ResourceKind};
    let (_tmp, db) = database();
    let ledger = open(&db);
    let alb = "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/example/123";
    let eip = "eipalloc-example";
    let zonal = "nat-zonal";
    let regional = "nat-regional";
    let now = now_ms();
    let mut conn = db.connection().unwrap();
    let tx = conn.transaction().unwrap();
    for (kind, identity) in [
        (ResourceKind::ApplicationLoadBalancer, alb),
        (ResourceKind::ZonalNatGateway, zonal),
        (ResourceKind::RegionalNatGateway, regional),
        (ResourceKind::ElasticIpv4, eip),
    ] {
        Resource {
            account: ACCOUNT,
            region: REGION,
            kind,
            identity,
        }
        .start(&tx, now - 1000)
        .unwrap();
    }
    tx.commit().unwrap();
    let idle = ledger
        .report(ACCOUNT.into(), REGION.into(), 2, None)
        .await
        .unwrap();
    let quotes = idle["resourceCosts"].as_array().unwrap();
    let quote = |name: &str| quotes.iter().find(|line| line["kind"] == name).unwrap();
    assert_eq!(idle["requests"], 0);
    assert!((idle["resourceMonthlyUsd"].as_f64().unwrap() - 52.20).abs() < 1e-10);
    assert_eq!(quote("alb")["observedUsd"], 0.0225);
    assert_eq!(quote("zonalNat")["observedUsd"], 0.045);
    assert!((quote("elasticIpv4")["observedUsd"].as_f64().unwrap() - 0.005 / 60.0).abs() < 1e-10);
    assert!(quote("regionalNat")["monthlyUsd"].is_null());
    assert_eq!(quote("regionalNat")["unpricedReason"], "missingAzCount");
    let basis = &idle["awsQuoteBasis"];
    assert_eq!(basis["observedUsage"], json!([]));
    let monthly = &basis["monthlyResources"][0];
    assert_eq!(monthly["rateType"], "BEFORE_DISCOUNTS");
    let lines = monthly["usage"].as_array().unwrap();
    assert_eq!(lines.len(), 3);
    let nat = lines
        .iter()
        .find(|line| line["serviceCode"] == "AmazonEC2")
        .unwrap();
    assert_eq!(nat["usageType"], "NatGateway-Hours");
    assert_eq!(nat["operation"], "NatGateway");
    assert_eq!(nat["amount"], 720.0);
    assert!(!monthly.to_string().contains(eip));
    assert!(!monthly.to_string().contains(alb));
    assert!(!monthly.to_string().contains(regional));

    let topology = json!({"nodes":[
        {"type":"AWS::ElasticLoadBalancingV2::LoadBalancer", "physicalId":alb},
        {"type":"AWS::EC2::NatGateway", "physicalId":zonal},
        {"type":"AWS::EC2::EIP", "physicalId":"198.51.100.1"}
    ]});
    let stack = ledger
        .report(ACCOUNT.into(), REGION.into(), 2, Some(topology))
        .await
        .unwrap();
    assert!((stack["resourceMonthlyUsd"].as_f64().unwrap() - 48.60).abs() < 1e-10);
    assert!(stack["resourceCosts"]
        .as_array()
        .unwrap()
        .iter()
        .any(
            |line| line["kind"] == "elasticIpv4" && line["unpricedReason"] == "missingAllocationId"
        ));
}
fn open(db: &Arc<StateDb>) -> Arc<Ledger> {
    Ledger::new(Store::open(db.clone(), StateCipher::with_key(&[1; 32])).unwrap())
}
fn key(service: &str, operation: &str, resource: Option<&str>) -> Key {
    Key {
        account: ACCOUNT.into(),
        region: REGION.into(),
        day: today(),
        dimension: Dimension {
            service: service.into(),
            operation: operation.into(),
            resource: resource.map(str::to_owned),
            source_arn: None,
            alb_epoch_hour: None,
        },
    }
}

#[tokio::test]
async fn measured_units_price_new_traffic_without_estimates_for_older_calls() {
    let (_tmp, db) = database();
    let original = open(&db);
    let old = key("events", "PutEvents", Some("orders"));
    original
        .store
        .commit(&Batch::from([(
            old.clone(),
            Usage {
                requests: 5,
                ..Usage::default()
            },
        )]))
        .unwrap();
    drop(original);
    db.connection()
        .unwrap()
        .execute_batch(
            "ALTER TABLE finops_daily DROP COLUMN billable_units;
         ALTER TABLE finops_daily DROP COLUMN measured_requests;",
        )
        .unwrap();

    let ledger = open(&db);
    let samples = [
        (old, 3, 0.000003),
        (key("execute-api", "InvokeHttpApi", None), 2, 0.000002),
        (key("apigateway", "InvokeRestApi", None), 1, 0.0000035),
        (key("secretsmanager", "GetSecretValue", None), 1, 0.000005),
        (key("kms", "GenerateDataKey", None), 1, 0.000003),
        (key("logs", "PutLogEvents", None), 1 << 30, 0.50),
        (key("firehose", "PutRecordBatch", None), 1 << 30, 0.029),
    ];
    let mut expected = 0.0;
    let mut batch = Batch::new();
    for (key, units, amount) in samples {
        expected += amount;
        batch.insert(
            key,
            Usage {
                requests: 1,
                billable_units: units,
                measured_requests: 1,
                ..Usage::default()
            },
        );
    }
    ledger.store.commit(&batch).unwrap();
    let ledger = open(&db);
    let report = ledger
        .report(ACCOUNT.into(), REGION.into(), 1, None)
        .await
        .unwrap();
    assert_eq!(report["requests"], 12);
    assert_eq!(report["pricedRequests"], 7);
    assert!((report["usd"].as_f64().unwrap() - expected).abs() < 1e-12);
    let bus = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["service"] == "events")
        .unwrap();
    assert_eq!(bus["usage"]["requests"], 6);
    assert_eq!(bus["usage"]["billableUnits"], 3);
    assert_eq!(bus["pricedRequests"], 1);
    let usage = report["awsQuoteBasis"]["observedUsage"][0]["usage"]
        .as_array()
        .unwrap();
    assert_eq!(
        usage
            .iter()
            .find(|line| line["serviceCode"] == "AWSEvents")
            .unwrap()["amount"],
        3.0
    );
    assert_eq!(
        usage
            .iter()
            .find(|line| line["serviceCode"] == "AmazonCloudWatch")
            .unwrap()["amount"],
        1.0
    );
}
#[tokio::test]
async fn execution_and_stack_scope_survive_restart_without_plaintext_identifiers() {
    let (_tmp, db) = database();
    let ledger = open(&db);
    let observer = Collector(ledger.clone());
    for arm in [true, false] {
        observer.lambda(LambdaUsage {
            account: ACCOUNT,
            region: REGION,
            function: "billing-fixture",
            arm,
            memory_mb: 512,
            billed_ms: 2000,
            failed: false,
        });
    }
    observer.push(
        key("sts", "GetCallerIdentity", None),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    observer.push(
        key("sqs", "SendMessage", Some("elsewhere")),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    ledger.flush().await.unwrap();
    let payloads: Vec<Vec<u8>> = db
        .connection()
        .unwrap()
        .prepare("SELECT dimension FROM finops_daily")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(payloads.len(), 4);
    assert!(payloads
        .iter()
        .all(|p| !String::from_utf8_lossy(p).contains("billing-fixture")));
    assert!(Store::open(db.clone(), StateCipher::with_key(&[2; 32])).is_err());
    let restored = open(&db);
    let stack = json!({"scope":{"stack":"sample"},"nodes":[{"type":"AWS::Lambda::Function","physicalId":"billing-fixture"}]});
    let report = restored
        .report(ACCOUNT.into(), REGION.into(), 1, Some(stack.clone()))
        .await
        .unwrap();
    assert_eq!(report["requests"], 2);
    assert_eq!(report["unassigned"], 1);
    let expected = 0.0000166667 + 0.0000133334 + 2.0 * 0.0000002;
    assert!((report["usd"].as_f64().unwrap() - expected).abs() < 1e-12);
    assert!(report.get("monthlyUsd").is_none());
    let month = restored
        .report(ACCOUNT.into(), REGION.into(), 30, Some(stack))
        .await
        .unwrap();
    assert_eq!(month["usd"], report["usd"]);
    assert_eq!(month["catalogId"], report["catalogId"]);
    for (account, region) in [(ACCOUNT, "us-east-2"), ("222222222222", REGION)] {
        let report = restored
            .report(account.into(), region.into(), 1, None)
            .await
            .unwrap();
        assert_eq!(report["requests"], 0);
        assert_eq!(report["usd"], Value::Null);
    }
}
#[tokio::test]
async fn paid_activity_spike_uses_previous_active_days_and_unpriced_rows_are_explicit() {
    let (_tmp, db) = database();
    let ledger = open(&db);
    let observer = Collector(ledger.clone());
    for offset in 0..=3 {
        let mut k = key("sqs", "SendMessage", Some("orders.fifo"));
        k.day -= time::Duration::days(offset);
        observer.push(
            k,
            Usage {
                requests: if offset == 0 { 30 } else { 10 },
                ..Usage::default()
            },
        );
    }
    ledger.flush().await.unwrap();
    observer.push(
        key("sqs", "SendMessage", Some("orders.fifo")),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    observer.push(
        key("glue", "GetTables", None),
        Usage {
            requests: 10,
            ..Usage::default()
        },
    );
    let r = ledger
        .report(ACCOUNT.into(), REGION.into(), 7, None)
        .await
        .unwrap();
    assert_eq!(r["requests"], 71);
    assert_eq!(r["pricedRequests"], 61);
    assert_eq!(r["spike"], true);
    assert!((r["usd"].as_f64().unwrap() - 61.0 * 0.0000005).abs() < 1e-12);
    assert!(r["rows"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["advice"] == "batch"));
    assert!(ledger
        .report(ACCOUNT.into(), REGION.into(), 91, None)
        .await
        .is_err());
}

#[tokio::test]
async fn shared_queue_is_charged_once_to_each_caller_across_restarts() {
    let (_tmp, db) = database();
    let ledger = open(&db);
    let observer = Collector(ledger.clone());
    let machine = format!("arn:aws:states:{REGION}:{ACCOUNT}:stateMachine:writer");
    let rule = format!("arn:aws:events:{REGION}:{ACCOUNT}:rule/shared/incoming");
    let pipe = format!("arn:aws:pipes:{REGION}:{ACCOUNT}:pipe/input");
    for (source, requests) in [
        (Some(machine.clone()), 2),
        (Some(rule.clone()), 3),
        (Some(pipe), 4),
        (None, 1),
    ] {
        let mut k = key("sqs", "SendMessage", Some("shared"));
        k.dimension.source_arn = source;
        observer.push(
            k,
            Usage {
                requests,
                ..Usage::default()
            },
        );
    }
    ledger.flush().await.unwrap();
    let restored = open(&db);
    let mut sum = 0.0;
    for (node, requests) in [
        (
            json!({"type":"AWS::StepFunctions::StateMachine","physicalId":machine}),
            2,
        ),
        (
            json!({"type":"AWS::Events::Rule","physicalId":"incoming","ruleArn":rule}),
            3,
        ),
        (json!({"type":"AWS::Pipes::Pipe","physicalId":"input"}), 4),
        (json!({"type":"AWS::SQS::Queue","physicalId":"shared"}), 1),
        (
            json!({"type":"AWS::Events::Rule","physicalId":"incoming","ruleArn":format!("arn:aws:events:{REGION}:{ACCOUNT}:rule/other/incoming")}),
            0,
        ),
    ] {
        let data = restored
            .report(
                ACCOUNT.into(),
                REGION.into(),
                1,
                Some(json!({"nodes":[node]})),
            )
            .await
            .unwrap();
        assert_eq!(data["requests"], requests);
        sum += data["usd"].as_f64().unwrap_or_default();
    }
    let all = restored
        .report(ACCOUNT.into(), REGION.into(), 1, None)
        .await
        .unwrap();
    assert_eq!(all["requests"], 10);
    assert_eq!(all["rows"].as_array().unwrap().len(), 4);
    assert!((sum - all["usd"].as_f64().unwrap()).abs() < 1e-12);
}

#[test]
fn legacy_dimensions_keep_their_storage_identity() {
    let original = r#"{"service":"sqs","operation":"SendMessage","resource":"queue"}"#;
    let parsed: Dimension = serde_json::from_str(original).unwrap();
    assert!(parsed.source_arn.is_none());
    assert_eq!(serde_json::to_string(&parsed).unwrap(), original);
}

#[tokio::test]
async fn regional_queue_polls_match_local_stack_without_scaling_as_events() {
    let (_tmp, db) = database();
    let ledger = open(&db);
    let observer = Collector(ledger.clone());
    for (region, owner, count) in [
        (REGION, ACCOUNT, 9),
        ("us-west-1", ACCOUNT, 5),
        (REGION, "222222222222", 4),
    ] {
        let url = format!("https://sqs.{region}.amazonaws.com/{owner}/ingress");
        observer.push(
            key("sqs", "ReceiveMessage", Some(&url)),
            Usage {
                requests: count,
                ..Usage::default()
            },
        );
    }
    let stack = json!({"nodes":[{"type":"AWS::SQS::Queue","physicalId":format!("https://aws.localhost:4566/{ACCOUNT}/ingress")},{"type":"AWS::Lambda::Function"}]});
    let data = ledger
        .report(ACCOUNT.into(), REGION.into(), 1, Some(stack.clone()))
        .await
        .unwrap();
    assert_eq!(data["inventory"]["sqs"], 1);
    assert!(data["inventory"].get("lambda").is_none());
    assert_eq!(data["withoutPhysicalId"]["lambda"], 1);
    assert_eq!(data["requests"], 9);
    assert_eq!(data["pollRequests"], 9);
    assert_eq!(data["eventUsd"], Value::Null);
    assert_eq!(data["awsQuoteBasis"]["observedUsage"], json!([]));
    let url = format!("https://sqs.{REGION}.amazonaws.com/{ACCOUNT}/ingress");
    observer.push(
        key("sqs", "SendMessage", Some(&url)),
        Usage {
            requests: 1,
            ..Usage::default()
        },
    );
    let data = ledger
        .report(ACCOUNT.into(), REGION.into(), 1, Some(stack))
        .await
        .unwrap();
    assert_eq!(data["requests"], 10);
    assert_eq!(data["eventUsd"], data["unitRates"]["sqs"]);
    assert_eq!(data["eventUsd"], 0.0000004);
    assert_eq!(
        data["awsQuoteBasis"]["observedUsage"][0]["usage"][0]["amount"],
        1.0
    );
}
