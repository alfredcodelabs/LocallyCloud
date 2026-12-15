use super::*;
use serde_json::{json, Value};
const ACCOUNT: &str = "111111111111";
const REGION: &str = "us-east-1";
pub(super) fn database() -> (tempfile::TempDir, Arc<StateDb>) {
    let tmp = tempfile::tempdir().unwrap();
    let db = StateDb::open(tmp.path().join("private/state.db")).unwrap();
    (tmp, Arc::new(db))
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
        },
    }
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
