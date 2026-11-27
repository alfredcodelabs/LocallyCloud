use super::tests::{object, request, visibility, ExistingStage};
use super::*;

struct Fixture {
    db: Arc<StateDb>,
    root: std::path::PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.kiro/localcloud-tmp/waf-state-tests")
            .join(Uuid::new_v4().to_string());
        let db = Arc::new(StateDb::open(root.join("state.sqlite3")).unwrap());
        Self { db, root }
    }
    fn handler(&self) -> Arc<WafHandler> {
        WafHandler::with_cipher(
            self.db.clone(),
            Arc::new(ExistingStage),
            Weak::new(),
            StateCipher::with_key(&[7; 32]),
        )
        .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn restored_rules_locks_and_associations_keep_blocking_and_failed_commit_preserves_them() {
    let f = Fixture::new();
    let req = request("111111111111", "us-east-1");
    let waf = f.handler();
    let ipset = waf.create_ipset(&req,&object(json!({"Name":"blocked-ip","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["192.0.2.0/24"]}))).unwrap();
    let acl = waf.create_webacl(&req,&object(json!({"Name":"protected","Scope":"REGIONAL","DefaultAction":{"Allow":{}},"VisibilityConfig":visibility(),"Rules":[{"Name":"blocked","Priority":0,"Action":{"Block":{}},"VisibilityConfig":visibility(),"Statement":{"IPSetReferenceStatement":{"ARN":ipset["Summary"]["ARN"]}}}]}))).unwrap();
    let stage = "arn:aws:apigateway:us-east-1::/restapis/abc/stages/prod";
    waf.associate_webacl(
        &req,
        &object(json!({"WebACLArn":acl["Summary"]["ARN"],"ResourceArn":stage})),
    )
    .unwrap();
    drop(waf);
    let waf = f.handler();
    let headers = http::HeaderMap::new();
    let mut evaluation = WafRequest {
        account_id: "111111111111",
        region: "us-east-1",
        resource_arn: stage,
        source_ip: "192.0.2.42",
        method: "GET",
        uri_path: "/",
        headers: &headers,
    };
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Block));
    evaluation.source_ip = "198.51.100.42";
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Allow));
    let get = object(json!({"Scope":"REGIONAL","Name":"blocked-ip","Id":ipset["Summary"]["Id"]}));
    let before = waf.get_ipset(&req, &get).unwrap();
    assert_eq!(before["LockToken"], ipset["Summary"]["LockToken"]);
    assert!(waf
        .get_ipset(&request("222222222222", "us-east-1"), &get)
        .is_err());
    assert!(waf
        .get_ipset(&request("111111111111", "eu-west-1"), &get)
        .is_err());
    f.db.connection().unwrap().execute_batch("CREATE TRIGGER refuse_waf_update BEFORE UPDATE ON wafv2_entities BEGIN SELECT RAISE(ABORT,'injected commit failure'); END;").unwrap();
    let update = object(
        json!({"Scope":"REGIONAL","Name":"blocked-ip","Id":ipset["Summary"]["Id"],"LockToken":before["LockToken"],"Addresses":["198.51.100.0/24"]}),
    );
    assert_eq!(waf.update_ipset(&req, &update).unwrap_err().status, 500);
    assert_eq!(waf.get_ipset(&req, &get).unwrap(), before);
    evaluation.source_ip = "192.0.2.42";
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Block));
    drop(waf);
    let waf = f.handler();
    assert_eq!(waf.get_ipset(&req, &get).unwrap(), before);
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Block));
    f.db.connection()
        .unwrap()
        .execute_batch("DROP TRIGGER refuse_waf_update")
        .unwrap();
    let next = waf.update_ipset(&req, &update).unwrap();
    assert!(waf.update_ipset(&req, &update).is_err());
    drop(waf);
    let waf = f.handler();
    assert_eq!(
        waf.get_ipset(&req, &get).unwrap()["LockToken"],
        next["NextLockToken"]
    );
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Allow));
    assert!(WafHandler::with_cipher(
        f.db.clone(),
        Arc::new(ExistingStage),
        Weak::new(),
        StateCipher::with_key(&[8; 32])
    )
    .is_err());
    waf.disassociate_webacl(&req, &object(json!({"ResourceArn":stage})))
        .unwrap();
    waf.delete_webacl(&req,&object(json!({"Scope":"REGIONAL","Name":"protected","Id":acl["Summary"]["Id"],"LockToken":acl["Summary"]["LockToken"]}))).unwrap();
    waf.delete_ipset(&req,&object(json!({"Scope":"REGIONAL","Name":"blocked-ip","Id":ipset["Summary"]["Id"],"LockToken":next["NextLockToken"]}))).unwrap();
    drop(waf);
    let waf = f.handler();
    assert_eq!(waf.evaluate(&evaluation), Ok(WafDecision::Unassociated));
    assert_eq!(
        f.db.connection()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM wafv2_entities", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn relocated_ciphertext_prevents_restore_instead_of_loading_empty_rules() {
    let f = Fixture::new();
    let req = request("111111111111", "us-east-1");
    let waf = f.handler();
    waf.create_ipset(&req,&object(json!({"Name":"protected-ip","Scope":"REGIONAL","IPAddressVersion":"IPV4","Addresses":["192.0.2.0/24"]}))).unwrap();
    drop(waf);
    f.db.connection()
        .unwrap()
        .execute("UPDATE wafv2_entities SET region='eu-west-1'", [])
        .unwrap();
    assert!(WafHandler::with_cipher(
        f.db.clone(),
        Arc::new(ExistingStage),
        Weak::new(),
        StateCipher::with_key(&[7; 32])
    )
    .is_err());
}
