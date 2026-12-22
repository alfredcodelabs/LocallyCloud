//! Contracts: AWS CreateEndpoint, PutEvents, and global endpoint replication guide.
use super::*;
use http::{HeaderMap, Method};
use locallycloud_core::{
    handler::{NativeHandler, ServiceRequest},
    registry::ServiceName,
};
use std::sync::atomic::{AtomicBool, Ordering};

const ACCOUNT: &str = "000000000000";
struct Fixture {
    registry: Arc<ServiceRegistry>,
    health: Arc<AtomicBool>,
    check: String,
}
impl Fixture {
    async fn new() -> Self {
        let registry = ServiceRegistry::with_known_services();
        crate::register(&registry);
        locallycloud_sqs::register(&registry);
        let route53 = locallycloud_route53::register(&registry);
        let health = Arc::new(AtomicBool::new(true));
        let state = health.clone();
        route53.set_routing_control_resolver(Arc::new(move |_| Some(state.load(Ordering::SeqCst))));
        let f = Self {
            registry,
            health,
            check: String::new(),
        };
        let mut req = request("route53", "us-east-1", "", json!({}));
        req.method = Method::POST;
        req.uri = "/2013-04-01/healthcheck".parse().unwrap();
        req.body="<CreateHealthCheckRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><CallerReference>endpoint-test</CallerReference><HealthCheckConfig><Type>RECOVERY_CONTROL</Type><RoutingControlArn>arn:aws:route53-recovery-control::000000000000:controlpanel/p/routingcontrol/primary</RoutingControlArn></HealthCheckConfig></CreateHealthCheckRequest>".into();
        let response = route53.handle(req).await;
        assert_eq!(response.status(), 201);
        let xml = String::from_utf8(
            axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let id = xml
            .split("<Id>")
            .nth(1)
            .unwrap()
            .split("</Id>")
            .next()
            .unwrap();
        let check = format!("arn:aws:route53:::healthcheck/{id}");
        Self { check, ..f }
    }
    async fn call(
        &self,
        service: &str,
        region: &str,
        operation: &str,
        body: Value,
    ) -> (u16, Value) {
        let handler = self
            .registry
            .native_handler(&ServiceName::new(service))
            .unwrap();
        let response = handler
            .handle(request(service, region, operation, body))
            .await;
        let status = response.status().as_u16();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
    async fn ok(&self, service: &str, region: &str, operation: &str, body: Value) -> Value {
        let (status, body) = self.call(service, region, operation, body).await;
        assert_eq!(status, 200, "{body}");
        body
    }
    async fn queues(&self) {
        for region in ["us-east-1", "us-west-2"] {
            self.ok("events", region, "CreateEventBus", json!({"Name":"shared"}))
                .await;
            self.ok(
                "sqs",
                region,
                "CreateQueue",
                json!({"QueueName":"endpoint-events"}),
            )
            .await;
            self.ok("events",region,"PutRule",json!({"Name":"observe","EventBusName":"shared","EventPattern":"{\"source\":[\"app.endpoint\"]}"})).await;
            let output=self.ok("events",region,"PutTargets",json!({"Rule":"observe","EventBusName":"shared","Targets":[{"Id":"queue","Arn":format!("arn:aws:sqs:{region}:{ACCOUNT}:endpoint-events")}]})).await;
            assert_eq!(output["FailedEntryCount"], 0);
        }
    }
    fn endpoint(&self, replication: bool) -> Value {
        json!({"Name":"geo","EventBuses":[{"EventBusArn":format!("arn:aws:events:us-east-1:{ACCOUNT}:event-bus/shared")},{"EventBusArn":format!("arn:aws:events:us-west-2:{ACCOUNT}:event-bus/shared")}],"RoutingConfig":{"FailoverConfig":{"Primary":{"HealthCheck":self.check},"Secondary":{"Route":"us-west-2"}}},"ReplicationConfig":{"State":if replication {"ENABLED"}else{"DISABLED"}},"RoleArn":format!("arn:aws:iam::{ACCOUNT}:role/endpoint")})
    }
    async fn receive(&self, region: &str) -> Value {
        tokio::time::timeout(std::time::Duration::from_secs(5),async {
            loop {
                let response=self.ok("sqs",region,"ReceiveMessage",json!({"QueueUrl":format!("https://sqs.{region}.amazonaws.com/{ACCOUNT}/endpoint-events")})).await;
                if let Some(message)=response["Messages"].as_array().and_then(|m|m.first()) {return serde_json::from_str::<Value>(message["Body"].as_str().unwrap()).unwrap();}
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await.unwrap()
    }
}
fn request(service: &str, region: &str, operation: &str, body: Value) -> ServiceRequest {
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-amz-target",
        format!(
            "{}.{operation}",
            if service == "events" {
                "AWSEvents"
            } else {
                "AmazonSQS"
            }
        )
        .parse()
        .unwrap(),
    );
    ServiceRequest {
        method: Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: body.to_string().into(),
        region: region.into(),
        account_id: ACCOUNT.into(),
        request_id: "endpoint-test".into(),
    }
}

#[tokio::test]
async fn endpoint_list_distinguishes_malformed_and_mismatched_cursors() {
    let f = Fixture::new().await;
    // Read-only Homelab AWS comparison for ListEndpoints with an invented NextToken.
    for invalid in [json!("invalid-parity-token"), json!(42)] {
        let (status, response) = f
            .call(
                "events",
                "us-east-1",
                "ListEndpoints",
                json!({"NextToken":invalid}),
            )
            .await;
        assert_eq!(status, 400);
        assert_eq!(response["__type"], "ValidationException");
        assert_eq!(response["message"], "Parameter NextToken is not valid.");
    }

    f.queues().await;
    for name in ["geo-a", "geo-b"] {
        let mut endpoint = f.endpoint(false);
        endpoint["Name"] = json!(name);
        f.ok("events", "us-east-1", "CreateEndpoint", endpoint)
            .await;
    }
    let first = f
        .ok(
            "events",
            "us-east-1",
            "ListEndpoints",
            json!({"MaxResults":1}),
        )
        .await;
    assert_eq!(first["Endpoints"][0]["Name"], "geo-a");
    let second = f
        .ok(
            "events",
            "us-east-1",
            "ListEndpoints",
            json!({"MaxResults":1,"NextToken":first["NextToken"]}),
        )
        .await;
    assert_eq!(second["Endpoints"][0]["Name"], "geo-b");
    assert!(second.get("NextToken").is_none());
    let (status, response) = f
        .call(
            "events",
            "us-east-1",
            "ListEndpoints",
            json!({"MaxResults":1,"NamePrefix":"geo","NextToken":first["NextToken"]}),
        )
        .await;
    assert_eq!(status, 400);
    assert_eq!(response["__type"], "InvalidToken");
}

#[tokio::test]
async fn endpoint_routes_by_health_and_replication_preserves_envelope_identity() {
    let f = Fixture::new().await;
    f.queues().await;
    f.ok("events", "us-east-1", "CreateEndpoint", f.endpoint(false))
        .await;
    let endpoint = f
        .ok(
            "events",
            "us-east-1",
            "DescribeEndpoint",
            json!({"Name":"geo"}),
        )
        .await;
    assert!(endpoint["CreationTime"].is_number());
    let id = endpoint["EndpointId"].clone();
    let event = |label: &str| json!({"EndpointId":id,"Entries":[{"EventBusName":"shared","Source":"app.endpoint","DetailType":"created","Detail":json!({"label":label}).to_string()}]});
    let response = f
        .ok("events", "us-east-1", "PutEvents", event("primary"))
        .await;
    assert_eq!(response["FailedEntryCount"], 0);
    let primary = f.receive("us-east-1").await;
    assert_eq!(primary["detail"]["label"], "primary");
    assert_eq!(primary["id"], response["Entries"][0]["EventId"]);
    f.health.store(false, Ordering::SeqCst);
    let response = f
        .ok("events", "us-east-1", "PutEvents", event("secondary"))
        .await;
    assert_eq!(response["FailedEntryCount"], 0);
    let secondary = f.receive("us-west-2").await;
    assert_eq!(secondary["region"], "us-west-2");
    f.health.store(true, Ordering::SeqCst);
    f.ok(
        "events",
        "us-east-1",
        "UpdateEndpoint",
        json!({"Name":"geo","ReplicationConfig":{"State":"ENABLED"}}),
    )
    .await;
    let response = f
        .ok("events", "us-east-1", "PutEvents", event("both"))
        .await;
    assert_eq!(response["FailedEntryCount"], 0);
    let (east, west) = tokio::join!(f.receive("us-east-1"), f.receive("us-west-2"));
    assert_eq!(east, west);
    assert_eq!(east["region"], "us-east-1");
    assert_eq!(east["id"], response["Entries"][0]["EventId"]);
    assert_eq!(east["resources"][0], endpoint["Arn"]);
    let listed = f
        .ok(
            "events",
            "us-east-1",
            "ListRules",
            json!({"EventBusName":"shared"}),
        )
        .await;
    let managed = listed["Rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rule| rule["ManagedBy"] == "events.amazonaws.com")
        .unwrap();
    let managed_name = managed["Name"].as_str().unwrap();
    let described = f
        .ok(
            "events",
            "us-east-1",
            "DescribeRule",
            json!({"EventBusName":"shared","Name":managed_name}),
        )
        .await;
    assert_eq!(described["ManagedBy"], "events.amazonaws.com");
    let targets = f
        .ok(
            "events",
            "us-east-1",
            "ListTargetsByRule",
            json!({"EventBusName":"shared","Rule":managed_name}),
        )
        .await;
    assert_eq!(
        targets["Targets"][0]["Arn"],
        format!("arn:aws:events:us-west-2:{ACCOUNT}:event-bus/shared")
    );
    let (status, error) = f
        .call(
            "events",
            "us-east-1",
            "DeleteRule",
            json!({"EventBusName":"shared","Name":managed_name}),
        )
        .await;
    assert_eq!(status, 400);
    assert!(error["__type"]
        .as_str()
        .unwrap()
        .ends_with("ManagedRuleException"));
    let direct=f.ok("events","us-east-1","PutEvents",json!({"Entries":[{"EventBusName":"shared","Source":"app.endpoint","DetailType":"direct","Detail":"{}"}]})).await;
    let (east, west) = tokio::join!(f.receive("us-east-1"), f.receive("us-west-2"));
    assert_eq!(east, west);
    assert_eq!(east["id"], direct["Entries"][0]["EventId"]);
    assert!(
        east["resources"].as_array().unwrap().is_empty(),
        "Direct regional publication must not invent endpoint attribution"
    );
    let mut bad = event("bad");
    bad["EndpointId"] = json!("unknown.endpoint");
    assert_eq!(f.call("events", "us-east-1", "PutEvents", bad).await.0, 400);
    let before = f
        .ok(
            "events",
            "us-east-1",
            "DescribeEndpoint",
            json!({"Name":"geo"}),
        )
        .await;
    assert_eq!(
        f.call(
            "events",
            "us-east-1",
            "UpdateEndpoint",
            json!({"Name":"geo","ReplicationConfig":{"State":"UNRECOGNIZED"}})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        before,
        f.ok(
            "events",
            "us-east-1",
            "DescribeEndpoint",
            json!({"Name":"geo"})
        )
        .await
    );
    f.ok(
        "events",
        "us-east-1",
        "DeleteEndpoint",
        json!({"Name":"geo"}),
    )
    .await;
    assert_eq!(
        f.call("events", "us-east-1", "PutEvents", event("deleted"))
            .await
            .0,
        400
    );
}
