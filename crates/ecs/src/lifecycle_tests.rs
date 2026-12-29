use super::*;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_core::registry::{ServiceMetadata, ServiceName, ServiceRegistry};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Default)]
struct Runtime {
    live: Mutex<std::collections::BTreeSet<String>>,
    launches: Mutex<Vec<TaskLaunch>>,
    peak_live: AtomicUsize,
    roles_enabled: bool,
    logs_enabled: bool,
    fail_start: AtomicBool,
    completion: Mutex<BTreeMap<String, TaskRuntimeStatus>>,
    stops: Mutex<BTreeMap<String, Option<i32>>>,
}
#[async_trait]
impl TaskRuntime for Runtime {
    fn supports_execution_identity(&self) -> bool {
        self.roles_enabled
    }
    fn supports_awslogs(&self) -> bool {
        self.logs_enabled
    }
    async fn preflight(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &[String],
        _: &[String],
    ) -> Result<(), String> {
        Ok(())
    }
    async fn start(&self, task: &TaskLaunch) -> Result<TaskNetworkInfo, TaskStartError> {
        let mut live = self.live.lock().unwrap();
        live.insert(task.task_id.clone());
        self.peak_live.fetch_max(live.len(), Ordering::SeqCst);
        self.launches.lock().unwrap().push(task.clone());
        if self.fail_start.load(Ordering::SeqCst) {
            return Err(TaskStartError::RuntimeStart);
        }
        Ok(TaskNetworkInfo {
            eni_id: format!("eni-{}", task.task_id),
            private_ip: std::net::Ipv4Addr::new(10, 0, 0, 10),
            subnet_id: "subnet-test".into(),
        })
    }
    async fn stop(&self, task: &str) -> Result<(), String> {
        self.live.lock().unwrap().remove(task);
        Ok(())
    }
    async fn running(&self, task: &str) -> bool {
        self.live.lock().unwrap().contains(task)
    }
    async fn status(&self, task: &str) -> TaskRuntimeStatus {
        if let Some(status) = self.completion.lock().unwrap().remove(task) {
            return status;
        }
        if self.running(task).await {
            TaskRuntimeStatus::Running
        } else {
            TaskRuntimeStatus::Stopped { exit_code: None }
        }
    }
    async fn stop_status(&self, task: &str) -> Result<Option<i32>, String> {
        self.stop(task).await?;
        Ok(self
            .stops
            .lock()
            .unwrap()
            .insert(task.into(), None)
            .flatten())
    }
}
#[derive(Default)]
struct QueryHandler {
    fail_register: AtomicBool,
    fail_remove: AtomicBool,
    registered: Mutex<bool>,
    unhealthy: AtomicBool,
    initial_health: AtomicBool,
    drain_seconds: std::sync::atomic::AtomicU64,
}
#[async_trait]
impl NativeHandler for QueryHandler {
    async fn handle(&self, req: ServiceRequest) -> Response {
        assert_eq!(req.account_id, "111111111111");
        assert_eq!(req.region, "us-east-1");
        let body = String::from_utf8(req.body.to_vec()).unwrap();
        let action = body.split('&').next().unwrap();
        if action == "Action=DescribeTargetGroupAttributes" {
            return Response::new(Body::from(format!(
                "<Key>deregistration_delay.timeout_seconds</Key><Value>{}</Value>",
                self.drain_seconds.load(Ordering::SeqCst)
            )));
        }
        let response = match action {
            "Action=DescribeTargetGroups" => {
                "<VpcId>vpc-test</VpcId><TargetType>ip</TargetType><Protocol>HTTP</Protocol><LoadBalancerArns><member>arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web/1234</member></LoadBalancerArns>"
            }
            "Action=DescribeSubnets" => "<vpcId>vpc-test</vpcId>",
            "Action=DescribeTargetGroupAttributes" => {
                "<Key>deregistration_delay.timeout_seconds</Key><Value>0</Value>"
            }
            "Action=RegisterTargets" => {
                // Model a lost successful response: side effect precedes failure.
                *self.registered.lock().unwrap() = true;
                if self.fail_register.load(Ordering::SeqCst) {
                    return Response::builder().status(503).body(Body::empty()).unwrap();
                }
                "<ok/>"
            }
            "Action=DeregisterTargets" => {
                if self.fail_remove.load(Ordering::SeqCst) {
                    return Response::builder().status(503).body(Body::empty()).unwrap();
                }
                *self.registered.lock().unwrap() = false;
                "<ok/>"
            }
            "Action=DescribeTargetHealth" => {
                match (
                    self.unhealthy.load(Ordering::SeqCst),
                    self.initial_health.load(Ordering::SeqCst),
                ) {
                    (true, _) => "<State>unhealthy</State>",
                    (false, true) => "<State>initial</State>",
                    (false, false) => "<State>healthy</State>",
                }
            }
            _ => panic!("unexpected action {action}"),
        };
        Response::new(Body::from(response))
    }
}
fn fixture() -> (EcsHandler, Arc<Runtime>, Arc<QueryHandler>) {
    let registry = ServiceRegistry::with_known_services();
    let queries = Arc::new(QueryHandler::default());
    for service in ["ec2", "elasticloadbalancing"] {
        registry.register_native(
            ServiceName::new(service),
            ServiceMetadata::new(AwsProtocol::Query, None),
            queries.clone(),
        );
    }
    let weak_registry = Arc::downgrade(&registry);
    let dispatcher = Arc::new(InternalDispatcher::new(
        registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        "us-east-1".into(),
        "111111111111".into(),
    ));
    let runtime = Arc::new(Runtime::default());
    let handler = EcsHandler::with_dispatcher(Some(runtime.clone()), dispatcher, weak_registry);
    let scope = scope();
    handler
        .create_cluster(decode(br#"{"clusterName":"web"}"#).unwrap(), &scope)
        .unwrap();
    handler.register_task_definition(decode(br#"{"family":"web","containerDefinitions":[{"name":"app","image":"example.com/app:1","portMappings":[{"containerPort":8080}]}],"requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512"}"#).unwrap(), &scope).unwrap();
    (handler, runtime, queries)
}
fn scope() -> Scope {
    Scope {
        account: "111111111111".into(),
        region: "us-east-1".into(),
    }
}
fn input() -> Value {
    json!({"cluster":"web","serviceName":"web","taskDefinition":"web","launchType":"FARGATE","desiredCount":1,"networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}},"loadBalancers":[{"targetGroupArn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/web/1234","containerName":"app","containerPort":8080}]})
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Service.html
#[tokio::test]
async fn describe_service_excludes_a_container_that_exited_before_reconciliation() {
    let (handler, runtime, _) = fixture();
    let created = handler
        .process_async(&wire_request("CreateService", input()))
        .await
        .unwrap();
    assert_eq!(created["service"]["runningCount"], 1);
    let updated = handler
        .process_async(&wire_request(
            "UpdateService",
            json!({"cluster":"web","service":"web","forceNewDeployment":true}),
        ))
        .await
        .unwrap();
    assert_eq!(updated["service"]["deployments"][0]["runningCount"], 1);
    runtime.live.lock().unwrap().clear();

    let response = handler
        .process_async(&wire_request(
            "DescribeServices",
            json!({"cluster":"web","services":["web"]}),
        ))
        .await
        .unwrap();
    let service = &response["services"][0];
    assert_eq!(service["desiredCount"], 1);
    assert_eq!(service["runningCount"], 0);
    assert_eq!(service["deployments"][0]["runningCount"], 0);
    assert_eq!(service["deployments"][0]["rolloutState"], "IN_PROGRESS");
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ContainerOverride.html
#[tokio::test]
async fn run_task_overrides_reach_runtime_without_changing_the_definition() {
    let (handler, runtime, _) = fixture();
    {
        let mut state = handler.state.lock().unwrap();
        let container = &mut state.definitions.get_mut(&(scope(), "web".into())).unwrap()[0]
            ["containerDefinitions"][0];
        container["command"] = json!(["serve"]);
        container["environment"] =
            json!([{"name":"MODE","value":"web"},{"name":"KEEP","value":"yes"}]);
    }
    let run = |token: &str| {
        json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE",
        "clientToken":token,"networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}})
    };
    let mut job = run("job");
    job["overrides"] = json!({"containerOverrides":[{"name":"app","command":["migrate"],
        "environment":[{"name":"MODE","value":"job"},{"name":"ADD","value":"one"}]}]});

    let mut invalid = job.clone();
    invalid["overrides"]["containerOverrides"][0]["name"] = "unknown".into();
    assert!(matches!(
        handler
            .process_async(&wire_request("RunTask", invalid))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let mut oversized = job.clone();
    oversized["overrides"]["containerOverrides"][0]["environment"][0]["value"] =
        "x".repeat(8192).into();
    assert!(matches!(
        handler
            .process_async(&wire_request("RunTask", oversized))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    assert!(runtime.launches.lock().unwrap().is_empty());

    let started = handler
        .process_async(&wire_request("RunTask", job.clone()))
        .await
        .unwrap();
    let replay = handler
        .process_async(&wire_request("RunTask", job.clone()))
        .await
        .unwrap();
    assert_eq!(
        replay["tasks"][0]["taskArn"],
        started["tasks"][0]["taskArn"]
    );
    assert_eq!(replay["tasks"][0]["overrides"], job["overrides"]);
    let described = handler
        .process_async(&wire_request(
            "DescribeTasks",
            json!({"cluster":"web","tasks":[started["tasks"][0]["taskArn"]]}),
        ))
        .await
        .unwrap();
    assert_eq!(described["tasks"][0]["overrides"], job["overrides"]);

    job["overrides"]["containerOverrides"][0]["command"] = json!(["seed"]);
    assert!(handler
        .process_async(&wire_request("RunTask", job))
        .await
        .is_err());
    handler
        .process_async(&wire_request("RunTask", run("web")))
        .await
        .unwrap();
    let launches = runtime.launches.lock().unwrap();
    assert_eq!(launches.len(), 2);
    assert_eq!(launches[0].command, Some(vec!["migrate".into()]));
    assert_eq!(launches[0].environment["MODE"], "job");
    assert_eq!(launches[0].environment["KEEP"], "yes");
    assert_eq!(launches[0].environment["ADD"], "one");
    assert_eq!(launches[1].command, Some(vec!["serve".into()]));
    assert_eq!(launches[1].environment["MODE"], "web");
    assert!(!launches[1].environment.contains_key("ADD"));
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Container.html
#[tokio::test]
async fn fargate_exit_codes_survive_readback_and_stop_without_reaping_twice() {
    let (handler, runtime, _) = fixture();
    let run = json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE",
        "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}});
    let start = || async {
        handler
            .process_async(&wire_request("RunTask", run.clone()))
            .await
            .unwrap()["tasks"][0]["taskArn"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let arn = start().await;
    let (_, id) = arn.rsplit_once('/').unwrap();
    runtime
        .completion
        .lock()
        .unwrap()
        .insert(id.into(), TaskRuntimeStatus::CleanupPending);
    let describe = || wire_request("DescribeTasks", json!({"cluster":"web","tasks":[arn]}));
    let pending = handler.process_async(&describe()).await.unwrap();
    assert_eq!(pending["tasks"][0]["lastStatus"], "STOPPING");
    assert!(pending["tasks"][0]["containers"][0]
        .get("exitCode")
        .is_none());

    runtime.live.lock().unwrap().remove(id);
    runtime.completion.lock().unwrap().insert(
        id.into(),
        TaskRuntimeStatus::Stopped {
            exit_code: Some(17),
        },
    );
    for _ in 0..2 {
        let response = handler.process_async(&describe()).await.unwrap();
        assert_eq!(response["tasks"][0]["lastStatus"], "STOPPED");
        assert_eq!(response["tasks"][0]["containers"][0]["exitCode"], 17);
    }
    let response = handler
        .process_async(&wire_request(
            "StopTask",
            json!({"cluster":"web","task":arn}),
        ))
        .await
        .unwrap();
    assert_eq!(response["task"]["containers"][0]["exitCode"], 17);
    assert!(runtime.stops.lock().unwrap().is_empty());

    let arn = start().await;
    let (_, id) = arn.rsplit_once('/').unwrap();
    runtime.stops.lock().unwrap().insert(id.into(), Some(137));
    let response = handler
        .process_async(&wire_request(
            "StopTask",
            json!({"cluster":"web","task":arn}),
        ))
        .await
        .unwrap();
    assert_eq!(response["task"]["containers"][0]["exitCode"], 137);
}

#[tokio::test]
async fn fargate_readback_preserves_exit_code_during_service_replacement() {
    let (handler, runtime, query) = fixture();
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    let id = runtime.live.lock().unwrap().iter().next().unwrap().clone();
    runtime.live.lock().unwrap().remove(&id);
    runtime.completion.lock().unwrap().insert(
        id.clone(),
        TaskRuntimeStatus::Stopped {
            exit_code: Some(42),
        },
    );
    let describe = || wire_request("DescribeTasks", json!({"cluster":"web","tasks":[id]}));
    let discovered = handler.process_async(&describe()).await.unwrap();
    assert_eq!(discovered["tasks"][0]["containers"][0]["exitCode"], 42);
    assert!(*query.registered.lock().unwrap());

    handler
        .reconcile_service(&(scope(), "web".into(), "web".into()))
        .await
        .unwrap();
    let response = handler.process_async(&describe()).await.unwrap();
    assert_eq!(response["tasks"][0]["containers"][0]["exitCode"], 42);
    assert!(*query.registered.lock().unwrap());
    let live = runtime.live.lock().unwrap();
    assert_eq!(live.len(), 1);
    assert!(!live.contains(&id));
    assert!(!runtime.stops.lock().unwrap().contains_key(&id));
}
#[tokio::test]
async fn failed_registration_rolls_back_even_after_remote_commit() {
    let (handler, runtime, query) = fixture();
    query.fail_register.store(true, Ordering::SeqCst);
    assert!(handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .is_err());
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
    query.fail_register.store(false, Ordering::SeqCst);
    assert!(handler.state.lock().unwrap().services.is_empty());
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    handler
        .delete_service(
            serde_json::from_value(json!({"cluster":"web","service":"web","force":true})).unwrap(),
            &scope(),
        )
        .await
        .unwrap();
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
}
#[tokio::test]
async fn invalid_association_never_launches_or_registers() {
    let (handler, runtime, query) = fixture();
    let mut body = input();
    body["loadBalancers"][0]["containerPort"] = 80.into();
    assert!(handler
        .create_service(serde_json::from_value(body).unwrap(), &scope(), None)
        .await
        .is_err());
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
    assert!(handler.state.lock().unwrap().services.is_empty());
}
#[tokio::test]
async fn lazy_worker_replaces_crashed_task_without_reads_and_stops_on_drop() {
    let (handler, runtime, query) = fixture();
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    let original = runtime.live.lock().unwrap().iter().next().unwrap().clone();
    runtime.live.lock().unwrap().clear();
    handler.start_reconciler();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !runtime.live.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!runtime.live.lock().unwrap().contains(&original));
    assert!(*query.registered.lock().unwrap());
    let state = Arc::downgrade(&handler.state);
    drop(handler);
    tokio::task::yield_now().await;
    assert!(state.upgrade().is_none());
}
#[tokio::test]
async fn failed_deregistration_preserves_task_and_service_for_retry() {
    let (handler, runtime, query) = fixture();
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    query.fail_remove.store(true, Ordering::SeqCst);
    let deletion =
        || serde_json::from_value(json!({"cluster":"web","service":"web","force":true})).unwrap();
    assert!(handler.delete_service(deletion(), &scope()).await.is_err());
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    assert_eq!(handler.state.lock().unwrap().services.len(), 1);
    query.fail_remove.store(false, Ordering::SeqCst);
    handler.delete_service(deletion(), &scope()).await.unwrap();
    assert!(runtime.live.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unhealthy_target_is_replaced_and_grace_prevents_startup_churn() {
    let (handler, runtime, query) = fixture();
    let mut body = input();
    body["healthCheckGracePeriodSeconds"] = 300.into();
    handler
        .create_service(serde_json::from_value(body).unwrap(), &scope(), None)
        .await
        .unwrap();
    let original = runtime.live.lock().unwrap().iter().next().unwrap().clone();
    query.unhealthy.store(true, Ordering::SeqCst);
    let key = (scope(), "web".into(), "web".into());
    handler.reconcile_service(&key).await.unwrap();
    assert!(runtime.live.lock().unwrap().contains(&original));
    handler
        .state
        .lock()
        .unwrap()
        .services
        .get_mut(&key)
        .unwrap()
        .health_grace_seconds = 0;
    handler.reconcile_service(&key).await.unwrap();
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    assert!(!runtime.live.lock().unwrap().contains(&original));
    assert!(handler
        .state
        .lock()
        .unwrap()
        .tasks
        .values()
        .any(|task| task.stopped_reason.as_deref() == Some("Task failed ELB health checks")));
}

async fn persistent_fixture() -> (
    EcsHandler,
    Arc<Runtime>,
    Arc<QueryHandler>,
    tempfile::TempDir,
    Arc<locallycloud_state::StateDb>,
) {
    let (mut handler, runtime, query) = fixture();
    let (directory, database) = tokio::task::spawn_blocking(|| {
        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.kiro/localcloud-tmp");
        std::fs::create_dir_all(&base).unwrap();
        let directory = tempfile::Builder::new()
            .prefix("ecs-state-")
            .tempdir_in(base)
            .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let private = directory.path().canonicalize().unwrap();
        locallycloud_state::StateDb::private_dir(&private).unwrap();
        let database =
            Arc::new(locallycloud_state::StateDb::open(private.join("state.sqlite3")).unwrap());
        (directory, database)
    })
    .await
    .unwrap();
    let store = Arc::new(
        Persistence::new(
            database.clone(),
            locallycloud_state::StateCipher::with_key(&[19; 32]),
        )
        .unwrap(),
    );
    {
        let state = handler.state.lock().unwrap();
        for ((scope, name), cluster) in &state.clusters {
            store
                .save(scope, "0cluster", name, &json!(cluster.active))
                .unwrap();
        }
        for ((scope, family), definitions) in &state.definitions {
            for definition in definitions {
                store
                    .save(
                        scope,
                        "1definition",
                        &format!("{family}:{}", definition["revision"].as_u64().unwrap()),
                        definition,
                    )
                    .unwrap();
            }
        }
    }
    handler.persistence = Some(store);
    (handler, runtime, query, directory, database)
}
// https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/ecs/service.go
#[tokio::test]
async fn terraform_create_service_defaults_replay_across_restore_and_read_back() {
    let (handler, runtime, _, _directory, _) = persistent_fixture().await;
    let request = json!({
        "cluster": "web",
        "serviceName": "web",
        "taskDefinition": "web:1",
        "launchType": "FARGATE",
        "schedulingStrategy": "REPLICA",
        "desiredCount": 0,
        "networkConfiguration": {"awsvpcConfiguration": {"subnets": ["subnet-test"]}},
        "clientToken": "terraform-request-1",
        "deploymentConfiguration": {"minimumHealthyPercent": 100, "maximumPercent": 200},
        "deploymentController": {"type": "ECS"},
        "enableECSManagedTags": false,
        "enableExecuteCommand": false,
        "capacityProviderStrategy": [],
        "tags": [],
        "vpcLatticeConfigurations": []
    });
    let mut unsupported = request.clone();
    unsupported["vpcLatticeConfigurations"] = json!([{"roleArn": "fixture"}]);
    let response = handler
        .handle(wire_request("CreateService", unsupported))
        .await;
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["__type"], "UnsupportedOperation");
    assert!(handler.state.lock().unwrap().services.is_empty());

    let created = handler
        .process_async(&wire_request("CreateService", request.clone()))
        .await
        .unwrap();
    let service_arn = &created["service"]["serviceArn"];
    assert_eq!(*service_arn, scope().service_arn("web", "web"));
    let stored = handler.persistence.as_ref().unwrap().clone();
    let restored = tokio::task::spawn_blocking(move || stored.restore().unwrap())
        .await
        .unwrap();
    *handler.state.lock().unwrap() = restored;

    assert_eq!(
        handler
            .process_async(&wire_request("CreateService", request.clone()))
            .await
            .unwrap()["service"]["serviceArn"],
        *service_arn
    );
    let mut changed = request;
    changed["desiredCount"] = 1.into();
    assert!(matches!(
        handler
            .process_async(&wire_request("CreateService", changed))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let readback = handler
        .process_async(&wire_request(
            "DescribeServices",
            json!({"cluster": "web", "services": [service_arn], "include": ["TAGS"]}),
        ))
        .await
        .unwrap();
    let service = &readback["services"][0];
    assert_eq!(service["tags"], json!([]));
    assert_eq!(
        service["networkConfiguration"]["awsvpcConfiguration"]["subnets"],
        json!(["subnet-test"])
    );
    assert_eq!(service["deploymentConfiguration"]["maximumPercent"], 200);
    assert_eq!(service["desiredCount"], 0);
    assert!(runtime.launches.lock().unwrap().is_empty());
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentConfiguration.html
#[tokio::test]
async fn fargate_rolling_deployment_respects_a_no_surge_budget() {
    let (handler, runtime, _, _directory, _) = persistent_fixture().await;
    let mut create = input();
    create["clientToken"] = "rolling-service".into();
    create["deploymentConfiguration"] = json!({"maximumPercent":100});
    let request = |operation, input| wire_request(operation, input);
    let created = handler
        .process_async(&request("CreateService", create.clone()))
        .await
        .unwrap();
    assert_eq!(
        created["service"]["deploymentConfiguration"],
        json!({"minimumHealthyPercent":100,"maximumPercent":100})
    );
    let key = (scope(), "web".to_owned(), "web".to_owned());
    let original = handler.state.lock().unwrap().services[&key].tasks[0].clone();
    let rolling = handler
        .process_async(&request(
            "UpdateService",
            json!({"cluster":"web","service":"web","forceNewDeployment":true}),
        ))
        .await
        .unwrap();
    assert_eq!(
        rolling["service"]["deployments"][0]["rolloutState"],
        "IN_PROGRESS"
    );
    assert!(rolling["service"]["events"][0]["message"]
        .as_str()
        .unwrap()
        .contains("neither launching nor stopping"));
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);
    assert!(runtime.running(original.rsplit('/').next().unwrap()).await);

    let updated = handler.process_async(&request("UpdateService", json!({"cluster":"web","service":"web","deploymentConfiguration":{"minimumHealthyPercent":0},"healthCheckGracePeriodSeconds":600}))).await.unwrap();
    assert_eq!(
        updated["service"]["deployments"][0]["id"],
        rolling["service"]["deployments"][0]["id"]
    );
    assert_eq!(
        updated["service"]["deploymentConfiguration"],
        json!({"minimumHealthyPercent":0,"maximumPercent":100})
    );
    assert_eq!(updated["service"]["healthCheckGracePeriodSeconds"], 600);
    assert!(!runtime.running(original.rsplit('/').next().unwrap()).await);
    assert_eq!(runtime.launches.lock().unwrap().len(), 2);
    assert_eq!(runtime.peak_live.load(Ordering::SeqCst), 1);
    assert_eq!(handler.state.lock().unwrap().services[&key].tasks.len(), 1);
    let stored = handler.persistence.as_ref().unwrap().restore().unwrap();
    assert_eq!(
        stored.services[&key].rolling_deployment,
        RollingDeployment {
            minimum_healthy_percent: 0,
            maximum_percent: 100
        }
    );
    assert_eq!(stored.services[&key].health_grace_seconds, 600);
    let replay = handler
        .process_async(&request("CreateService", create.clone()))
        .await
        .unwrap();
    assert_eq!(
        replay["service"]["serviceArn"],
        created["service"]["serviceArn"]
    );
    create["deploymentConfiguration"]["maximumPercent"] = 200.into();
    assert!(matches!(
        handler
            .process_async(&request("CreateService", create))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeleteCluster.html
#[tokio::test]
async fn delete_cluster_reports_services_and_tasks_with_distinct_aws_errors() {
    let (handler, _, _) = fixture();
    let mut service = input();
    service["desiredCount"] = 0.into();
    handler
        .process_async(&wire_request("CreateService", service))
        .await
        .unwrap();
    let task = handler
        .process_async(&wire_request(
            "RunTask",
            json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE",
                "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
        ))
        .await
        .unwrap();
    for (code, action, request) in [
        (
            "ClusterContainsServicesException",
            "DeleteService",
            json!({"cluster":"web","service":"web"}),
        ),
        (
            "ClusterContainsTasksException",
            "StopTask",
            json!({"cluster":"web","task":task["tasks"][0]["taskArn"]}),
        ),
    ] {
        let response = handler
            .handle(wire_request("DeleteCluster", json!({"cluster":"web"})))
            .await;
        assert_eq!(response.status(), http::StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap()["__type"],
            code
        );
        handler
            .process_async(&wire_request(action, request))
            .await
            .unwrap();
    }
    let deleted = handler
        .process_async(&wire_request("DeleteCluster", json!({"cluster":"web"})))
        .await
        .unwrap();
    assert_eq!(deleted["cluster"]["status"], "INACTIVE");
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeleteService.html
#[tokio::test]
async fn deleted_service_is_inactive_after_restore_and_can_be_recreated() {
    let (handler, runtime, _, _directory, _) = persistent_fixture().await;
    let mut create = input();
    create["desiredCount"] = 0.into();
    let created = handler
        .process_async(&wire_request("CreateService", create.clone()))
        .await
        .unwrap();
    let arn = &created["service"]["serviceArn"];
    let deleted = handler
        .process_async(&wire_request(
            "DeleteService",
            json!({"cluster":"web","service":arn}),
        ))
        .await
        .unwrap();
    assert_eq!(deleted["service"]["status"], "INACTIVE");
    let stored = handler.persistence.as_ref().unwrap().clone();
    let restored = tokio::task::spawn_blocking(move || stored.restore().unwrap())
        .await
        .unwrap();
    assert!(restored.services.is_empty());
    *handler.state.lock().unwrap() = restored;
    let described = handler
        .process_async(&wire_request(
            "DescribeServices",
            json!({"cluster":"web","services":[arn,"unknown"]}),
        ))
        .await
        .unwrap();
    assert_eq!(described["services"][0]["status"], "INACTIVE");
    assert_eq!(described["services"][0]["serviceArn"], *arn);
    assert_eq!(described["services"][0]["runningCount"], 0);
    assert_eq!(
        described["failures"],
        json!([{"arn":"unknown","reason":"MISSING"}])
    );
    let listed = handler
        .process_async(&wire_request("ListServices", json!({"cluster":"web"})))
        .await
        .unwrap();
    assert_eq!(listed["serviceArns"], json!([]));
    handler
        .process_async(&wire_request("DeleteCluster", json!({"cluster":"web"})))
        .await
        .unwrap();
    handler
        .process_async(&wire_request("CreateCluster", json!({"clusterName":"web"})))
        .await
        .unwrap();
    let recreated = handler
        .process_async(&wire_request("CreateService", create))
        .await
        .unwrap();
    assert_eq!(recreated["service"]["status"], "ACTIVE");
    assert_eq!(recreated["service"]["serviceArn"], *arn);
    assert!(handler.state.lock().unwrap().inactive_services.is_empty());
    assert!(runtime.launches.lock().unwrap().is_empty());
}

#[tokio::test]
async fn persistent_service_restores_configuration_without_live_process_evidence() {
    let (handler, runtime, _, _directory, database) = persistent_fixture().await;
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    let token_input: RunTask = serde_json::from_value(json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","clientToken":"once","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}})).unwrap();
    handler.run_task(token_input, &scope(), None).await.unwrap();
    let database_read = database.clone();
    let state = tokio::task::spawn_blocking(move || {
        Persistence::new(
            database_read,
            locallycloud_state::StateCipher::with_key(&[19; 32]),
        )
        .unwrap()
        .restore()
        .unwrap()
    })
    .await
    .unwrap();
    let service = state
        .services
        .get(&(scope(), "web".into(), "web".into()))
        .unwrap();
    assert_eq!(service.desired, 1);
    assert!(service.tasks.is_empty());
    assert_eq!(service.load_balancers.len(), 1);
    assert_eq!(state.tasks.len(), 1);
    let interrupted = state.tasks.values().next().unwrap();
    assert_eq!(interrupted.status, "STOPPED");
    assert!(interrupted.network.is_none());
    assert!(interrupted
        .stopped_reason
        .as_deref()
        .unwrap()
        .contains("outcome is unknown"));
    assert!(Persistence::new(
        database.clone(),
        locallycloud_state::StateCipher::with_key(&[20; 32])
    )
    .unwrap()
    .restore()
    .is_err());
    handler
        .delete_service(
            serde_json::from_value(json!({"cluster":"web","service":"web","force":true})).unwrap(),
            &scope(),
        )
        .await
        .unwrap();
    let state = Persistence::new(
        database,
        locallycloud_state::StateCipher::with_key(&[19; 32]),
    )
    .unwrap()
    .restore()
    .unwrap();
    assert!(state.services.is_empty());
    assert_eq!(runtime.live.lock().unwrap().len(), 1); // Standalone task is not owned by the deleted service.
}
#[tokio::test]
async fn failed_state_write_never_publishes_or_launches_service() {
    let (handler, runtime, query, _directory, database) = persistent_fixture().await;
    database.connection().unwrap().execute_batch("CREATE TRIGGER reject_ecs_service BEFORE INSERT ON ecs_control WHEN NEW.kind='2service' BEGIN SELECT RAISE(FAIL,'injected state failure'); END;").unwrap();
    assert!(handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .is_err());
    assert!(handler.state.lock().unwrap().services.is_empty());
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
}

#[tokio::test]
async fn service_delete_drains_without_blocking_or_losing_cleanup_ownership() {
    let (handler, runtime, query) = fixture();
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    query.drain_seconds.store(1, Ordering::SeqCst);
    let scaled = handler
        .process_async(&wire_request(
            "UpdateService",
            json!({"cluster":"web","service":"web","desiredCount":0}),
        ))
        .await
        .unwrap();
    assert_eq!(scaled["service"]["desiredCount"], 0);
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    let deleted = handler
        .process_async(&wire_request(
            "DeleteService",
            json!({"cluster":"web","service":"web"}),
        ))
        .await
        .unwrap();
    assert_eq!(deleted["service"]["status"], "DRAINING");
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    assert!(!*query.registered.lock().unwrap());
    assert_eq!(handler.state.lock().unwrap().services.len(), 1);
    handler.start_reconciler();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if handler.state.lock().unwrap().services.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(runtime.live.lock().unwrap().is_empty());
    let observed = handler
        .process_async(&wire_request(
            "DescribeServices",
            json!({"cluster":"web","services":["web"]}),
        ))
        .await
        .unwrap();
    assert_eq!(observed["services"][0]["status"], "INACTIVE");
}

#[tokio::test]
async fn delete_service_requires_zero_desired_count_even_when_no_tasks_are_running() {
    let (handler, runtime, _, _directory, _) = persistent_fixture().await;
    handler
        .process_async(&wire_request("CreateService", input()))
        .await
        .unwrap();
    let store = handler.persistence.as_ref().unwrap().clone();
    let restored = tokio::task::spawn_blocking(move || store.restore().unwrap())
        .await
        .unwrap();
    runtime.live.lock().unwrap().clear();
    *handler.state.lock().unwrap() = restored;
    assert!(matches!(
        handler
            .process_async(&wire_request(
                "DeleteService",
                json!({"cluster":"web","service":"web"})
            ))
            .await,
        Err(EcsError::Client(_))
    ));
    let deleted = handler
        .process_async(&wire_request(
            "DeleteService",
            json!({"cluster":"web","service":"web","force":true}),
        ))
        .await
        .unwrap();
    assert_eq!(deleted["service"]["status"], "INACTIVE");
}

#[tokio::test]
async fn provisioning_intent_never_relaunches_after_publish_and_cleanup_state_failures() {
    let (mut handler, runtime, query, _directory, database) = persistent_fixture().await;
    database.connection().unwrap().execute_batch("CREATE TRIGGER reject_ecs_publish BEFORE UPDATE ON ecs_control WHEN NEW.kind='2service' BEGIN SELECT RAISE(FAIL,'injected publish failure'); END; CREATE TRIGGER reject_ecs_cleanup BEFORE DELETE ON ecs_control WHEN OLD.kind='2service' BEGIN SELECT RAISE(FAIL,'injected cleanup failure'); END;").unwrap();
    assert!(handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .is_err());
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
    let store = handler.persistence.as_ref().unwrap();
    let restored = store.restore().unwrap();
    let service = restored
        .services
        .get(&(scope(), "web".into(), "web".into()))
        .unwrap();
    assert_eq!(service.status, "DRAINING");
    assert_eq!(service.desired, 0);
    assert!(service.tasks.is_empty());
    let payload: Vec<u8> = database
        .connection()
        .unwrap()
        .query_row(
            "SELECT payload FROM ecs_control WHERE kind='2service'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let clear = locallycloud_state::StateCipher::with_key(&[19; 32])
        .open(
            &["ecs", "111111111111", "us-east-1", "2service", "web/web"],
            &payload,
        )
        .unwrap();
    let durable: Value = serde_json::from_slice(&clear).unwrap();
    assert_eq!(durable["status"], "PROVISIONING");
    handler.state = Arc::new(Mutex::new(restored));
    handler.start_reconciler();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(runtime.live.lock().unwrap().is_empty());
    assert_eq!(handler.state.lock().unwrap().services.len(), 1);
    database
        .connection()
        .unwrap()
        .execute_batch("DROP TRIGGER reject_ecs_publish; DROP TRIGGER reject_ecs_cleanup;")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if handler.state.lock().unwrap().services.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(handler
        .persistence
        .as_ref()
        .unwrap()
        .restore()
        .unwrap()
        .services
        .is_empty());
}

#[derive(Default)]
struct RolePolicy {
    deny_register: AtomicBool,
    deny_deregister: AtomicBool,
    calls: Mutex<Vec<String>>,
    deny_assignment: AtomicBool,
    deny_image: AtomicBool,
    deny_operator: AtomicBool,
    deny_parameter_trust: AtomicBool,
    operator_calls: Mutex<Vec<locallycloud_core::integration::authorization::AuthorizationRequest>>,
    assignments: Mutex<Vec<String>>,
}
impl locallycloud_core::integration::authorization::AuthorizationEvaluator for RolePolicy {
    fn strict_sigv4_required(&self) -> bool {
        true
    }
    fn authorize(
        &self,
        request: locallycloud_core::integration::authorization::AuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        self.operator_calls.lock().unwrap().push(request);
        if self.deny_operator.load(Ordering::SeqCst) {
            return Err(locallycloud_core::integration::authorization::AuthorizationError::Denied);
        }
        Ok(())
    }
    fn authorize_service_role_assignment(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        assert_eq!(request.service_principal, "ecs-tasks.amazonaws.com");
        assert!(request
            .role_arn
            .starts_with("arn:aws:iam::111111111111:role/"));
        self.assignments.lock().unwrap().push(request.role_arn);
        if self.deny_assignment.load(Ordering::SeqCst) {
            return Err(locallycloud_core::integration::authorization::AuthorizationError::Denied);
        }
        Ok(())
    }
    fn authorize_service_role_trust(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        assert_eq!(request.service_principal, "ecs-tasks.amazonaws.com");
        assert_eq!(request.role_arn, "arn:aws:iam::111111111111:role/execution");
        match request.action.as_str() {
            "sts:AssumeRole" => assert_eq!(request.resource, request.role_arn),
            "ssm:GetParameters" if self.deny_parameter_trust.load(Ordering::SeqCst) => {
                return Err(
                    locallycloud_core::integration::authorization::AuthorizationError::Denied,
                );
            }
            "ssm:GetParameters" | "secretsmanager:GetSecretValue" => {}
            operation => panic!("unexpected execution role action {operation}"),
        }
        Ok(())
    }
    fn authorize_service_role_execution(
        &self,
        request: ServiceRoleAuthorizationRequest,
    ) -> Result<(), locallycloud_core::integration::authorization::AuthorizationError> {
        if request.action.starts_with("ecr:") {
            assert_eq!(request.role_arn, "arn:aws:iam::111111111111:role/execution");
            assert_eq!(request.service_principal, "ecs-tasks.amazonaws.com");
            assert_eq!(
                request.resource,
                if request.action == "ecr:GetAuthorizationToken" {
                    "*"
                } else {
                    "arn:aws:ecr:us-east-1:111111111111:repository/web"
                }
            );
            self.calls.lock().unwrap().push(request.action);
            return if self.deny_image.load(Ordering::SeqCst) {
                Err(locallycloud_core::integration::authorization::AuthorizationError::Denied)
            } else {
                Ok(())
            };
        }
        assert_eq!(request.role_arn,"arn:aws:iam::111111111111:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS");
        assert_eq!(request.service_principal, "ecs.amazonaws.com");
        if request
            .action
            .split(':')
            .nth(1)
            .is_some_and(|operation| operation.starts_with("Describe"))
        {
            assert_eq!(request.resource, "*");
        }
        self.calls.lock().unwrap().push(request.action.clone());
        if (request.action == "elasticloadbalancing:RegisterTargets"
            && self.deny_register.load(Ordering::SeqCst))
            || (request.action == "elasticloadbalancing:DeregisterTargets"
                && self.deny_deregister.load(Ordering::SeqCst))
        {
            return Err(locallycloud_core::integration::authorization::AuthorizationError::Denied);
        }
        Ok(())
    }
}
#[tokio::test]
async fn strict_service_role_revocation_preserves_cleanup_and_never_uses_task_role() {
    let (mut handler, _, query) = fixture();
    let runtime = enable_execution(&mut handler);
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query.clone(),
            policy.clone(),
        );
    policy.deny_register.store(true, Ordering::SeqCst);
    assert!(handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .is_err());
    assert!(runtime.live.lock().unwrap().is_empty());
    assert!(!*query.registered.lock().unwrap());
    policy.deny_register.store(false, Ordering::SeqCst);
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    policy.deny_deregister.store(true, Ordering::SeqCst);
    let deletion =
        || serde_json::from_value(json!({"cluster":"web","service":"web","force":true})).unwrap();
    assert!(handler.delete_service(deletion(), &scope()).await.is_err());
    assert_eq!(runtime.live.lock().unwrap().len(), 1);
    assert_eq!(handler.state.lock().unwrap().services.len(), 1);
    policy.deny_deregister.store(false, Ordering::SeqCst);
    handler.delete_service(deletion(), &scope()).await.unwrap();
    assert!(runtime.live.lock().unwrap().is_empty());
    let calls = policy.calls.lock().unwrap();
    assert!(calls.iter().any(|action| action == "ec2:DescribeSubnets"));
    assert!(calls
        .iter()
        .any(|action| action == "elasticloadbalancing:RegisterTargets"));
    assert!(calls
        .iter()
        .any(|action| action == "elasticloadbalancing:DeregisterTargets"));
}

fn wire_request(operation: &str, body: Value) -> ServiceRequest {
    let mut headers = HeaderMap::new();
    headers.insert("content-type", CONTENT_TYPE.parse().unwrap());
    headers.insert(
        "x-amz-target",
        format!("{TARGET_PREFIX}.{operation}").parse().unwrap(),
    );
    headers.insert(
        "authorization",
        "AWS4-HMAC-SHA256 Credential=operator/19700101/us-east-1/ecs/aws4_request"
            .parse()
            .unwrap(),
    );
    ServiceRequest {
        method: Method::POST,
        uri: "/".parse().unwrap(),
        headers,
        body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
        account_id: "111111111111".into(),
        region: "us-east-1".into(),
        request_id: "roles-test".into(),
    }
}
#[tokio::test]
async fn roles_and_logs_require_runtime_capabilities_passrole_and_scoped_metadata() {
    let (mut handler, _, query) = fixture();
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query,
            policy.clone(),
        );
    let definition = json!({"family":"web","containerDefinitions":[{"name":"app","image":"111111111111.dkr.ecr.us-east-1.amazonaws.com/web:1","portMappings":[{"containerPort":8080}],"logConfiguration":{"logDriver":"awslogs","options":{"awslogs-group":"/ecs/web","awslogs-region":"us-east-1","awslogs-stream-prefix":"web"}}}],"requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512","taskRoleArn":"arn:aws:iam::111111111111:role/task","executionRoleArn":"arn:aws:iam::111111111111:role/execution"});
    assert!(handler
        .process(&wire_request("RegisterTaskDefinition", definition.clone()))
        .is_ok());
    let runtime = Arc::new(Runtime {
        roles_enabled: true,
        logs_enabled: true,
        ..Runtime::default()
    });
    handler.runtime = Some(runtime.clone());
    policy.deny_assignment.store(true, Ordering::SeqCst);
    assert!(handler
        .process(&wire_request("RegisterTaskDefinition", definition.clone()))
        .is_err());
    assert_eq!(
        handler
            .state
            .lock()
            .unwrap()
            .definitions
            .values()
            .next()
            .unwrap()
            .len(),
        2
    );
    policy.deny_assignment.store(false, Ordering::SeqCst);
    handler
        .process(&wire_request("RegisterTaskDefinition", definition.clone()))
        .unwrap();
    let mut wrong_region = definition;
    wrong_region["containerDefinitions"][0]["logConfiguration"]["options"]["awslogs-region"] =
        "eu-west-1".into();
    assert!(handler
        .process(&wire_request("RegisterTaskDefinition", wrong_region))
        .is_err());
    let run = json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}});
    policy.deny_assignment.store(true, Ordering::SeqCst);
    assert!(handler
        .process_async(&wire_request("RunTask", run.clone()))
        .await
        .is_err());
    assert!(runtime.live.lock().unwrap().is_empty());
    policy.deny_assignment.store(false, Ordering::SeqCst);
    handler
        .process_async(&wire_request("RunTask", run))
        .await
        .unwrap();
    let launches = runtime.launches.lock().unwrap();
    assert_eq!(launches.len(), 1);
    assert_eq!(
        launches[0].task_role_arn.as_deref(),
        Some("arn:aws:iam::111111111111:role/task")
    );
    assert_eq!(
        launches[0].execution_role_arn.as_deref(),
        Some("arn:aws:iam::111111111111:role/execution")
    );
    assert_eq!(
        launches[0].log_configuration.as_ref().unwrap().options["awslogs-group"],
        "/ecs/web"
    );
}

#[test]
fn public_image_execution_checks_role_trust_without_requesting_ecr_permissions() {
    let (handler, _, query) = fixture();
    let policy = Arc::new(RolePolicy::default());
    policy.deny_image.store(true, Ordering::SeqCst);
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query,
            policy,
        );
    let scope = scope();
    let role = Some("arn:aws:iam::111111111111:role/execution");
    let public = "docker.io/library/alpine:3.22";
    assert!(handler
        .authorize_image_execution(&scope, role, public)
        .is_ok());
    assert!(handler
        .authorize_image_execution(&scope, None, public)
        .is_ok());
    let local = "111111111111.dkr.ecr.us-east-1.amazonaws.com/web:1";
    assert!(matches!(
        handler.authorize_image_execution(&scope, role, local),
        Err(EcsError::AccessDenied)
    ));
}

#[tokio::test]
async fn deregistered_revision_keeps_existing_service_scaling_but_rejects_new_admission() {
    let (handler, runtime, _) = fixture();
    handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap();
    let result = handler
        .process(&wire_request(
            "DeregisterTaskDefinition",
            json!({"taskDefinition":"web:1"}),
        ))
        .unwrap();
    assert_eq!(result["taskDefinition"]["status"], "INACTIVE");
    assert!(handler
        .process(&wire_request(
            "DeregisterTaskDefinition",
            json!({"taskDefinition":"web"})
        ))
        .is_err());
    assert_eq!(
        handler
            .process(&wire_request(
                "DescribeTaskDefinition",
                json!({"taskDefinition":"web:1"})
            ))
            .unwrap()["taskDefinition"]["status"],
        "INACTIVE"
    );
    let run = json!({"cluster":"web","taskDefinition":"web:1","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}});
    assert!(handler
        .process_async(&wire_request("RunTask", run))
        .await
        .is_err());
    let mut new_service = input();
    new_service["serviceName"] = "other".into();
    new_service["taskDefinition"] = "web:1".into();
    assert!(handler
        .create_service(serde_json::from_value(new_service).unwrap(), &scope(), None)
        .await
        .is_err());
    handler
        .process_async(&wire_request(
            "UpdateService",
            json!({"cluster":"web","service":"web","desiredCount":2}),
        ))
        .await
        .unwrap();
    assert_eq!(runtime.live.lock().unwrap().len(), 2);
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
#[tokio::test]
async fn service_task_revision_rolls_out_after_role_and_port_validation() {
    let (mut handler, _, query, _directory, _) = persistent_fixture().await;
    let runtime = enable_execution(&mut handler);
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query.clone(),
            policy.clone(),
        );
    handler
        .process_async(&wire_request("CreateService", input()))
        .await
        .unwrap();
    let key = (scope(), "web".to_owned(), "web".to_owned());
    let initial = handler.state.lock().unwrap().services[&key].tasks[0].clone();
    let register = |port| {
        wire_request(
            "RegisterTaskDefinition",
            json!({
                "family":"web","networkMode":"awsvpc","requiresCompatibilities":["FARGATE"],
                "cpu":"256","memory":"512", "executionRoleArn":"arn:aws:iam::111111111111:role/execution",
                "containerDefinitions":[{"name":"app","image":"111111111111.dkr.ecr.us-east-1.amazonaws.com/web:2","portMappings":[{"containerPort":port}]}]
            }),
        )
    };
    handler.process_async(&register(8081)).await.unwrap();
    let update = |definition| {
        wire_request(
            "UpdateService",
            json!({"cluster":"web","service":"web","taskDefinition":definition}),
        )
    };
    assert!(matches!(
        handler.process_async(&update("web:2")).await,
        Err(EcsError::InvalidParameter(_))
    ));
    handler.process_async(&register(8080)).await.unwrap();
    policy.deny_assignment.store(true, Ordering::SeqCst);
    assert!(matches!(
        handler.process_async(&update("web")).await,
        Err(EcsError::AccessDenied)
    ));
    assert_eq!(
        handler
            .persistence
            .as_ref()
            .unwrap()
            .restore()
            .unwrap()
            .services[&key]
            .definition,
        scope().task_arn("web", 1)
    );
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);
    policy.deny_assignment.store(false, Ordering::SeqCst);
    query.initial_health.store(true, Ordering::SeqCst);
    let result = handler.process_async(&update("web")).await.unwrap();
    let revision = scope().task_arn("web", 3);
    assert_eq!(result["service"]["taskDefinition"], revision);
    assert_eq!(
        result["service"]["deployments"][0]["rolloutState"],
        "IN_PROGRESS"
    );
    assert_eq!(
        policy
            .operator_calls
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .context["ecs:task-definition"],
        vec![revision.clone()]
    );
    assert!(runtime.running(initial.rsplit('/').next().unwrap()).await);
    query.initial_health.store(false, Ordering::SeqCst);
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
    }
    let replay = handler.process_async(&update("web:3")).await.unwrap();
    assert_eq!(
        replay["service"]["deployments"][0]["id"],
        result["service"]["deployments"][0]["id"]
    );
    assert_eq!(
        replay["service"]["deployments"][0]["rolloutState"],
        "COMPLETED"
    );
    assert!(!runtime.running(initial.rsplit('/').next().unwrap()).await);
}

fn enable_execution(handler: &mut EcsHandler) -> Arc<Runtime> {
    let runtime = Arc::new(Runtime {
        roles_enabled: true,
        ..Runtime::default()
    });
    handler.runtime = Some(runtime.clone());
    let mut state = handler.state.lock().unwrap();
    let definition = state
        .definitions
        .values_mut()
        .next()
        .unwrap()
        .first_mut()
        .unwrap();
    definition["executionRoleArn"] = "arn:aws:iam::111111111111:role/execution".into();
    definition["containerDefinitions"][0]["image"] =
        "111111111111.dkr.ecr.us-east-1.amazonaws.com/web:1".into();
    runtime
}
#[tokio::test]
async fn container_secrets_use_the_execution_role_and_stay_out_of_task_readback() {
    const SECRET_ARN: &str = "arn:aws:secretsmanager:us-east-1:111111111111:secret:db-AaBbCc";
    const PARAMETER_ARN: &str = "arn:aws:ssm:us-east-1:111111111111:parameter/app/flag";
    const VALUE: &str = "ecs-synthetic-sensitive-value";

    #[derive(Clone, Copy, Default)]
    enum ParameterRead {
        TrustDenied,
        Denied,
        Missing,
        #[default]
        Found,
    }

    #[derive(Default)]
    struct SecretService(Mutex<ParameterRead>);

    #[async_trait]
    impl NativeHandler for SecretService {
        async fn handle(&self, request: ServiceRequest) -> Response {
            assert_eq!(request.account_id, "111111111111");
            assert_eq!(request.region, "us-east-1");
            let identity = locallycloud_core::integration::identity::trusted_role(&request);
            assert!(matches!(
                identity, Some(CallerIdentity::AssumedRole { role_arn, .. })
                    if role_arn == "arn:aws:iam::111111111111:role/execution"
            ));
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            let target = request
                .headers
                .get("x-amz-target")
                .unwrap()
                .to_str()
                .unwrap();
            let output = match target {
                "secretsmanager.GetSecretValue" => {
                    assert_eq!(
                        body,
                        json!({"SecretId":SECRET_ARN, "VersionStage":"AWSPREVIOUS"})
                    );
                    json!({"SecretString":json!({"password":VALUE}).to_string()})
                }
                "AmazonSSM.GetParameters" => {
                    // https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html#secrets-manager-or-systems-manager-permissions
                    assert_eq!(
                        body,
                        json!({"Names":[PARAMETER_ARN], "WithDecryption":true})
                    );
                    match *self.0.lock().unwrap() {
                        ParameterRead::TrustDenied => {
                            panic!("SSM was called after execution role trust was denied");
                        }
                        ParameterRead::Denied => {
                            return Response::builder()
                                .status(403)
                                .body(Body::from(VALUE))
                                .unwrap();
                        }
                        ParameterRead::Missing => {
                            json!({"Parameters":[], "InvalidParameters":[PARAMETER_ARN]})
                        }
                        ParameterRead::Found => {
                            json!({"Parameters":[{"Value":"enabled"}], "InvalidParameters":[]})
                        }
                    }
                }
                _ => panic!("unexpected secret read"),
            };
            Response::new(Body::from(output.to_string()))
        }
    }

    let (mut handler, _, queries, _directory, database) = persistent_fixture().await;
    let runtime = enable_execution(&mut handler);
    let registry = handler.registry.upgrade().unwrap();
    InternalDispatcher::ensure_standalone(&registry);
    let policy = Arc::new(RolePolicy::default());
    registry.register_native_with_authorization_evaluator(
        ServiceName::new("iam"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        queries,
        policy.clone(),
    );
    let secrets = Arc::new(SecretService::default());
    registry.register_native(
        ServiceName::new("secretsmanager"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("secretsmanager")),
        secrets.clone(),
    );
    registry.register_native(
        ServiceName::new("ssm"),
        ServiceMetadata::new(AwsProtocol::Json11, Some("AmazonSSM")),
        secrets.clone(),
    );

    let definition = json!({
        "family":"web","requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512",
        "taskRoleArn":"arn:aws:iam::111111111111:role/task",
        "executionRoleArn":"arn:aws:iam::111111111111:role/execution",
        "containerDefinitions":[{"name":"app","image":"111111111111.dkr.ecr.us-east-1.amazonaws.com/web:1",
            "secrets":[{"name":"DB_PASSWORD","valueFrom":format!("{SECRET_ARN}:password:AWSPREVIOUS:")},
                       {"name":"FLAG","valueFrom":PARAMETER_ARN}]}]
    });
    let mut foreign = definition.clone();
    foreign["containerDefinitions"][0]["secrets"][0]["valueFrom"] =
        SECRET_ARN.replace("111111111111", "222222222222").into();
    assert!(handler
        .register_task_definition(serde_json::from_value(foreign).unwrap(), &scope())
        .is_err());

    let registered = handler
        .register_task_definition(serde_json::from_value(definition).unwrap(), &scope())
        .unwrap();
    assert!(!registered.to_string().contains(VALUE));
    let request = || {
        serde_json::from_value(
            json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE",
        "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
        )
        .unwrap()
    };

    for (outcome, token, expected) in [
        (
            ParameterRead::TrustDenied,
            "trust-denied",
            "Execution role trust denied",
        ),
        (ParameterRead::Denied, "access-denied", "Access denied"),
        (ParameterRead::Missing, "missing", "Parameter not found"),
    ] {
        policy.deny_parameter_trust.store(
            matches!(outcome, ParameterRead::TrustDenied),
            Ordering::SeqCst,
        );
        *secrets.0.lock().unwrap() = outcome;
        let with_token = || {
            let mut input: RunTask = request();
            input.client_token = Some(token.to_owned());
            input
        };
        let response = handler
            .run_task(with_token(), &scope(), None)
            .await
            .unwrap();
        assert_eq!(response["failures"], json!([]));
        let [accepted] = response["tasks"].as_array().unwrap().as_slice() else {
            panic!("expected exactly one accepted task");
        };
        assert_eq!(accepted["lastStatus"], "PENDING");
        assert_eq!(accepted["desiredStatus"], "RUNNING");
        assert!(accepted.get("stoppedReason").is_none());
        let described = handler
            .describe_tasks(
                serde_json::from_value(json!({
                    "cluster":"web", "tasks":[accepted["taskArn"]],
                }))
                .unwrap(),
                &scope(),
            )
            .await
            .unwrap();
        let task = &described["tasks"][0];
        assert_eq!(task["taskArn"], accepted["taskArn"]);
        assert_eq!(task["lastStatus"], "STOPPED");
        assert_eq!(task["stopCode"], "TaskFailedToStart");
        let message = task["stoppedReason"].as_str().unwrap();
        // https://docs.aws.amazon.com/AmazonECS/latest/developerguide/stopped-tasks-error-messages-updates.html
        assert!(message.starts_with("ResourceInitializationError:"));
        assert!(message.contains("ssm:GetParameters"));
        assert!(message.contains(PARAMETER_ARN));
        assert!(message.contains(expected));
        assert!(!message.contains(VALUE));
        let replayed = handler
            .run_task(with_token(), &scope(), None)
            .await
            .unwrap();
        assert_eq!(&replayed["tasks"][0], task);
        assert!(runtime.launches.lock().unwrap().is_empty());
    }

    let restored = Persistence::new(
        database,
        locallycloud_state::StateCipher::with_key(&[19; 32]),
    )
    .unwrap()
    .restore()
    .unwrap();
    let (_, arn) = &restored.task_tokens[&(scope(), "missing".to_owned())];
    let snapshot = &restored.tasks[&(scope(), arn.clone())];
    assert_eq!(snapshot.status, "STOPPED");
    assert!(matches!(
        snapshot.stop_code,
        Some(TaskStopCode::TaskFailedToStart)
    ));
    assert!(snapshot
        .stopped_reason
        .as_deref()
        .unwrap()
        .contains("Parameter not found"));

    for _ in 0..=MAX_STOPPED_SERVICE_TASKS {
        let mut managed: RunTask = request();
        managed.service_name = Some("web-service".into());
        let failure = handler.run_task(managed, &scope(), None).await.unwrap();
        assert_eq!(failure["tasks"], json!([]));
        assert_eq!(failure["failures"][0]["reason"], "RESOURCE:INIT_ERROR");
        assert!(failure["failures"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("Parameter not found"));
        assert!(!failure.to_string().contains(VALUE));
    }
    assert_eq!(
        handler
            .state
            .lock()
            .unwrap()
            .tasks
            .values()
            .filter(|task| task.service_name.as_deref() == Some("web-service"))
            .count(),
        MAX_STOPPED_SERVICE_TASKS
    );
    assert!(runtime.launches.lock().unwrap().is_empty());

    *secrets.0.lock().unwrap() = ParameterRead::Found;
    let launched = handler.run_task(request(), &scope(), None).await.unwrap();
    assert!(!launched.to_string().contains(VALUE));
    let launches = runtime.launches.lock().unwrap();
    assert_eq!(launches[0].environment["DB_PASSWORD"], VALUE);
    assert_eq!(launches[0].environment["FLAG"], "enabled");
    assert_eq!(
        launches[0].task_role_arn.as_deref(),
        Some("arn:aws:iam::111111111111:role/task")
    );
}

#[tokio::test]
async fn ecr_execution_permissions_are_checked_before_launch_and_revocation_is_effective() {
    let (mut handler, _, query) = fixture();
    let runtime = enable_execution(&mut handler);
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query,
            policy.clone(),
        );
    let run = || {
        serde_json::from_value(json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}})).unwrap()
    };
    policy.deny_image.store(true, Ordering::SeqCst);
    assert!(handler.run_task(run(), &scope(), None).await.is_err());
    assert!(runtime.launches.lock().unwrap().is_empty());
    assert!(handler.state.lock().unwrap().tasks.is_empty());
    policy.deny_image.store(false, Ordering::SeqCst);
    handler.run_task(run(), &scope(), None).await.unwrap();
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);
    policy.deny_image.store(true, Ordering::SeqCst);
    assert!(handler.run_task(run(), &scope(), None).await.is_err());
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);
    handler
        .state
        .lock()
        .unwrap()
        .definitions
        .values_mut()
        .next()
        .unwrap()[0]["executionRoleArn"] = Value::Null;
    policy.deny_image.store(false, Ordering::SeqCst);
    assert!(handler.run_task(run(), &scope(), None).await.is_err());
    let calls = policy.calls.lock().unwrap();
    for action in [
        "ecr:GetAuthorizationToken",
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
    ] {
        assert!(calls.iter().any(|actual| actual == action));
    }
}

#[tokio::test]
async fn public_operator_authorization_blocks_control_mutation_and_forged_guest_identity() {
    let (handler, runtime, query) = fixture();
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query,
            policy.clone(),
        );
    policy.deny_operator.store(true, Ordering::SeqCst);
    let response = handler
        .handle(wire_request(
            "CreateCluster",
            json!({"clusterName":"blocked"}),
        ))
        .await;
    assert_eq!(response.status(), 400);
    assert!(!handler
        .state
        .lock()
        .unwrap()
        .clusters
        .contains_key(&(scope(), "blocked".into())));
    let mut run = wire_request(
        "RunTask",
        json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
    );
    run.headers.insert(
        "x-locallycloud-caller-principal",
        "arn:aws:iam::111111111111:role/admin/forged"
            .parse()
            .unwrap(),
    );
    assert_eq!(handler.handle(run).await.status(), 400);
    for operation in ["ListServices", "ListTaskDefinitions"] {
        let input = if operation == "ListServices" {
            json!({"cluster":"web"})
        } else {
            json!({})
        };
        assert_eq!(
            handler
                .handle(wire_request(operation, input))
                .await
                .status(),
            400
        );
    }
    assert!(runtime.launches.lock().unwrap().is_empty());
    {
        let calls = policy.operator_calls.lock().unwrap();
        assert_eq!(calls[0].action, "ecs:CreateCluster");
        assert_eq!(
            calls[0].resource,
            "arn:aws:ecs:us-east-1:111111111111:cluster/blocked"
        );
        assert_eq!(calls[1].action, "ecs:RunTask");
        assert_eq!(
            calls[1].resource,
            "arn:aws:ecs:us-east-1:111111111111:task-definition/web:1"
        );
        assert!(calls[1].delegated_identity.is_none());
        assert_eq!(
            calls[1].context["ecs:cluster"],
            vec!["arn:aws:ecs:us-east-1:111111111111:cluster/web"]
        );
        assert_eq!(calls[2].action, "ecs:ListServices");
        assert_eq!(calls[2].resource, "*");
        assert_eq!(
            calls[2].context["ecs:cluster"],
            vec![scope().cluster_arn("web")]
        );
        assert_eq!(calls[3].action, "ecs:ListTaskDefinitions");
        assert_eq!(calls[3].resource, "*");
    }
    policy.deny_operator.store(false, Ordering::SeqCst);
    assert_eq!(
        handler
            .handle(wire_request(
                "CreateCluster",
                json!({"clusterName":"allowed"})
            ))
            .await
            .status(),
        200
    );
}

#[tokio::test]
async fn update_container_instances_enforces_the_batch_limit_with_or_without_iam() {
    use container_instances::MAX_UPDATED_CONTAINER_INSTANCES;

    let (handler, _, query) = fixture();
    let (authorized_handler, _, _) = fixture();
    let policy = Arc::new(RolePolicy::default());
    authorized_handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query,
            policy.clone(),
        );

    for handler in [&handler, &authorized_handler] {
        for count in [0, MAX_UPDATED_CONTAINER_INSTANCES + 1] {
            let response = handler
                .handle(wire_request(
                    "UpdateContainerInstancesState",
                    json!({"cluster":"web", "containerInstances":vec![Uuid::nil(); count], "status":"DRAINING"}),
                ))
                .await;
            assert_eq!(response.status(), 400);
            let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
                .await
                .unwrap();
            let error: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["__type"], "InvalidParameterException");
            assert_eq!(
                error["message"],
                format!("containerInstances must contain 1 to {MAX_UPDATED_CONTAINER_INSTANCES} entries")
            );
        }
        let response = handler
            .handle(wire_request(
                "UpdateContainerInstancesState",
                json!({"cluster":"web", "containerInstances":vec![Uuid::nil(); MAX_UPDATED_CONTAINER_INSTANCES], "status":"DRAINING"}),
            ))
            .await;
        assert_eq!(response.status(), 200);
        let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
            .await
            .unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            result["failures"].as_array().unwrap().len(),
            MAX_UPDATED_CONTAINER_INSTANCES
        );
    }

    let calls = policy.operator_calls.lock().unwrap();
    assert_eq!(calls.len(), MAX_UPDATED_CONTAINER_INSTANCES);
    assert!(calls.iter().all(|call| {
        call.action == "ecs:UpdateContainerInstancesState"
            && call.resource == scope().container_instance_arn("web", Uuid::nil())
            && call.context["ecs:cluster"] == vec![scope().cluster_arn("web")]
    }));
}

#[tokio::test]
async fn discovers_services_and_tasks_by_cluster_and_exact_family() {
    let (handler, _, _) = fixture();
    let mut request = input();
    request["desiredCount"] = 0.into();
    request.as_object_mut().unwrap().remove("loadBalancers");
    for name in ["beta", "alpha"] {
        request["serviceName"] = name.into();
        handler
            .process_async(&wire_request("CreateService", request.clone()))
            .await
            .unwrap();
    }

    let services = handler
        .process_async(&wire_request(
            "ListServices",
            json!({"cluster":"web","launchType":"FARGATE","schedulingStrategy":"REPLICA","maxResults":1}),
        ))
        .await
        .unwrap();
    assert_eq!(
        services["serviceArns"],
        json!([scope().service_arn("web", "alpha")])
    );
    let second = handler
        .process_async(&wire_request(
            "ListServices",
            json!({"cluster":"web","launchType":"FARGATE","schedulingStrategy":"REPLICA",
                   "nextToken":services["nextToken"]}),
        ))
        .await
        .unwrap();
    assert_eq!(
        second["serviceArns"],
        json!([scope().service_arn("web", "beta")])
    );
    assert!(second.get("nextToken").is_none());

    handler
        .process_async(&wire_request(
            "RegisterTaskDefinition",
            json!({"family":"web-next","containerDefinitions":[{"name":"app","image":"example.com/app:1","portMappings":[{"containerPort":8080}]}],
                   "requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512"}),
        ))
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for family in ["web", "web-next"] {
        let response = handler
            .process_async(&wire_request(
                "RunTask",
                json!({"cluster":"web","launchType":"FARGATE","taskDefinition":family,
                       "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
            ))
            .await
            .unwrap();
        tasks.push(response["tasks"][0]["taskArn"].clone());
    }
    let listed = handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","family":"web"}),
        ))
        .await
        .unwrap();
    assert_eq!(listed["taskArns"], json!([tasks[0]]));
    let described = handler
        .process_async(&wire_request(
            "DescribeTasks",
            json!({"cluster":"web","tasks":[tasks[0]]}),
        ))
        .await
        .unwrap();
    let task = &described["tasks"][0];
    let attachment = &task["attachments"][0];
    let interface = &task["containers"][0]["networkInterfaces"][0];
    assert_eq!(task["group"], "family:web");
    assert_eq!(interface["attachmentId"], attachment["id"]);
    let details = attachment["details"].as_array().unwrap();
    assert!(details
        .iter()
        .any(|detail| detail["name"] == "privateIPv4Address"
            && detail["value"] == interface["privateIpv4Address"]));
}

#[tokio::test]
async fn task_root_filesystem_mode_survives_registration_and_launch() {
    let (handler, runtime, _) = fixture();
    for (family, readonly) in [
        ("writable", None),
        ("read-only", Some(true)),
        ("explicit-false", Some(false)),
    ] {
        let mut definition = json!({
            "family":family,
            "containerDefinitions":[{"name":"app","image":"example.com/app:1"}],
            "requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512"
        });
        if let Some(readonly) = readonly {
            definition["containerDefinitions"][0]["readonlyRootFilesystem"] = json!(readonly);
        }
        let registered = handler
            .process_async(&wire_request("RegisterTaskDefinition", definition))
            .await
            .unwrap();
        assert_eq!(
            registered["taskDefinition"]["containerDefinitions"][0].get("readonlyRootFilesystem"),
            readonly.map(|value| json!(value)).as_ref()
        );
        let result = handler
            .process_async(&wire_request(
                "RunTask",
                json!({"cluster":"web","launchType":"FARGATE","taskDefinition":family,
                  "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
            ))
            .await
            .unwrap();
        assert_eq!(result["failures"], json!([]));
    }
    let modes: Vec<_> = runtime
        .launches
        .lock()
        .unwrap()
        .iter()
        .map(|task| task.readonly_root_filesystem)
        .collect();
    assert_eq!(modes, vec![false, true, false]);
}

#[tokio::test]
async fn container_user_round_trips_and_reaches_task_runtime() {
    let (handler, runtime, _) = fixture();
    let definition = |user| {
        json!({
            "family":"explicit-user",
            "containerDefinitions":[{"name":"app","image":"example.com/app:1","user":user}],
            "requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512"
        })
    };
    for user in [
        "",
        ":70",
        "postgres:",
        "postgres:70:70",
        "2147483648",
        "postgres\n",
    ] {
        assert!(matches!(
            handler
                .process_async(&wire_request("RegisterTaskDefinition", definition(user)))
                .await,
            Err(EcsError::InvalidParameter(_))
        ));
    }
    let registered = handler
        .process_async(&wire_request(
            "RegisterTaskDefinition",
            definition("postgres:70"),
        ))
        .await
        .unwrap();
    assert_eq!(registered["taskDefinition"]["revision"], 1);
    assert_eq!(
        registered["taskDefinition"]["containerDefinitions"][0]["user"],
        "postgres:70"
    );
    let described = handler
        .process_async(&wire_request(
            "DescribeTaskDefinition",
            json!({"taskDefinition":"explicit-user:1"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        described["taskDefinition"]["containerDefinitions"][0]["user"],
        "postgres:70"
    );
    let result = handler
        .process_async(&wire_request(
            "RunTask",
            json!({"cluster":"web","launchType":"FARGATE","taskDefinition":"explicit-user:1",
                "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}}),
        ))
        .await
        .unwrap();
    assert_eq!(result["failures"], json!([]));
    assert_eq!(
        runtime.launches.lock().unwrap()[0].user.as_deref(),
        Some("postgres:70")
    );
}

#[tokio::test]
async fn lists_definition_revisions_and_round_trips_container_labels() {
    let (handler, _, _) = fixture();
    let labels =
        json!({"traefik.enable":"true","traefik.http.routers.web.rule":"Host(`app.localhost`)"});
    let request = json!({"family":"web","containerDefinitions":[{"name":"app","image":"example.com/app:1",
                         "dockerLabels":labels,"portMappings":[{"containerPort":8080}]}],
                          "requiresCompatibilities":["FARGATE"],"networkMode":"awsvpc","cpu":"256","memory":"512"});
    for _ in 2..=11 {
        handler
            .process_async(&wire_request("RegisterTaskDefinition", request.clone()))
            .await
            .unwrap();
    }
    let describe = handler
        .process_async(&wire_request(
            "DescribeTaskDefinition",
            json!({"taskDefinition":"web:11"}),
        ))
        .await
        .unwrap();
    assert_eq!(
        describe["taskDefinition"]["containerDefinitions"][0]["dockerLabels"],
        labels
    );
    // awsvpc uses a static mapping even when the request omits hostPort.
    // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PortMapping.html
    assert_eq!(
        describe["taskDefinition"]["containerDefinitions"][0]["portMappings"][0]["hostPort"],
        8080
    );
    let first = handler
        .process_async(&wire_request(
            "ListTaskDefinitions",
            json!({"familyPrefix":"web","sort":"DESC","maxResults":1}),
        ))
        .await
        .unwrap();
    assert_eq!(
        first["taskDefinitionArns"],
        json!([scope().task_arn("web", 11)])
    );
    let second = handler
        .process_async(&wire_request("ListTaskDefinitions", json!({"familyPrefix":"web","sort":"DESC","maxResults":1,"nextToken":first["nextToken"]})))
        .await
        .unwrap();
    assert_eq!(
        second["taskDefinitionArns"],
        json!([scope().task_arn("web", 10)])
    );
    let foreign = handler
        .process_async(&wire_request(
            "ListTaskDefinitions",
            json!({
                "nextToken":"arn:aws:ecs:us-east-1:222222222222:task-definition/web:11"
            }),
        ))
        .await
        .unwrap_err();
    assert!(matches!(foreign, EcsError::InvalidParameter(_)));
}

#[tokio::test]
async fn stopped_task_listing_preserves_failed_service_ownership_and_diagnostics() {
    let (handler, runtime, _) = fixture();
    let run: RunTask = serde_json::from_value(json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}})).unwrap();
    let standalone = handler.run_task(run, &scope(), None).await.unwrap()["tasks"][0]["taskArn"]
        .as_str()
        .unwrap()
        .to_owned();
    handler
        .stop_task(
            serde_json::from_value(json!({"cluster":"web","task":standalone})).unwrap(),
            &scope(),
        )
        .await
        .unwrap();
    runtime.fail_start.store(true, Ordering::SeqCst);
    let error = handler
        .create_service(serde_json::from_value(input()).unwrap(), &scope(), None)
        .await
        .unwrap_err();
    assert!(
        matches!(error,EcsError::Client(ref message) if message.contains(&TaskStartError::RuntimeStart.to_string()))
    );
    assert!(runtime.live.lock().unwrap().is_empty());
    let all = handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","desiredStatus":"STOPPED"}),
        ))
        .await
        .unwrap();
    assert_eq!(all["taskArns"].as_array().unwrap().len(), 2);
    let service = handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","serviceName":"web","desiredStatus":"STOPPED"}),
        ))
        .await
        .unwrap();
    let arns = service["taskArns"].as_array().unwrap();
    assert_eq!(arns.len(), 1);
    assert_ne!(arns[0], standalone);
    let described = handler
        .process_async(&wire_request(
            "DescribeTasks",
            json!({"cluster":"web","tasks":arns}),
        ))
        .await
        .unwrap();
    assert_eq!(
        described["tasks"][0]["stoppedReason"],
        TaskStartError::RuntimeStart.to_string()
    );
    assert_eq!(described["tasks"][0]["desiredStatus"], "STOPPED");
    assert!(handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","serviceName":"unproven","desiredStatus":"STOPPED"})
        ))
        .await
        .is_err());
    let other = Scope {
        region: "eu-west-1".into(),
        ..scope()
    };
    assert_eq!(
        handler
            .list_tasks(
                serde_json::from_value(json!({"cluster":"web","desiredStatus":"STOPPED"})).unwrap(),
                &other
            )
            .unwrap()["taskArns"],
        json!([])
    );
}
#[tokio::test]
async fn desired_task_status_defaults_and_invalid_values_use_aws_errors() {
    let (handler, _, _) = fixture();
    let run: RunTask = serde_json::from_value(json!({"cluster":"web","taskDefinition":"web","launchType":"FARGATE","networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}})).unwrap();
    handler.run_task(run, &scope(), None).await.unwrap();
    let running = handler
        .process_async(&wire_request("ListTasks", json!({"cluster":"web"})))
        .await
        .unwrap();
    assert_eq!(running["taskArns"].as_array().unwrap().len(), 1);
    let pending = handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","desiredStatus":"PENDING"}),
        ))
        .await
        .unwrap();
    assert_eq!(pending["taskArns"], json!([]));
    let response = handler
        .handle(wire_request(
            "ListTasks",
            json!({"cluster":"web","desiredStatus":"stopped"}),
        ))
        .await;
    assert_eq!(response.status(), 400);
    let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["__type"],
        "InvalidParameterException"
    );
    let numeric = handler
        .process_async(&wire_request(
            "ListTasks",
            json!({"cluster":"web","desiredStatus":1}),
        ))
        .await;
    assert!(matches!(numeric, Err(EcsError::Serialization(_))));
}

#[tokio::test]
async fn fargate_cluster_defaults_survive_restore_and_retries_keep_their_placement() {
    // Contract: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PutClusterCapacityProviders.html
    let (handler, runtime, _, _directory, _) = persistent_fixture().await;
    let restored = handler.persistence.as_ref().unwrap().restore().unwrap();
    let legacy = restored.clusters.get(&(scope(), "web".into())).unwrap();
    assert!(legacy.active);
    assert!(!legacy.fargate_associated);

    let strategy = json!([{"capacityProvider":"FARGATE","base":0,"weight":1}]);
    let associate = |providers: Value, strategy: Value| {
        wire_request(
            "PutClusterCapacityProviders",
            json!({"cluster":"web","capacityProviders":providers,"defaultCapacityProviderStrategy":strategy}),
        )
    };
    let association = handler
        .process_async(&associate(json!(["FARGATE"]), strategy.clone()))
        .await
        .unwrap();
    assert_eq!(
        association["cluster"]["defaultCapacityProviderStrategy"],
        strategy
    );
    let restored = handler.persistence.as_ref().unwrap().restore().unwrap();
    assert!(
        restored
            .clusters
            .get(&(scope(), "web".into()))
            .unwrap()
            .fargate_associated
    );

    let run = json!({
        "cluster":"web","taskDefinition":"web","clientToken":"placement-test",
        "networkConfiguration":{"awsvpcConfiguration":{"subnets":["subnet-test"]}}
    });
    let mut conflicting = run.clone();
    conflicting["launchType"] = json!("FARGATE");
    conflicting["capacityProviderStrategy"] = strategy;
    assert!(matches!(
        handler
            .process_async(&wire_request("RunTask", conflicting))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    assert!(runtime.launches.lock().unwrap().is_empty());

    let request = wire_request("RunTask", run);
    let placed = handler.process_async(&request).await.unwrap();
    assert_eq!(placed["tasks"][0]["capacityProviderName"], "FARGATE");
    assert!(matches!(
        handler
            .process_async(&associate(json!([]), json!([])))
            .await,
        Err(EcsError::ResourceInUse(_))
    ));
    handler
        .process_async(&associate(json!(["FARGATE"]), json!([])))
        .await
        .unwrap();
    let replay = handler.process_async(&request).await.unwrap();
    assert_eq!(placed, replay);
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn fargate_service_transitions_roll_forward_and_preserve_existing_tasks_on_revert() {
    // Deployment and revert semantics: https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
    let (mut handler, _, query, _directory, _) = persistent_fixture().await;
    let runtime = enable_execution(&mut handler);
    let policy = Arc::new(RolePolicy::default());
    handler
        .registry
        .upgrade()
        .unwrap()
        .register_native_with_authorization_evaluator(
            ServiceName::new("iam"),
            ServiceMetadata::new(AwsProtocol::Query, None),
            query.clone(),
            policy.clone(),
        );
    let strategy = json!([{"capacityProvider":"FARGATE","base":0,"weight":1}]);
    handler.process_async(&wire_request("PutClusterCapacityProviders", json!({
        "cluster":"web","capacityProviders":["FARGATE"],"defaultCapacityProviderStrategy":strategy
    }))).await.unwrap();
    handler
        .process_async(&wire_request("CreateService", input()))
        .await
        .unwrap();
    let key = (scope(), "web".to_owned(), "web".to_owned());
    let original = handler.state.lock().unwrap().services[&key].tasks[0].clone();

    let update = |strategy, force| {
        wire_request(
            "UpdateService",
            json!({
                "cluster":"web","service":"web","capacityProviderStrategy":strategy,"forceNewDeployment":force
            }),
        )
    };
    assert!(matches!(
        handler
            .process_async(&update(strategy.clone(), false))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let saved = handler.persistence.as_ref().unwrap().restore().unwrap();
    assert!(saved.services[&key].capacity_provider_strategy.is_empty());
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);

    policy.deny_operator.store(true, Ordering::SeqCst);
    assert!(matches!(
        handler.process_async(&update(strategy.clone(), true)).await,
        Err(EcsError::AccessDenied)
    ));
    policy.deny_operator.store(false, Ordering::SeqCst);
    {
        let operator_calls = policy.operator_calls.lock().unwrap();
        assert_eq!(
            operator_calls.last().unwrap().context["ecs:capacity-provider"],
            vec![scope().fargate_provider_arn()]
        );
    }
    assert_eq!(runtime.launches.lock().unwrap().len(), 1);

    runtime.fail_start.store(true, Ordering::SeqCst);
    let accepted = handler
        .process_async(&update(strategy.clone(), true))
        .await
        .unwrap();
    assert_eq!(
        accepted["service"]["deployments"][0]["rolloutState"],
        "IN_PROGRESS"
    );
    assert!(accepted["service"]["events"][0]["message"]
        .as_str()
        .unwrap()
        .contains(&TaskStartError::RuntimeStart.to_string()));
    assert!(runtime.running(original.rsplit('/').next().unwrap()).await);
    let durable = handler.persistence.as_ref().unwrap().restore().unwrap();
    assert_eq!(
        durable.services[&key].deployment_id.as_deref(),
        accepted["service"]["deployments"][0]["id"].as_str()
    );
    assert!(!durable.services[&key].capacity_provider_strategy.is_empty());

    runtime.fail_start.store(false, Ordering::SeqCst);
    query.initial_health.store(true, Ordering::SeqCst);
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        handler.reconcile_service(&key).await.unwrap();
    }
    assert_eq!(handler.state.lock().unwrap().services[&key].tasks.len(), 2);
    assert!(runtime.running(original.rsplit('/').next().unwrap()).await);

    query.initial_health.store(false, Ordering::SeqCst);
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
    }
    let describe = handler
        .process_async(&wire_request(
            "DescribeServices",
            json!({
                "cluster":"web","services":["web"]
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        describe["services"][0]["deployments"][0]["rolloutState"],
        "COMPLETED"
    );
    assert!(!runtime.running(original.rsplit('/').next().unwrap()).await);

    let service = handler
        .process_async(&update(json!([]), false))
        .await
        .unwrap();
    assert_eq!(service["service"]["launchType"], FARGATE);
    assert_eq!(runtime.launches.lock().unwrap().len(), 3);
    let current = handler.state.lock().unwrap().services[&key].tasks[0].clone();
    assert!(handler.state.lock().unwrap().tasks[&(scope(), current)].uses_capacity_provider);
    let saved = handler.persistence.as_ref().unwrap().restore().unwrap();
    assert!(saved.services[&key].capacity_provider_strategy.is_empty());
    let scaled = handler
        .process_async(&wire_request(
            "UpdateService",
            json!({
                "cluster":"web","service":"web","desiredCount":0,"forceNewDeployment":true
            }),
        ))
        .await
        .unwrap();
    assert_eq!(
        scaled["service"]["deployments"][0]["rolloutState"],
        "COMPLETED"
    );
    assert_eq!(scaled["service"]["runningCount"], 0);
    assert_eq!(runtime.launches.lock().unwrap().len(), 3);
}
