//! Verify EC2 task and service placement across capacity and lifecycle changes.
use super::*;
use locallycloud_core::integration::ecs::{
    ContainerInstanceVerificationError, VerifiedContainerInstance, ECS_AGENT_INTROSPECTION_PORT,
};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};

const ACCOUNT: &str = "111122223333";
const REGION: &str = "us-east-1";
const SUBNET: &str = "subnet-placement";
const PLACEMENT_VPC: &str = "vpc-placement";
const FIRST_DYNAMIC_PORT: u16 = 49152;

#[derive(Default)]
struct Runtime {
    tasks: Mutex<HashMap<String, TaskRuntimeStatus>>,
    bridge_start_error: Mutex<Option<TaskStartError>>,
    allocated_dynamic_ports: AtomicU16,
}

#[async_trait]
impl ContainerInstanceRuntime for Runtime {
    async fn verify_registration(
        &self,
        _: &ServiceRequest,
        document: &str,
        _: &str,
    ) -> Result<VerifiedContainerInstance, ContainerInstanceVerificationError> {
        let (instance_id, memory_mib) = match document {
            "fixture-second" => ("i-alternate", 1280),
            _ => ("i-placement", 768),
        };
        Ok(VerifiedContainerInstance {
            instance_id: instance_id.into(),
            boot_id: "current-boot".into(),
            cpu_units: 1024,
            memory_mib,
            boot_listener_port: ECS_AGENT_INTROSPECTION_PORT,
        })
    }

    async fn is_connected(&self, account: &str, region: &str, _: &str, boot: &str) -> bool {
        (account, region, boot) == (ACCOUNT, REGION, "current-boot")
    }

    async fn can_place(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        subnet: &str,
    ) -> bool {
        subnet == SUBNET
            && self
                .is_connected(account, region, &placement.instance_id, &placement.boot_id)
                .await
    }
    async fn can_place_bridge(
        &self,
        account: &str,
        region: &str,
        placement: &Ec2TaskPlacement,
        _: Option<u16>,
        expected_vpc: Option<&str>,
    ) -> bool {
        expected_vpc.is_none_or(|vpc| vpc == PLACEMENT_VPC)
            && self
                .is_connected(account, region, &placement.instance_id, &placement.boot_id)
                .await
    }
}

#[async_trait]
impl TaskRuntime for Runtime {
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
        assert_eq!(task.ec2.as_ref().unwrap().instance_id, "i-placement");
        self.tasks
            .lock()
            .unwrap()
            .insert(task.task_id.clone(), TaskRuntimeStatus::Running);
        Ok(TaskNetworkInfo {
            eni_id: format!("eni-{}", task.task_id),
            private_ip: std::net::Ipv4Addr::new(10, 0, 0, 50),
            subnet_id: SUBNET.into(),
        })
    }

    async fn start_bridge(
        &self,
        task: &TaskLaunch,
        host_port: Option<u16>,
    ) -> Result<Option<TaskNetworkBinding>, TaskStartError> {
        assert!(task.ec2.is_some());
        assert!(task.subnets.is_empty() && task.security_groups.is_empty());
        if let Some(error) = self.bridge_start_error.lock().unwrap().take() {
            return Err(error);
        }
        self.tasks
            .lock()
            .unwrap()
            .insert(task.task_id.clone(), TaskRuntimeStatus::Running);
        Ok(host_port.map(|port| TaskNetworkBinding {
            host_port: if port == 0 {
                FIRST_DYNAMIC_PORT + self.allocated_dynamic_ports.fetch_add(1, Ordering::Relaxed)
            } else {
                port
            },
            container_port: task.port,
        }))
    }

    async fn stop(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    async fn running(&self, task_id: &str) -> bool {
        self.status(task_id).await == TaskRuntimeStatus::Running
    }

    async fn status(&self, task_id: &str) -> TaskRuntimeStatus {
        self.tasks.lock().unwrap()[task_id]
    }
}

#[derive(Default)]
struct BridgeTargets {
    calls: Mutex<Vec<String>>,
    deregistered_ports: Mutex<Vec<u16>>,
    deregistration_delay: AtomicU64,
    refuse_deregistration: std::sync::atomic::AtomicBool,
    alternate_target_initial: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl NativeHandler for BridgeTargets {
    async fn handle(&self, request: ServiceRequest) -> Response {
        use std::sync::atomic::Ordering;

        let body = String::from_utf8(request.body.to_vec()).unwrap();
        let action = body
            .split('&')
            .next()
            .unwrap()
            .strip_prefix("Action=")
            .unwrap();
        let response = match action {
            "DescribeTargetGroups" => {
                return Response::new(Body::from(format!(
                    "<VpcId>{PLACEMENT_VPC}</VpcId><TargetType>instance</TargetType><Protocol>HTTP</Protocol><LoadBalancerArns><member>fixture</member></LoadBalancerArns>"
                )));
            }
            "DescribeTargetGroupAttributes" => {
                return Response::new(Body::from(format!(
                    "<Key>deregistration_delay.timeout_seconds</Key><Value>{}</Value>",
                    self.deregistration_delay.load(Ordering::Relaxed)
                )));
            }
            "RegisterTargets" | "DescribeTargetHealth" | "DeregisterTargets" => {
                let alternate = body.contains("Targets.member.1.Id=i-alternate");
                assert!(
                    alternate || body.contains("Targets.member.1.Id=i-placement"),
                    "{body}"
                );
                let port: u16 = body
                    .split('&')
                    .find_map(|field| field.strip_prefix("Targets.member.1.Port="))
                    .unwrap()
                    .parse()
                    .unwrap();
                assert!(port >= FIRST_DYNAMIC_PORT, "{body}");
                self.calls.lock().unwrap().push(action.into());
                if action == "DeregisterTargets" {
                    self.deregistered_ports.lock().unwrap().push(port);
                }
                if action == "DeregisterTargets"
                    && self.refuse_deregistration.load(Ordering::SeqCst)
                {
                    return Response::builder().status(503).body(Body::empty()).unwrap();
                }
                if action == "DescribeTargetHealth"
                    && alternate
                    && self.alternate_target_initial.load(Ordering::SeqCst)
                {
                    return Response::new(Body::from("<State>initial</State>"));
                }
                "<State>healthy</State>"
            }
            _ => panic!("unexpected action {action}"),
        };
        Response::new(Body::from(response))
    }
}

// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/alb.html
#[tokio::test]
async fn bridge_service_uses_the_instance_and_allocated_port_until_deregistered() {
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use locallycloud_core::registry::{ServiceMetadata, ServiceName, ServiceRegistry};
    use std::sync::atomic::Ordering;

    let registry = ServiceRegistry::with_known_services();
    let targets = Arc::new(BridgeTargets::default());
    registry.register_native(
        ServiceName::new("elasticloadbalancing"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        targets.clone(),
    );
    let dispatcher = Arc::new(InternalDispatcher::new(
        registry.clone(),
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: std::time::Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        REGION.into(),
        ACCOUNT.into(),
    ));
    let runtime = Arc::new(Runtime::default());
    let mut handler =
        EcsHandler::with_dispatcher(Some(runtime.clone()), dispatcher, Arc::downgrade(&registry));
    handler.container_runtime = Some(runtime);
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName":"placement"}),
    )
    .await;
    call(
        &handler,
        "RegisterContainerInstance",
        json!({"cluster":"placement","instanceIdentityDocument":"fixture-document","instanceIdentityDocumentSignature":"fixture-proof"}),
    ).await;
    call(&handler, "RegisterTaskDefinition", json!({
        "family":"bridge-worker","requiresCompatibilities":["EC2"],"networkMode":"bridge",
        "cpu":"512","memory":"384","containerDefinitions":[{
            "name":"main","image":"fixture:latest","portMappings":[{"containerPort":8080,"hostPort":0}]
        }]
    })).await;
    let created = call(&handler, "CreateService", json!({
        "cluster":"placement","serviceName":"bridge","launchType":"EC2","taskDefinition":"bridge-worker",
        "desiredCount":1,"loadBalancers":[{
            "targetGroupArn":format!("arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/web/1234"),
            "containerName":"main","containerPort":8080
        }]
    })).await;
    assert!(created["service"].get("networkConfiguration").is_none());
    let scope = Scope {
        account: ACCOUNT.into(),
        region: REGION.into(),
    };
    let key = (scope.clone(), "placement".into(), "bridge".into());
    let _guard = handler.reconcile_lock.lock().await;
    handler.reconcile_service(&key).await.unwrap();
    let arn = {
        let state = handler.state.lock().unwrap();
        let service = &state.services[&key];
        assert!(service.deployment_ready);
        assert_eq!(service.bridge_target_vpc.as_deref(), Some(PLACEMENT_VPC));
        service.tasks[0].clone()
    };
    let stop = || StopTask {
        cluster: Some("placement".into()),
        task: arn.clone(),
        _reason: None,
    };
    targets.refuse_deregistration.store(true, Ordering::SeqCst);
    assert!(handler.stop_task(stop(), &scope).await.is_err());
    assert!(
        handler.state.lock().unwrap().tasks[&(scope.clone(), arn.clone())].holds_ec2_capacity()
    );
    targets.refuse_deregistration.store(false, Ordering::SeqCst);
    handler.stop_task(stop(), &scope).await.unwrap();
    assert!(!handler.state.lock().unwrap().tasks[&(scope, arn)].holds_ec2_capacity());
    assert_eq!(
        *targets.calls.lock().unwrap(),
        [
            "RegisterTargets",
            "DescribeTargetHealth",
            "DeregisterTargets",
            "DeregisterTargets"
        ]
    );
}

// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/container-instance-draining.html
#[tokio::test]
async fn draining_preserves_standalone_tasks_and_waits_for_healthy_replacements() {
    use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
    use locallycloud_core::registry::{ServiceMetadata, ServiceName, ServiceRegistry};
    use std::sync::atomic::Ordering;

    let registry = ServiceRegistry::with_known_services();
    let targets = Arc::new(BridgeTargets::default());
    targets
        .alternate_target_initial
        .store(true, Ordering::SeqCst);
    registry.register_native(
        ServiceName::new("elasticloadbalancing"),
        ServiceMetadata::new(AwsProtocol::Query, None),
        targets.clone(),
    );
    let dispatcher = Arc::new(InternalDispatcher::new(
        registry.clone(),
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: std::time::Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        REGION.into(),
        ACCOUNT.into(),
    ));
    let runtime = Arc::new(Runtime::default());
    let mut handler =
        EcsHandler::with_dispatcher(Some(runtime.clone()), dispatcher, Arc::downgrade(&registry));
    handler.container_runtime = Some(runtime);
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName":"placement"}),
    )
    .await;
    let register_host = |document: &str| {
        json!({
            "cluster":"placement", "instanceIdentityDocument":document, "instanceIdentityDocumentSignature":"fixture-proof"
        })
    };
    let first = call(
        &handler,
        "RegisterContainerInstance",
        register_host("fixture-document"),
    )
    .await;
    let host = &first["containerInstance"]["containerInstanceArn"];
    call(
        &handler,
        "RegisterTaskDefinition",
        json!({
            "family":"bridge-worker", "requiresCompatibilities":["EC2"], "networkMode":"bridge",
            "containerDefinitions":[{"name":"main", "image":"fixture:latest", "memory":128,
                "portMappings":[{"containerPort":8080,"hostPort":0}]}]
        }),
    )
    .await;
    let standalone_request =
        json!({"cluster":"placement", "taskDefinition":"bridge-worker", "launchType":"EC2"});
    let standalone = call(&handler, "RunTask", standalone_request.clone()).await;
    let standalone = standalone["tasks"][0]["taskArn"].as_str().unwrap();
    call(&handler, "CreateService", json!({
        "cluster":"placement", "serviceName":"bridge", "launchType":"EC2", "taskDefinition":"bridge-worker",
        "desiredCount":5, "deploymentConfiguration":{"minimumHealthyPercent":100,"maximumPercent":200},
        "loadBalancers":[{
            "targetGroupArn":format!("arn:aws:elasticloadbalancing:{REGION}:{ACCOUNT}:targetgroup/web/1234"),
            "containerName":"main", "containerPort":8080
        }]
    })).await;
    let scope = Scope {
        account: ACCOUNT.into(),
        region: REGION.into(),
    };
    let key = (scope.clone(), "placement".into(), "bridge".into());
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        assert_eq!(handler.state.lock().unwrap().services[&key].tasks.len(), 4);
        handler.reconcile_service(&key).await.unwrap();
        assert_eq!(handler.state.lock().unwrap().services[&key].tasks.len(), 5);
    }
    let scaled = call(
        &handler,
        "UpdateService",
        json!({"cluster":"placement", "service":"bridge", "desiredCount":4}),
    )
    .await;
    assert_eq!(scaled["service"]["desiredCount"], 4);
    let previous = {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        handler.state.lock().unwrap().services[&key].tasks.clone()
    };
    assert_eq!(previous.len(), 4);
    {
        let _guard = handler.reconcile_lock.lock().await;
        let task_key = (scope.clone(), previous[0].clone());
        handler
            .state
            .lock()
            .unwrap()
            .tasks
            .get_mut(&task_key)
            .unwrap()
            .status = "STOPPING".into();
        assert!(!handler
            .replacements_ready(&scope, &[], &previous, &[])
            .await
            .unwrap());
        assert!(handler
            .replacements_ready(&scope, &[], &previous, &previous)
            .await
            .unwrap());
        handler
            .state
            .lock()
            .unwrap()
            .tasks
            .get_mut(&task_key)
            .unwrap()
            .status = "RUNNING".into();
    }
    let drained = call(
        &handler,
        "UpdateContainerInstancesState",
        json!({
            "cluster":"placement", "containerInstances":[host], "status":"DRAINING"
        }),
    )
    .await;
    assert_eq!(drained["containerInstances"][0]["runningTasksCount"], 5);
    let blocked = handler
        .handle(tests::request(
            "RunTask",
            standalone_request,
            ACCOUNT,
            REGION,
        ))
        .await;
    assert_eq!(blocked.status(), 400);
    let body = axum::body::to_bytes(blocked.into_body(), MAX_BODY)
        .await
        .unwrap();
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["__type"], "ClientException");
    assert_eq!(
        error["message"],
        "No Container Instances were found in your cluster."
    );
    {
        let _guard = handler.reconcile_lock.lock().await;
        assert!(matches!(
            handler.reconcile_service(&key).await,
            Err(EcsError::Client(_))
        ));
        let state = handler.state.lock().unwrap();
        for arn in &previous {
            assert_eq!(state.tasks[&(scope.clone(), arn.clone())].status, "RUNNING");
        }
    }

    let second = call(
        &handler,
        "RegisterContainerInstance",
        register_host("fixture-second"),
    )
    .await;
    let alternate = second["containerInstance"]["containerInstanceArn"]
        .as_str()
        .unwrap();
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        handler.reconcile_service(&key).await.unwrap();
        {
            let state = handler.state.lock().unwrap();
            assert_eq!(state.services[&key].tasks.len(), 8);
            for arn in &previous {
                assert_eq!(state.tasks[&(scope.clone(), arn.clone())].status, "RUNNING");
            }
        }
        targets
            .alternate_target_initial
            .store(false, Ordering::SeqCst);
        handler.reconcile_service(&key).await.unwrap();
        let state = handler.state.lock().unwrap();
        for arn in previous {
            let old = &state.tasks[&(scope.clone(), arn)];
            assert_eq!(old.status, "STOPPED");
            assert_eq!(
                old.stopped_reason.as_deref(),
                Some("Service bridge: container instance is in DRAINING state")
            );
        }
        assert_eq!(
            state.tasks[&(scope.clone(), standalone.into())].status,
            "RUNNING"
        );
        let active = &state.services[&key].tasks;
        assert_eq!(active.len(), 4);
        let mut ports = BTreeSet::new();
        for arn in active {
            let replacement = &state.tasks[&(scope.clone(), arn.clone())];
            assert!(ports.insert(replacement.bridge_binding.as_ref().unwrap().host_port));
            assert_eq!(
                replacement
                    .ec2
                    .as_ref()
                    .unwrap()
                    .placement
                    .container_instance_arn,
                alternate
            );
        }
    }

    call(
        &handler,
        "UpdateService",
        json!({"cluster":"placement", "service":"bridge", "desiredCount":9}),
    )
    .await;
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        handler.reconcile_service(&key).await.unwrap();
        assert_eq!(handler.state.lock().unwrap().services[&key].tasks.len(), 9);
    }
    targets.deregistration_delay.store(30, Ordering::Relaxed);
    targets.deregistered_ports.lock().unwrap().clear();
    let deleting = call(
        &handler,
        "DeleteService",
        json!({"cluster":"placement", "service":"bridge", "force":true}),
    )
    .await;
    assert_eq!(deleting["service"]["status"], "DRAINING");
    assert_eq!(targets.deregistered_ports.lock().unwrap().len(), 4);
    {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        assert_eq!(targets.deregistered_ports.lock().unwrap().len(), 8);
        handler.reconcile_service(&key).await.unwrap();
        let deregistered = targets.deregistered_ports.lock().unwrap().clone();
        assert_eq!(deregistered.len(), 9);
        assert_eq!(deregistered.iter().collect::<BTreeSet<_>>().len(), 9);

        {
            let mut state = handler.state.lock().unwrap();
            for arn in state.services[&key].tasks.clone() {
                let task = state.tasks.get_mut(&(scope.clone(), arn)).unwrap();
                assert_eq!(task.status, "STOPPING");
                task.drain_until = Some(std::time::Instant::now());
            }
        }
        for remaining in [5, 1] {
            handler.reconcile_service(&key).await.unwrap();
            assert_eq!(
                handler.state.lock().unwrap().services[&key].tasks.len(),
                remaining
            );
        }
        handler.reconcile_service(&key).await.unwrap();
        assert_eq!(*targets.deregistered_ports.lock().unwrap(), deregistered);
    }
    let deleted = call(
        &handler,
        "DescribeServices",
        json!({"cluster":"placement","services":["bridge"]}),
    )
    .await;
    assert_eq!(deleted["services"][0]["status"], "INACTIVE");
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_DeploymentConfiguration.html
#[tokio::test]
async fn ec2_bridge_rolling_deployment_reuses_a_fixed_port_without_surge() {
    let runtime = Arc::new(Runtime::default());
    let mut handler = EcsHandler::with_runtime(Some(runtime.clone()));
    handler.container_runtime = Some(runtime);
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName":"placement"}),
    )
    .await;
    call(
        &handler,
        "RegisterContainerInstance",
        json!({
            "cluster":"placement","instanceIdentityDocument":"fixture-document",
            "instanceIdentityDocumentSignature":"fixture-proof"
        }),
    )
    .await;
    let task_definition = |tag: &str| {
        json!({
            "family":"worker","requiresCompatibilities":["EC2"],"networkMode":"bridge",
            "containerDefinitions":[{"name":"main","image":format!("fixture:{tag}"),
                "memory":256,"portMappings":[{"containerPort":8080,"hostPort":18080}]}]
        })
    };
    call(&handler, "RegisterTaskDefinition", task_definition("old")).await;
    call(&handler, "CreateService", json!({
        "cluster":"placement","serviceName":"worker","launchType":"EC2","taskDefinition":"worker",
        "desiredCount":1,"deploymentConfiguration":{"minimumHealthyPercent":0,"maximumPercent":100}
    })).await;
    let scope = Scope {
        account: ACCOUNT.into(),
        region: REGION.into(),
    };
    let key = (scope.clone(), "placement".into(), "worker".into());
    let previous = {
        let _guard = handler.reconcile_lock.lock().await;
        handler.reconcile_service(&key).await.unwrap();
        handler.state.lock().unwrap().services[&key].tasks[0].clone()
    };
    let revision = call(&handler, "RegisterTaskDefinition", task_definition("new")).await;
    let new_definition = &revision["taskDefinition"]["taskDefinitionArn"];
    let updated = call(
        &handler,
        "UpdateService",
        json!({
            "cluster":"placement","service":"worker","taskDefinition":new_definition,
            "deploymentConfiguration":{"minimumHealthyPercent":0,"maximumPercent":100}
        }),
    )
    .await;
    assert_eq!(
        updated["service"]["deploymentConfiguration"]["maximumPercent"],
        100
    );
    let _guard = handler.reconcile_lock.lock().await;
    handler.reconcile_service(&key).await.unwrap();
    let state = handler.state.lock().unwrap();
    let service = &state.services[&key];
    assert_eq!(service.tasks.len(), 1);
    assert!(service.deployment_ready);
    let old_task = &state.tasks[&(scope.clone(), previous)];
    assert_eq!(old_task.status, "STOPPED");
    let replacement = &state.tasks[&(scope, service.tasks[0].clone())];
    assert_eq!(replacement.definition, new_definition.as_str().unwrap());
    assert_eq!(
        replacement.bridge_binding.as_ref().unwrap().host_port,
        18080
    );
}

async fn call(handler: &EcsHandler, operation: &str, input: Value) -> Value {
    let response = handler
        .handle(tests::request(operation, input, ACCOUNT, REGION))
        .await;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), MAX_BODY)
        .await
        .unwrap();
    assert_eq!(
        status,
        200,
        "{operation}: {}",
        String::from_utf8_lossy(&body)
    );
    serde_json::from_slice(&body).unwrap()
}

fn run(token: &str) -> Value {
    json!({
        "cluster": "placement",
        "taskDefinition": "worker:1",
        "launchType": "EC2",
        "clientToken": token,
        "networkConfiguration": {"awsvpcConfiguration": {"subnets": [SUBNET]}}
    })
}

#[tokio::test]
async fn ec2_capacity_returns_after_cleanup_preserving_the_exit_code() {
    let runtime = Arc::new(Runtime::default());
    let mut handler = EcsHandler::with_runtime(Some(runtime.clone()));
    handler.container_runtime = Some(runtime.clone());
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName": "placement"}),
    )
    .await;
    let registration = call(
        &handler,
        "RegisterContainerInstance",
        json!({
            "cluster": "placement",
            "instanceIdentityDocument": "fixture-document",
            "instanceIdentityDocumentSignature": "fixture-proof"
        }),
    )
    .await;
    call(
        &handler,
        "RegisterTaskDefinition",
        json!({
            "family": "worker",
            "requiresCompatibilities": ["EC2"],
            "networkMode": "awsvpc",
            "cpu": "512",
            "memory": "768",
            "containerDefinitions": [{"name": "main", "image": "fixture:latest"}]
        }),
    )
    .await;

    let first = call(&handler, "RunTask", run("first")).await;
    let task = &first["tasks"][0];
    let arn = task["taskArn"].as_str().unwrap();
    let task_id = arn.rsplit_once('/').unwrap().1;
    assert_eq!(task["launchType"], "EC2");
    assert_eq!(
        task["containerInstanceArn"],
        registration["containerInstance"]["containerInstanceArn"]
    );
    assert_eq!(
        call(&handler, "RunTask", run("first")).await["tasks"][0]["taskArn"],
        arn
    );
    let invalid_reason = handler
        .handle(tests::request(
            "StopTask",
            json!({"cluster": "placement", "task": arn, "reason": "x".repeat(MAX_EC2_STOP_REASON_BYTES + 1)}),
            ACCOUNT,
            REGION,
        ))
        .await;
    assert_eq!(invalid_reason.status(), 400);
    assert_eq!(runtime.status(task_id).await, TaskRuntimeStatus::Running);

    runtime
        .tasks
        .lock()
        .unwrap()
        .insert(task_id.into(), TaskRuntimeStatus::CleanupPending);
    let blocked = call(&handler, "RunTask", run("next")).await;
    assert_eq!(blocked["tasks"], json!([]));
    assert_eq!(blocked["failures"][0]["reason"], "RESOURCE:MEMORY");
    assert_eq!(runtime.tasks.lock().unwrap().len(), 1);

    runtime.tasks.lock().unwrap().insert(
        task_id.into(),
        TaskRuntimeStatus::Stopped {
            exit_code: Some(23),
        },
    );
    let next = call(&handler, "RunTask", run("next")).await;
    assert_eq!(next["failures"], json!([]));
    assert_eq!(runtime.tasks.lock().unwrap().len(), 2);
    let stopped = call(
        &handler,
        "DescribeTasks",
        json!({"cluster": "placement", "tasks": [arn]}),
    )
    .await;
    assert_eq!(stopped["tasks"][0]["lastStatus"], "STOPPED");
    assert_eq!(stopped["tasks"][0]["containers"][0]["exitCode"], 23);
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_PortMapping.html
#[tokio::test]
async fn bridge_tasks_project_host_bindings_and_reuse_released_static_ports() {
    let runtime = Arc::new(Runtime::default());
    let mut handler = EcsHandler::with_runtime(Some(runtime.clone()));
    handler.container_runtime = Some(runtime.clone());
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName": "placement"}),
    )
    .await;
    let registration = call(
        &handler,
        "RegisterContainerInstance",
        json!({
            "cluster": "placement",
            "instanceIdentityDocument": "fixture-document",
            "instanceIdentityDocumentSignature": "fixture-proof",
            "totalResources": [{"name": "PORTS", "type": "STRINGSET", "stringSetValue": ["12345"]}]
        }),
    )
    .await;
    let instance = &registration["containerInstance"];
    let instance_arn = &instance["containerInstanceArn"];
    let registered = json!(["12345", "22", "2375", "2376", "51678", "51679", "51680"]);
    let registered_ports = instance["registeredResources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|resource| resource["name"] == "PORTS")
        .unwrap();
    assert_eq!(registered_ports["stringSetValue"], registered);
    for (family, host_port) in [("reserved", 12345), ("static", 8080), ("dynamic", 0)] {
        call(
            &handler,
            "RegisterTaskDefinition",
            json!({
                "family": family,
                "networkMode": "bridge",
                "memory": "256",
                "containerDefinitions": [{
                    "name": "container",
                    "image": "fixture:latest",
                    "portMappings": [{"containerPort": 8080, "hostPort": host_port}]
                }]
            }),
        )
        .await;
    }
    let launch = |family: &str, token: &str| {
        json!({
            "cluster": "placement",
            "taskDefinition": family,
            "launchType": "EC2",
            "clientToken": token,
        })
    };
    let mut invalid = launch("static", "invalid");
    invalid["networkConfiguration"] = json!({"awsvpcConfiguration":{"subnets":[SUBNET]}});
    assert_eq!(
        handler
            .handle(tests::request("RunTask", invalid, ACCOUNT, REGION))
            .await
            .status(),
        400
    );

    let reserved = call(&handler, "RunTask", launch("reserved", "reserved")).await;
    assert_eq!(reserved["failures"][0]["reason"], "RESOURCE:PORTS");
    assert!(reserved["failures"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("TCP host port 12345"));
    assert!(runtime.tasks.lock().unwrap().is_empty());

    *runtime.bridge_start_error.lock().unwrap() =
        Some(TaskStartError::HostPortUnavailable(Some(8080)));
    let failed = call(&handler, "RunTask", launch("static", "raced")).await;
    let task = &failed["failures"][0];
    assert_eq!(task["reason"], "RESOURCE:INIT_ERROR");
    assert_eq!(
        task["detail"],
        "Unable to reserve TCP host port 8080 on the EC2 container instance"
    );
    let described = call(
        &handler,
        "DescribeTasks",
        json!({"cluster":"placement", "tasks":[task["arn"]]}),
    )
    .await;
    assert_eq!(described["tasks"][0]["lastStatus"], "STOPPED");
    assert_eq!(described["tasks"][0]["stoppedReason"], task["detail"]);
    assert_eq!(described["tasks"][0]["stopCode"], "TaskFailedToStart");
    let replayed = call(&handler, "RunTask", launch("static", "raced")).await;
    assert_eq!(replayed["tasks"][0]["taskArn"], task["arn"]);
    assert_eq!(replayed["tasks"][0]["stoppedReason"], task["detail"]);

    let started = call(&handler, "RunTask", launch("static", "first")).await;
    let task = &started["tasks"][0];
    let task_arn = &task["taskArn"];
    assert_eq!(task["attachments"], json!([]));
    assert_eq!(
        task["containers"][0]["networkBindings"][0]["hostPort"],
        8080
    );
    assert_eq!(
        task["containers"][0]["networkBindings"][0]["containerPort"],
        8080
    );
    let reused = call(&handler, "RunTask", launch("static", "first")).await;
    assert_eq!(reused["tasks"][0]["taskArn"], task_arn.clone());
    let conflict = call(&handler, "RunTask", launch("static", "next")).await;
    assert_eq!(conflict["failures"][0]["reason"], "RESOURCE:PORTS");
    let dynamic = call(&handler, "RunTask", launch("dynamic", "dynamic")).await;
    assert_eq!(
        dynamic["tasks"][0]["containers"][0]["networkBindings"][0]["hostPort"],
        49152
    );
    let described = call(
        &handler,
        "DescribeContainerInstances",
        json!({
            "cluster": "placement", "containerInstances": [instance_arn]
        }),
    )
    .await;
    let ports = described["containerInstances"][0]["remainingResources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|resource| resource["name"] == "PORTS")
        .unwrap();
    assert_eq!(
        ports["stringSetValue"],
        json!(["12345", "22", "2375", "2376", "51678", "51679", "51680", "8080"])
    );

    call(
        &handler,
        "StopTask",
        json!({"cluster": "placement", "task": task_arn}),
    )
    .await;
    let restarted = call(&handler, "RunTask", launch("static", "next")).await;
    assert_eq!(
        restarted["tasks"][0]["containers"][0]["networkBindings"][0]["hostPort"],
        8080
    );
}

// https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_RuntimePlatform.html
// https://docs.aws.amazon.com/AmazonECS/latest/developerguide/api_failures_messages.html
#[tokio::test]
async fn ecs_runtime_platform_survives_restart_and_controls_placement() {
    let (_directory, store) = test_store().await;
    let mut handler = EcsHandler::with_runtime(None);
    handler.persistence = Some(store.clone());
    let (native, foreign) = match std::env::consts::ARCH {
        "x86_64" => ("X86_64", "ARM64"),
        "aarch64" => ("ARM64", "X86_64"),
        other => panic!("test requires a supported native architecture, got {other}"),
    };
    let platforms = [("foreign", foreign), ("native", native)];
    for (family, architecture) in platforms {
        let platform = json!({"cpuArchitecture": architecture, "operatingSystemFamily": "LINUX"});
        let registered = call(
            &handler,
            "RegisterTaskDefinition",
            json!({
                "family": family, "networkMode": "bridge", "memory": "256",
                "runtimePlatform": platform,
                "containerDefinitions": [{"name": "worker", "image": "fixture:latest"}]
            }),
        )
        .await;
        assert_eq!(registered["taskDefinition"]["runtimePlatform"], platform);
    }
    drop(handler);

    let runtime = Arc::new(Runtime::default());
    let mut handler = EcsHandler::with_runtime(Some(runtime.clone()));
    handler.container_runtime = Some(runtime.clone());
    handler.state = Arc::new(Mutex::new(
        tokio::task::spawn_blocking(move || store.restore().unwrap())
            .await
            .unwrap(),
    ));
    for (family, architecture) in platforms {
        let response = call(
            &handler,
            "DescribeTaskDefinition",
            json!({"taskDefinition": family}),
        )
        .await;
        assert_eq!(
            response["taskDefinition"]["runtimePlatform"],
            json!({"cpuArchitecture": architecture, "operatingSystemFamily": "LINUX"})
        );
    }
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName": "placement"}),
    )
    .await;
    let registered = call(
        &handler,
        "RegisterContainerInstance",
        json!({
            "cluster": "placement",
            "instanceIdentityDocument": "fixture-document",
            "instanceIdentityDocumentSignature": "fixture-proof"
        }),
    )
    .await;
    let launch =
        |family| json!({"cluster": "placement", "taskDefinition": family, "launchType": "EC2"});
    let failure = call(&handler, "RunTask", launch("foreign")).await;
    assert_eq!(failure["tasks"], json!([]));
    assert_eq!(
        failure["failures"],
        json!([{"arn": registered["containerInstance"]["containerInstanceArn"], "reason": "ATTRIBUTE"}])
    );
    assert!(runtime.tasks.lock().unwrap().is_empty());

    let launched = call(&handler, "RunTask", launch("native")).await;
    assert_eq!(launched["failures"], json!([]));
    assert_eq!(launched["tasks"][0]["lastStatus"], "RUNNING");
    assert_eq!(runtime.tasks.lock().unwrap().len(), 1);
}

async fn test_store() -> (tempfile::TempDir, Arc<Persistence>) {
    tokio::task::spawn_blocking(|| {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let database =
            locallycloud_state::StateDb::open(directory.path().join("state.sqlite3")).unwrap();
        let store = Persistence::new(
            Arc::new(database),
            locallycloud_state::StateCipher::with_key(&[19; 32]),
        )
        .unwrap();
        (directory, Arc::new(store))
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn ec2_replica_service_waits_for_capacity_and_restores_desired_state() {
    let (_directory, store) = test_store().await;
    let runtime = Arc::new(Runtime::default());
    let mut handler = EcsHandler::with_runtime(Some(runtime.clone()));
    handler.container_runtime = Some(runtime);
    handler.persistence = Some(store.clone());
    call(
        &handler,
        "CreateCluster",
        json!({"clusterName": "placement"}),
    )
    .await;
    call(
        &handler,
        "RegisterTaskDefinition",
        json!({
            "family": "service-worker",
            "requiresCompatibilities": ["EC2"],
            "networkMode": "awsvpc",
            "cpu": "512",
            "memory": "384",
            "containerDefinitions": [{
                "name": "main", "image": "fixture:latest",
                "portMappings": [{"containerPort": 8080}]
            }]
        }),
    )
    .await;
    let mut create = json!({
        "cluster": "placement",
        "serviceName": "replica",
        "taskDefinition": "service-worker",
        "launchType": "EC2",
        "schedulingStrategy": "REPLICA",
        "desiredCount": 5_001,
        "networkConfiguration": {"awsvpcConfiguration": {
            "subnets": [SUBNET], "securityGroups": ["sg-service"]
        }}
    });
    assert!(matches!(
        handler
            .process_async(&tests::request(
                "CreateService",
                create.clone(),
                ACCOUNT,
                REGION
            ))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let mut fargate = create.clone();
    fargate["launchType"] = json!("FARGATE");
    fargate["desiredCount"] = json!(3);
    assert!(
        matches!(handler.process_async(&tests::request("CreateService", fargate, ACCOUNT, REGION)).await, Err(EcsError::Client(message)) if message == "Only desiredCount 0..2 is supported")
    );
    create["desiredCount"] = json!(5_000);
    let created = call(&handler, "CreateService", create).await;
    assert_eq!(created["service"]["status"], "ACTIVE");
    assert_eq!(created["service"]["desiredCount"], 5_000);
    assert_eq!(created["service"]["runningCount"], 0);
    assert_eq!(created["service"]["launchType"], "EC2");
    assert!(created["service"]["platformVersion"].is_null());
    drop(handler);

    let runtime = Arc::new(Runtime::default());
    let mut restored = EcsHandler::with_runtime(Some(runtime.clone()));
    restored.container_runtime = Some(runtime);
    let state = tokio::task::spawn_blocking({
        let store = store.clone();
        move || store.restore().unwrap()
    })
    .await
    .unwrap();
    restored.state = Arc::new(Mutex::new(state));
    restored.persistence = Some(store.clone());
    let scope = Scope {
        account: ACCOUNT.into(),
        region: REGION.into(),
    };
    let key = (scope, "placement".into(), "replica".into());
    assert_eq!(restored.state.lock().unwrap().services[&key].desired, 5_000);
    assert!(matches!(
        restored.reconcile_service(&key).await,
        Err(EcsError::Client(_))
    ));
    let unscaled = restored
        .handle(tests::request(
            "DeleteService",
            json!({"cluster": "placement", "service": "replica"}),
            ACCOUNT,
            REGION,
        ))
        .await;
    assert_eq!(unscaled.status(), 400);
    let change_desired =
        |count| json!({"cluster": "placement", "service": "replica", "desiredCount": count});
    assert!(matches!(
        restored
            .process_async(&tests::request(
                "UpdateService",
                change_desired(5_001),
                ACCOUNT,
                REGION
            ))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let resized = call(&restored, "UpdateService", change_desired(1)).await;
    assert_eq!(resized["service"]["desiredCount"], 1);
    assert_eq!(resized["service"]["runningCount"], 0);
    let resized = call(&restored, "UpdateService", change_desired(5_000)).await;
    assert_eq!(resized["service"]["desiredCount"], 5_000);
    assert_eq!(resized["service"]["runningCount"], 0);
    call(&restored, "UpdateService", change_desired(1)).await;
    call(
        &restored,
        "RegisterContainerInstance",
        json!({
            "cluster": "placement",
            "instanceIdentityDocument": "fixture-document",
            "instanceIdentityDocumentSignature": "fixture-proof"
        }),
    )
    .await;
    {
        let _guard = restored.reconcile_lock.lock().await;
        restored.reconcile_service(&key).await.unwrap();
    }
    let described = call(
        &restored,
        "DescribeServices",
        json!({
            "cluster": "placement", "services": ["replica"]
        }),
    )
    .await;
    assert_eq!(described["services"][0]["desiredCount"], 1);
    assert_eq!(described["services"][0]["runningCount"], 1);
    assert_eq!(
        described["services"][0]["deployments"][0]["rolloutState"],
        "COMPLETED"
    );
    // The ECS deployment controller replaces tasks using the existing capacity limits.
    // https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
    let previous = described["services"][0]["taskDefinition"].clone();
    let original = restored.state.lock().unwrap().services[&key].tasks[0].clone();
    let register_revision = |family: &str, network_mode: &str| {
        json!({
            "family": family, "requiresCompatibilities": ["EC2"], "networkMode": network_mode,
            "cpu": "512", "memory": "384",
            "containerDefinitions": [{
                "name": "main", "image": "fixture:next",
                "portMappings": [{"containerPort": 8080}]
            }]
        })
    };
    call(
        &restored,
        "RegisterTaskDefinition",
        register_revision("bridge-worker", "bridge"),
    )
    .await;
    let update_revision = |definition: &str| json!({"cluster": "placement", "service": "replica", "taskDefinition": definition});
    assert!(matches!(
        restored
            .process_async(&tests::request(
                "UpdateService",
                update_revision("bridge-worker"),
                ACCOUNT,
                REGION,
            ))
            .await,
        Err(EcsError::InvalidParameter(_))
    ));
    let check_durable_definition = |expected: Value| {
        let store = store.clone();
        let key = key.clone();
        async move {
            let saved = tokio::task::spawn_blocking(move || store.restore().unwrap())
                .await
                .unwrap();
            assert_eq!(json!(saved.services[&key].definition), expected);
        }
    };
    check_durable_definition(previous.clone()).await;
    let original_only = std::slice::from_ref(&original);
    assert_eq!(
        restored.state.lock().unwrap().services[&key]
            .tasks
            .as_slice(),
        original_only
    );

    let blocker = call(
        &restored,
        "RunTask",
        json!({
            "cluster": "placement", "launchType": "EC2", "taskDefinition": previous,
            "networkConfiguration": {"awsvpcConfiguration": {
                "subnets": [SUBNET], "securityGroups": ["sg-service"]
            }}
        }),
    )
    .await;
    let blocker = blocker["tasks"][0]["taskArn"].as_str().unwrap().to_owned();
    let revision = call(
        &restored,
        "RegisterTaskDefinition",
        register_revision("service-worker", "awsvpc"),
    )
    .await;
    let revision_arn = &revision["taskDefinition"]["taskDefinitionArn"];
    let accepted = call(
        &restored,
        "UpdateService",
        update_revision("service-worker"),
    )
    .await;
    assert_eq!(&accepted["service"]["taskDefinition"], revision_arn);
    assert_eq!(
        accepted["service"]["deployments"][0]["rolloutState"],
        "IN_PROGRESS"
    );
    check_durable_definition(revision_arn.clone()).await;
    {
        let _guard = restored.reconcile_lock.lock().await;
        assert!(matches!(
            restored.reconcile_service(&key).await,
            Err(EcsError::Client(_))
        ));
        let state = restored.state.lock().unwrap();
        assert_eq!(state.services[&key].tasks.as_slice(), original_only);
        assert_eq!(
            state.tasks[&(key.0.clone(), original.clone())].status,
            "RUNNING"
        );
    }

    call(
        &restored,
        "UpdateService",
        update_revision(previous.as_str().unwrap()),
    )
    .await;
    {
        let _guard = restored.reconcile_lock.lock().await;
        restored.reconcile_service(&key).await.unwrap();
        let state = restored.state.lock().unwrap();
        let service = &state.services[&key];
        assert_eq!(service.tasks.as_slice(), original_only);
        assert!(service.deployment_ready);
    }
    check_durable_definition(previous).await;
    let accepted = call(
        &restored,
        "UpdateService",
        update_revision("service-worker:2"),
    )
    .await;
    call(
        &restored,
        "StopTask",
        json!({"cluster": "placement", "task": blocker}),
    )
    .await;
    {
        let _guard = restored.reconcile_lock.lock().await;
        restored.reconcile_service(&key).await.unwrap();
        restored.reconcile_service(&key).await.unwrap();
        let state = restored.state.lock().unwrap();
        assert_eq!(state.tasks[&(key.0.clone(), original)].status, "STOPPED");
        let [replacement] = state.services[&key].tasks.as_slice() else {
            panic!("expected exactly one replacement");
        };
        assert_eq!(
            &json!(state.tasks[&(key.0.clone(), replacement.clone())].definition),
            revision_arn
        );
    }
    let replay = call(
        &restored,
        "UpdateService",
        update_revision("service-worker:2"),
    )
    .await;
    assert_eq!(
        replay["service"]["deployments"][0]["id"],
        accepted["service"]["deployments"][0]["id"]
    );
    assert_eq!(
        replay["service"]["deployments"][0]["rolloutState"],
        "COMPLETED"
    );

    let _guard = restored.reconcile_lock.lock().await;
    let (running, mut stopped) = {
        let state = restored.state.lock().unwrap();
        let running = (key.0.clone(), state.services[&key].tasks[0].clone());
        let task = state.tasks[&running].clone();
        (running, task)
    };
    stopped.status = "STOPPED".into();
    for index in 0..36 {
        let arn = format!("{}-stopped-{index}", running.1);
        stopped.started_at = std::time::Instant::now();
        restored
            .publish_ec2_status(&key.0, &arn, &mut stopped)
            .await
            .unwrap();
    }
    {
        let state = restored.state.lock().unwrap();
        assert_eq!(
            state
                .tasks
                .values()
                .filter(|task| task.service_name.as_deref() == Some("replica"))
                .count(),
            33,
            "retain 32 stopped tasks plus the running task"
        );
        assert_eq!(state.tasks[&running].status, "RUNNING");
        assert!(state
            .tasks
            .contains_key(&(key.0.clone(), format!("{}-stopped-35", running.1))));
        assert!(!state
            .tasks
            .contains_key(&(key.0.clone(), format!("{}-stopped-0", running.1))));
    }
    {
        let mut state = restored.state.lock().unwrap();
        state.tasks.get_mut(&running).unwrap().status = "STOPPING".into();
        let service = state.services.get_mut(&key).unwrap();
        service.desired = 0;
        service.deployment_ready = true;
        let projection = service_value(&state, &key.0, &state.services[&key]);
        assert_eq!(projection["runningCount"], 0);
        assert_eq!(projection["deployments"][0]["rolloutState"], "IN_PROGRESS");
    }
    let persisted = tokio::task::spawn_blocking(move || store.restore().unwrap())
        .await
        .unwrap();
    assert_eq!(persisted.tasks.len(), 1);
    assert_eq!(persisted.tasks[&(key.0.clone(), blocker)].status, "STOPPED");
}
