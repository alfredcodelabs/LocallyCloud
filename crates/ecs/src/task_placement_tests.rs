//! Verify a standalone EC2 task keeps capacity until runtime confirms cleanup.
use super::*;
use locallycloud_core::integration::ecs::{
    ContainerInstanceVerificationError, VerifiedContainerInstance,
};

const ACCOUNT: &str = "111122223333";
const REGION: &str = "us-east-1";
const SUBNET: &str = "subnet-placement";

#[derive(Default)]
struct Runtime {
    tasks: Mutex<HashMap<String, TaskRuntimeStatus>>,
}

#[async_trait]
impl ContainerInstanceRuntime for Runtime {
    async fn verify_registration(
        &self,
        _: &ServiceRequest,
        _: &str,
        _: &str,
    ) -> Result<VerifiedContainerInstance, ContainerInstanceVerificationError> {
        Ok(VerifiedContainerInstance {
            instance_id: "i-placement".into(),
            boot_id: "current-boot".into(),
            cpu_units: 1024,
            memory_mib: 768,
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
    ) -> bool {
        self.is_connected(account, region, &placement.instance_id, &placement.boot_id)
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

    async fn start(&self, task: &TaskLaunch) -> Result<TaskNetworkInfo, String> {
        assert_eq!(task.ec2.as_ref().unwrap().instance_id, "i-placement");
        assert_eq!(task.port, TaskLaunch::NO_APPLICATION_PORT);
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
    ) -> Result<Option<TaskNetworkBinding>, String> {
        assert!(task.ec2.is_some());
        assert!(task.subnets.is_empty() && task.security_groups.is_empty());
        self.tasks
            .lock()
            .unwrap()
            .insert(task.task_id.clone(), TaskRuntimeStatus::Running);
        Ok(host_port.map(|port| TaskNetworkBinding {
            host_port: if port == 0 { 49152 } else { port },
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
    let instance_arn = &registration["containerInstance"]["containerInstanceArn"];
    for (family, host_port) in [("reserved", 12345), ("static", 18080), ("dynamic", 0)] {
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
    assert!(runtime.tasks.lock().unwrap().is_empty());

    let started = call(&handler, "RunTask", launch("static", "first")).await;
    let task = &started["tasks"][0];
    let task_arn = &task["taskArn"];
    assert_eq!(task["attachments"], json!([]));
    assert_eq!(
        task["containers"][0]["networkBindings"][0]["hostPort"],
        18080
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
    assert_eq!(ports["stringSetValue"], json!(["12345", "18080"]));

    call(
        &handler,
        "StopTask",
        json!({"cluster": "placement", "task": task_arn}),
    )
    .await;
    let restarted = call(&handler, "RunTask", launch("static", "next")).await;
    assert_eq!(
        restarted["tasks"][0]["containers"][0]["networkBindings"][0]["hostPort"],
        18080
    );
}
