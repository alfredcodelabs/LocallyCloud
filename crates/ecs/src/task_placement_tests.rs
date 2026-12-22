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
