//! Native lifecycle events. Contract: https://docs.aws.amazon.com/lambda/latest/dg/monitoring-eventbridge-function-state.html

use axum::body::to_bytes;
use locallycloud_core::integration::delivery::{CrossServiceCall, DeliveryEngine};
use locallycloud_core::integration::identity::CallerIdentity;
use locallycloud_state::StateCipher;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use super::*;

/// Emulator safeguard: a full outbox rejects the metadata transaction without losing events.
const MAX_PENDING_STATE_EVENTS: i64 = 10_000;
const MAX_PUT_EVENTS_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StateEvent {
    pub(crate) id: String,
    account: String,
    region: String,
    resource: String,
    detail_type: String,
    detail: Value,
    timestamp: i64,
}

fn transition(req: &ServiceRequest) -> Option<(&'static str, &'static str, bool)> {
    let segments = req
        .uri
        .path()
        .trim_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    let transition = match (&req.method, segments.as_slice()) {
        (&Method::POST, ["2015-03-31", "functions"]) => {
            ("CreateFunction", "Event Function Version Activated", false)
        }
        (&Method::POST, ["2015-03-31", "functions", _, "versions"]) => {
            ("PublishVersion", "Event Function Version Activated", false)
        }
        (&Method::PUT, ["2015-03-31", "functions", _, "code"]) => (
            "UpdateFunctionCode",
            "Event Function Version Updated",
            false,
        ),
        (&Method::PUT, ["2015-03-31", "functions", _, "configuration"]) => (
            "UpdateFunctionConfiguration",
            "Event Function Version Updated",
            false,
        ),
        (&Method::DELETE, ["2015-03-31", "functions", _]) => {
            ("DeleteFunction", "Event Function Version Deleted", true)
        }
        _ => return None,
    };
    Some(transition)
}

impl StateEvent {
    pub(crate) fn is_lifecycle(req: &ServiceRequest) -> bool {
        transition(req).is_some()
    }

    /// Only completed transitions are emitted: native creation/updates finish synchronously.
    pub(crate) fn from_result(
        req: &ServiceRequest,
        response: &(u16, Option<Value>),
        before: Option<&Value>,
    ) -> Vec<Self> {
        if !(200..300).contains(&response.0) {
            return Vec::new();
        }
        let Some((action, detail_type, deleting)) = transition(req) else {
            return Vec::new();
        };
        let Some(configuration) = (if deleting {
            before
        } else {
            response.1.as_ref()
        }) else {
            return Vec::new();
        };
        let Some(arn) = configuration.get("FunctionArn").and_then(Value::as_str) else {
            return Vec::new();
        };
        let resource = if deleting {
            arn.to_string()
        } else {
            let Some(version) = configuration.get("Version").and_then(Value::as_str) else {
                return Vec::new();
            };
            if arn.rsplit(':').next() == Some(version) {
                arn.to_string()
            } else {
                format!("{arn}:{version}")
            }
        };
        let mut detail = json!({"action":action,"revisionId":Uuid::new_v4().to_string()});
        for (input, output) in [
            ("State", "state"),
            ("StateReason", "stateReason"),
            ("StateReasonCode", "stateReasonCode"),
            ("LastUpdateStatus", "lastUpdateStatus"),
            ("LastUpdateStatusReasonCode", "lastUpdateStatusReasonCode"),
        ] {
            if !deleting {
                if let Some(value) = configuration.get(input).filter(|value| !value.is_null()) {
                    detail[output] = value.clone();
                }
            }
        }
        vec![Self {
            id: Uuid::new_v4().to_string(),
            account: req.account_id.clone(),
            region: req.region.clone(),
            resource,
            detail_type: detail_type.into(),
            detail,
            timestamp: OffsetDateTime::now_utc().unix_timestamp(),
        }]
    }

    pub(crate) fn deleted(account: &str, region: &str, configuration: &Value) -> Vec<Self> {
        let request = ServiceRequest {
            method: Method::DELETE,
            uri: "/2015-03-31/functions/deleted".parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            account_id: account.into(),
            region: region.into(),
            request_id: String::new(),
        };
        Self::from_result(&request, &(204, None), Some(configuration))
    }

    pub(crate) async fn deliver(&self, registry: &ServiceRegistry) -> bool {
        let Some(dispatcher) = registry.internal_dispatcher() else {
            return false;
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSEvents.PutEvents"),
        );
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/x-amz-json-1.1"),
        );
        for (key, value) in [
            ("authorization", format!("AWS4-HMAC-SHA256 Credential=internal/19700101/{}/events/aws4_request, SignedHeaders=host, Signature=internal", self.region)),
            ("x-locallycloud-source-arn", self.resource.clone()),
            ("x-locallycloud-source-account", self.account.clone()),
        ] {
            let Ok(value) = HeaderValue::from_str(&value) else { return false; };
            headers.insert(key, value);
        }
        let Ok(uri) = "/".parse() else {
            return false;
        };
        let response = DeliveryEngine::new(dispatcher)
            .deliver_sync(CrossServiceCall {
                source_service: ServiceName::new("lambda"),
                account_id: self.account.clone(),
                region: self.region.clone(),
                method: Method::POST,
                uri,
                headers,
                body: Bytes::from(
                    json!({"Entries":[{
                        "Source":"aws.lambda", "DetailType":self.detail_type,
                        "Detail":self.detail.to_string(), "Resources":[self.resource],
                        "Time":self.timestamp, "EventBusName":"default",
                    }]})
                    .to_string(),
                ),
                identity: CallerIdentity::ServicePrincipal {
                    service: "lambda".into(),
                },
                correlation: CorrelationContext::root(),
                pattern: None,
            })
            .await;
        if !response.status().is_success() {
            return false;
        }
        let Ok(body) = to_bytes(response.into_body(), MAX_PUT_EVENTS_RESPONSE_BYTES).await else {
            return false;
        };
        serde_json::from_slice::<Value>(&body)
            .ok()
            .is_some_and(|value| {
                value.get("FailedEntryCount").and_then(Value::as_u64) == Some(0)
                    && value
                        .get("Entries")
                        .and_then(Value::as_array)
                        .is_some_and(|entries| {
                            entries.len() == 1
                                && entries
                                    .first()
                                    .and_then(|entry| entry.get("EventId"))
                                    .and_then(Value::as_str)
                                    .is_some()
                        })
            })
    }
}

pub(crate) fn initialize(connection: &Connection) -> Result<(), LambdaError> {
    connection.execute_batch("CREATE TABLE IF NOT EXISTS lambda_state_events(id TEXT PRIMARY KEY,account TEXT NOT NULL,region TEXT NOT NULL,payload BLOB NOT NULL)")
        .map_err(crate::persistence::state_error)
}

/// The caller owns the same transaction that commits the function mutation.
pub(crate) fn enqueue(
    connection: &Connection,
    cipher: &StateCipher,
    events: &[StateEvent],
) -> Result<(), LambdaError> {
    if events.is_empty() {
        return Ok(());
    }
    let pending: i64 = connection
        .query_row("SELECT COUNT(*) FROM lambda_state_events", [], |row| {
            row.get(0)
        })
        .map_err(crate::persistence::state_error)?;
    if pending.saturating_add(events.len() as i64) > MAX_PENDING_STATE_EVENTS {
        return Err(crate::persistence::state_error(
            "Lambda state event outbox is full",
        ));
    }
    for event in events {
        let plain = zeroize::Zeroizing::new(
            serde_json::to_vec(event).map_err(crate::persistence::state_error)?,
        );
        let payload = cipher
            .seal(
                &[
                    "lambda-state-event",
                    &event.account,
                    &event.region,
                    &event.id,
                ],
                &plain,
            )
            .map_err(crate::persistence::state_error)?;
        connection
            .execute(
                "INSERT INTO lambda_state_events(id,account,region,payload) VALUES(?1,?2,?3,?4)",
                params![event.id, event.account, event.region, payload],
            )
            .map_err(crate::persistence::state_error)?;
    }
    Ok(())
}

pub(crate) fn oldest(
    connection: &Connection,
    cipher: &StateCipher,
) -> Result<Option<StateEvent>, LambdaError> {
    let row: Option<(String, String, String, Vec<u8>)> = connection
        .query_row(
            "SELECT id,account,region,payload FROM lambda_state_events ORDER BY rowid LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(crate::persistence::state_error)?;
    row.map(|(id, account, region, payload)| {
        let plain = cipher
            .open(&["lambda-state-event", &account, &region, &id], &payload)
            .map_err(crate::persistence::state_error)?;
        serde_json::from_slice(&plain).map_err(crate::persistence::state_error)
    })
    .transpose()
}

pub(crate) fn remove(connection: &Connection, id: &str) -> Result<(), LambdaError> {
    connection
        .execute("DELETE FROM lambda_state_events WHERE id=?1", [id])
        .map_err(crate::persistence::state_error)?;
    Ok(())
}

#[derive(Default)]
struct WorkerState {
    running: bool,
    requested: bool,
    shutdown: bool,
}

pub(crate) struct StateEventWorker {
    state: Mutex<WorkerState>,
    memory: Mutex<std::collections::VecDeque<StateEvent>>,
    wake: tokio::sync::Notify,
    stopped: tokio::sync::Notify,
    retry_interval: Mutex<Duration>,
    delivery_timeout: Mutex<Duration>,
}

impl Default for StateEventWorker {
    fn default() -> Self {
        Self {
            state: Mutex::new(WorkerState::default()),
            memory: Mutex::new(std::collections::VecDeque::new()),
            wake: tokio::sync::Notify::new(),
            stopped: tokio::sync::Notify::new(),
            delivery_timeout: Mutex::new(Duration::from_millis(
                crate::config::DEFAULT_STATE_EVENTS_DELIVERY_TIMEOUT_MS,
            )),
            retry_interval: Mutex::new(Duration::from_millis(
                crate::config::DEFAULT_STATE_EVENTS_RETRY_INTERVAL_MS,
            )),
        }
    }
}

impl StateEventWorker {
    pub(crate) fn ensure_memory_capacity(&self) -> Result<(), LambdaError> {
        if self.memory.lock().unwrap().len() >= MAX_PENDING_STATE_EVENTS as usize {
            return Err(crate::persistence::state_error(
                "Lambda state event outbox is full",
            ));
        }
        Ok(())
    }

    pub(crate) fn enqueue_memory(&self, events: Vec<StateEvent>) {
        self.memory.lock().unwrap().extend(events);
    }

    async fn next_event(
        &self,
        persistence: &Option<Arc<crate::persistence::LambdaPersistence>>,
    ) -> Result<Option<StateEvent>, LambdaError> {
        match persistence {
            Some(persistence) => {
                let pending = persistence.clone();
                tokio::task::spawn_blocking(move || pending.next_state_event())
                    .await
                    .map_err(crate::persistence::state_error)?
            }
            None => Ok(self.memory.lock().unwrap().front().cloned()),
        }
    }

    pub(crate) fn set_delivery_timeout(&self, timeout: Duration) {
        *self.delivery_timeout.lock().unwrap() = timeout;
    }

    async fn retry_delay(&self) {
        let delay = *self.retry_interval.lock().unwrap();
        tokio::select! {
            _ = tokio::time::sleep(delay) => {},
            _ = self.wake.notified() => {},
        }
    }

    pub(crate) fn set_retry_interval(&self, interval: Duration) {
        *self.retry_interval.lock().unwrap() = interval;
    }

    pub(crate) async fn shutdown(&self) {
        self.state.lock().unwrap().shutdown = true;
        self.wake.notify_one();
        loop {
            let stopped = self.stopped.notified();
            tokio::pin!(stopped);
            stopped.as_mut().enable();
            if !self.state.lock().unwrap().running {
                break;
            }
            stopped.await;
        }
    }

    pub(crate) fn kick(
        self: &Arc<Self>,
        persistence: Option<Arc<crate::persistence::LambdaPersistence>>,
        registry: Weak<ServiceRegistry>,
    ) {
        {
            let mut state = self.state.lock().unwrap();
            if state.shutdown {
                return;
            }
            state.requested = true;
            if state.running {
                return;
            }
            state.running = true;
        }
        let worker = self.clone();
        tokio::spawn(async move {
            let mut read_failure_reported = false;
            loop {
                if worker.state.lock().unwrap().shutdown {
                    break;
                }
                let event = match worker.next_event(&persistence).await {
                    Ok(Some(event)) => {
                        read_failure_reported = false;
                        event
                    }
                    Ok(None) => {
                        // The queue and idle transition share the kick gate: a concurrent
                        // commit either requests this worker's recheck or starts its successor.
                        let mut state = worker.state.lock().unwrap();
                        if state.requested {
                            state.requested = false;
                            continue;
                        }
                        state.running = false;
                        worker.stopped.notify_waiters();
                        return;
                    }
                    _ => {
                        if !read_failure_reported {
                            tracing::warn!(
                                service = "lambda",
                                operation = "PublishStateEvent",
                                cause_code = "state_event_read_failed",
                                "Lambda state event outbox read failed"
                            );
                            read_failure_reported = true;
                        }
                        worker.retry_delay().await;
                        continue;
                    }
                };
                let delivery_timeout = *worker.delivery_timeout.lock().unwrap();
                let delivered = match registry.upgrade() {
                    Some(registry) => {
                        tokio::time::timeout(delivery_timeout, event.deliver(&registry))
                            .await
                            .unwrap_or(false)
                    }
                    None => break,
                };
                if delivered {
                    let acknowledged = match &persistence {
                        Some(persistence) => {
                            let pending = persistence.clone();
                            let id = event.id;
                            matches!(
                                tokio::task::spawn_blocking(
                                    move || pending.acknowledge_state_event(&id)
                                )
                                .await,
                                Ok(Ok(()))
                            )
                        }
                        None => {
                            worker.memory.lock().unwrap().pop_front();
                            true
                        }
                    };
                    if acknowledged {
                        continue;
                    }
                    tracing::warn!(
                        service = "lambda",
                        operation = "PublishStateEvent",
                        cause_code = "state_event_ack_failed",
                        "Lambda state event acknowledgement failed; delivery may repeat"
                    );
                }
                worker.retry_delay().await;
            }
            worker.state.lock().unwrap().running = false;
            worker.stopped.notify_waiters();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: Method, path: &str) -> ServiceRequest {
        ServiceRequest {
            method,
            uri: path.parse().unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::new(),
            account_id: "123456789012".into(),
            region: "eu-west-1".into(),
            request_id: "state-event-test".into(),
        }
    }

    fn configuration() -> Value {
        json!({"FunctionArn":"arn:aws:lambda:eu-west-1:123456789012:function:orders", "Version":"$LATEST", "State":"Active", "LastUpdateStatus":"Successful"})
    }

    fn package() -> String {
        use std::io::Write;
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file("index.js", zip::write::SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"exports.handler=async()=>42").unwrap();
        base64::engine::general_purpose::STANDARD.encode(writer.finish().unwrap().into_inner())
    }

    #[test]
    fn completed_transitions_use_owner_qualified_resource_and_unique_revisions() {
        let req = request(Method::POST, "/2015-03-31/functions");
        let created = StateEvent::from_result(&req, &(201, Some(configuration())), None).remove(0);
        assert_eq!(created.detail_type, "Event Function Version Activated");
        assert_eq!(
            created.resource,
            "arn:aws:lambda:eu-west-1:123456789012:function:orders:$LATEST"
        );
        assert_eq!(created.detail["action"], "CreateFunction");
        assert_eq!(created.detail["state"], "Active");
        assert_eq!(created.detail["lastUpdateStatus"], "Successful");
        assert!(created.detail.get("stateReason").is_none());
        let updated = StateEvent::from_result(
            &request(Method::PUT, "/2015-03-31/functions/orders/configuration"),
            &(200, Some(configuration())),
            None,
        )
        .remove(0);
        assert_eq!(updated.detail_type, "Event Function Version Updated");
        assert_ne!(created.detail["revisionId"], updated.detail["revisionId"]);
        let deleted = StateEvent::deleted(&req.account_id, &req.region, &configuration()).remove(0);
        assert_eq!(deleted.resource, configuration()["FunctionArn"]);
        assert_eq!(deleted.detail_type, "Event Function Version Deleted");
        assert!(StateEvent::from_result(&req, &(400, Some(configuration())), None).is_empty());
        assert!(StateEvent::from_result(
            &request(Method::POST, "/2015-03-31/functions/orders/invocations"),
            &(200, Some(configuration())),
            None
        )
        .is_empty());
    }

    #[test]
    fn encrypted_outbox_rolls_back_and_preserves_revision_across_reload() {
        let mut connection = Connection::open_in_memory().unwrap();
        initialize(&connection).unwrap();
        let cipher = StateCipher::with_key(&[0x42; 32]);
        let event = StateEvent::from_result(
            &request(Method::POST, "/2015-03-31/functions"),
            &(201, Some(configuration())),
            None,
        )
        .remove(0);
        {
            let transaction = connection.transaction().unwrap();
            enqueue(&transaction, &cipher, std::slice::from_ref(&event)).unwrap();
            assert!(oldest(&transaction, &cipher).unwrap().is_some());
            // A failed metadata write drops the enclosing transaction as well as its event.
        }
        assert!(oldest(&connection, &cipher).unwrap().is_none());
        enqueue(&connection, &cipher, std::slice::from_ref(&event)).unwrap();
        let stored: Vec<u8> = connection
            .query_row("SELECT payload FROM lambda_state_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(!stored
            .windows(b"orders".len())
            .any(|bytes| bytes == b"orders"));
        assert!(oldest(&connection, &StateCipher::with_key(&[0x43; 32])).is_err());
        let restored = oldest(&connection, &cipher).unwrap().unwrap();
        assert_eq!(restored.id, event.id);
        assert_eq!(restored.detail, event.detail);
        remove(&connection, &event.id).unwrap();
        assert!(oldest(&connection, &cipher).unwrap().is_none());
    }

    #[test]
    fn metadata_and_events_commit_or_roll_back_together_including_delete() {
        let root = std::env::temp_dir().join(format!("lambda-state-events-{}", Uuid::new_v4()));
        let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence = crate::persistence::LambdaPersistence::with_cipher(
            db.clone(),
            StateCipher::with_key(&[0x51; 32]),
        )
        .unwrap();
        let staged = FunctionStore::new();
        let input = json!({"FunctionName":"orders","Runtime":"nodejs22.x","Handler":"index.handler","Role":"arn:aws:iam::123456789012:role/executor","Code":{"ZipFile":package()}});
        let response = crate::control_plane::create_function(
            &staged,
            "eu-west-1",
            "123456789012",
            &input,
            None,
        )
        .unwrap();
        let original = FunctionStore::new();
        let events = StateEvent::from_result(
            &request(Method::POST, "/2015-03-31/functions"),
            &response,
            None,
        );
        db.connection().unwrap().execute_batch("CREATE TRIGGER reject_create BEFORE INSERT ON lambda_entities BEGIN SELECT RAISE(ABORT, 'test rejection'); END;").unwrap();
        assert!(persistence
            .commit_function_with_events(
                &original,
                &staged,
                "123456789012",
                "eu-west-1",
                "orders",
                &events
            )
            .is_err());
        assert!(original
            .get("123456789012", "eu-west-1", "orders")
            .is_none());
        assert!(persistence.next_state_event().unwrap().is_none());
        db.connection()
            .unwrap()
            .execute_batch("DROP TRIGGER reject_create;")
            .unwrap();
        persistence
            .commit_function_with_events(
                &original,
                &staged,
                "123456789012",
                "eu-west-1",
                "orders",
                &events,
            )
            .unwrap();
        let first = persistence.next_state_event().unwrap().unwrap();
        assert_eq!(first.detail_type, "Event Function Version Activated");
        db.connection().unwrap().execute_batch("CREATE TRIGGER reject_delete BEFORE DELETE ON lambda_entities BEGIN SELECT RAISE(ABORT, 'test rejection'); END;").unwrap();
        assert!(persistence
            .delete_function("123456789012", "eu-west-1", "orders")
            .is_err());
        let mut connection = db.connection().unwrap();
        let pending: i64 = connection
            .query_row("SELECT COUNT(*) FROM lambda_state_events", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(pending, 1);
        connection
            .execute_batch("DROP TRIGGER reject_delete;")
            .unwrap();
        let acknowledgement = db.connection().unwrap();
        acknowledgement.execute_batch("BEGIN IMMEDIATE").unwrap();
        remove(&acknowledgement, &first.id).unwrap();

        // Commit the acknowledgement when deletion requests the WAL writer. A deferred
        // transaction has already read the old snapshot and cannot upgrade its lock.
        connection
            .busy_handler(Some(move |attempt| {
                attempt == 0 && acknowledgement.execute_batch("COMMIT").is_ok()
            }))
            .unwrap();
        persistence
            .delete_function_on(&mut connection, "123456789012", "eu-west-1", "orders")
            .unwrap();
        assert!(persistence
            .delete_function("123456789012", "eu-west-1", "orders")
            .is_err());
        assert_eq!(
            persistence.next_state_event().unwrap().unwrap().detail_type,
            "Event Function Version Deleted"
        );
        drop(connection);
        std::fs::remove_dir_all(root).unwrap();
    }

    async fn json_call(
        registry: &Arc<ServiceRegistry>,
        service: &str,
        target: &str,
        body: Value,
    ) -> Value {
        let handler = registry.native_handler(&ServiceName::new(service)).unwrap();
        let mut req = request(Method::POST, "/");
        req.headers
            .insert("x-amz-target", HeaderValue::from_str(target).unwrap());
        req.body = Bytes::from(body.to_string());
        let response = handler.handle(req).await;
        assert!(response.status().is_success());
        serde_json::from_slice(
            &to_bytes(response.into_body(), MAX_PUT_EVENTS_RESPONSE_BYTES)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    async fn configure_target(registry: &Arc<ServiceRegistry>) -> String {
        locallycloud_eventbridge::register(registry);
        locallycloud_sqs::register(registry);
        let queue = json_call(
            registry,
            "sqs",
            "AmazonSQS.CreateQueue",
            json!({"QueueName":"lambda-lifecycle"}),
        )
        .await;
        json_call(
            registry,
            "events",
            "AWSEvents.PutRule",
            json!({"Name":"lambda-state","EventPattern":r#"{"source":["aws.lambda"]}"#}),
        )
        .await;
        json_call(registry,"events","AWSEvents.PutTargets",json!({"Rule":"lambda-state","Targets":[{"Id":"queue","Arn":"arn:aws:sqs:eu-west-1:123456789012:lambda-lifecycle"}]})).await;
        queue["QueueUrl"].as_str().unwrap().to_owned()
    }

    async fn create_via_handler(handler: &LambdaHandler) -> Response {
        let mut req = request(Method::POST, "/2015-03-31/functions");
        req.body = Bytes::from(json!({"FunctionName":"orders","Runtime":"nodejs22.x","Handler":"index.handler","Role":"arn:aws:iam::123456789012:role/executor","Code":{"ZipFile":package()}}).to_string());
        handler.handle(req).await
    }

    async fn receive_event(registry: &Arc<ServiceRegistry>, queue: &str) -> Value {
        let response = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let result = json_call(
                    registry,
                    "sqs",
                    "AmazonSQS.ReceiveMessage",
                    json!({"QueueUrl":queue,"WaitTimeSeconds":1}),
                )
                .await;
                if let Some(message) = result["Messages"]
                    .as_array()
                    .and_then(|messages| messages.first())
                {
                    return serde_json::from_str::<Value>(message["Body"].as_str().unwrap())
                        .unwrap();
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(response["source"], "aws.lambda");
        assert_eq!(response["region"], "eu-west-1");
        assert_eq!(response["account"], "123456789012");
        response
    }

    async fn received_event(registry: &Arc<ServiceRegistry>, queue: &str) -> Value {
        let response = receive_event(registry, queue).await;
        assert_eq!(response["detail-type"], "Event Function Version Activated");
        assert_eq!(
            response["resources"],
            json!(["arn:aws:lambda:eu-west-1:123456789012:function:orders:$LATEST"])
        );
        assert_eq!(response["detail"]["action"], "CreateFunction");
        response
    }

    #[tokio::test]
    async fn real_native_lifecycle_delivery_and_public_source_forgery_negative_control() {
        let registry = ServiceRegistry::with_known_services();
        let queue = configure_target(&registry).await;
        let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
        handler.set_state_events_retry_interval(Duration::from_millis(1));
        assert_eq!(create_via_handler(&handler).await.status(), 201);
        received_event(&registry, &queue).await;
        handler.state_events.shutdown().await;
        // Core must strip the forged internal producer headers on public ingress.
        let mut req = request(Method::POST, "/");
        req.headers.insert(
            "x-amz-target",
            HeaderValue::from_static("AWSEvents.PutEvents"),
        );
        for (key, value) in [
            ("x-locallycloud-verified-internal-scope", "1"),
            ("x-locallycloud-caller-principal", "lambda.amazonaws.com"),
            (
                "x-locallycloud-source-arn",
                "arn:aws:lambda:eu-west-1:123456789012:function:orders:$LATEST",
            ),
            ("x-locallycloud-source-account", "123456789012"),
        ] {
            req.headers.insert(key, HeaderValue::from_static(value));
        }
        let body = json!({"Entries":[{"Source":"aws.lambda","DetailType":"Event Function Version Activated","Detail":"{}"}]}).to_string();
        let response = registry
            .internal_dispatcher()
            .unwrap()
            .dispatch(
                &req.method,
                &req.uri,
                &req.headers,
                Bytes::from(body),
                &req.request_id,
            )
            .await;
        let body: Value = serde_json::from_slice(
            &to_bytes(response.into_body(), MAX_PUT_EVENTS_RESPONSE_BYTES)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body["FailedEntryCount"], 1);
        assert_eq!(
            body["Entries"][0]["ErrorCode"],
            "NotAuthorizedForSourceException"
        );
    }

    #[tokio::test]
    async fn persistent_outbox_delivers_after_restart_when_eventbridge_recovers() {
        let root = std::env::temp_dir().join(format!("lambda-state-restart-{}", Uuid::new_v4()));
        let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            crate::persistence::LambdaPersistence::with_cipher(
                db.clone(),
                StateCipher::with_key(&[0x61; 32]),
            )
            .unwrap(),
        );
        let registry = ServiceRegistry::with_known_services();
        locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
        let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
        handler
            .initialize_state(db.clone(), persistence.clone())
            .unwrap();
        assert_eq!(create_via_handler(&handler).await.status(), 201);
        handler.state_events.shutdown().await;
        let before = persistence.next_state_event().unwrap().unwrap();
        drop(handler);
        let queue = configure_target(&registry).await;
        let restored = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
        let restored_persistence = Arc::new(
            crate::persistence::LambdaPersistence::with_cipher(
                db.clone(),
                StateCipher::with_key(&[0x61; 32]),
            )
            .unwrap(),
        );
        restored
            .initialize_state(db, restored_persistence.clone())
            .unwrap();
        restored.state_events.kick(
            Some(restored_persistence.clone()),
            Arc::downgrade(&registry),
        );
        let received = received_event(&registry, &queue).await;
        assert_eq!(
            received["detail"]["revisionId"],
            before.detail["revisionId"]
        );
        tokio::time::timeout(Duration::from_secs(5), async {
            while restored_persistence.next_state_event().unwrap().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        restored.state_events.shutdown().await;
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    #[tokio::test]
    async fn disconnected_metadata_request_still_starts_committed_event_delivery() {
        let root = std::env::temp_dir().join(format!("lambda-cancel-event-{}", Uuid::new_v4()));
        let db = Arc::new(locallycloud_state::StateDb::open(root.join("state.sqlite3")).unwrap());
        let persistence = Arc::new(
            crate::persistence::LambdaPersistence::with_cipher(
                db.clone(),
                StateCipher::with_key(&[0x62; 32]),
            )
            .unwrap(),
        );
        let registry = ServiceRegistry::with_known_services();
        let queue = configure_target(&registry).await;
        let handler = Arc::new(LambdaHandler::with_parts(Arc::downgrade(&registry), None));
        handler.initialize_state(db.clone(), persistence).unwrap();
        for deleting in [false, true] {
            let (locked_tx, locked_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let lock_db = db.clone();
            let locker = tokio::task::spawn_blocking(move || {
                let mut connection = lock_db.connection().unwrap();
                let transaction = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                    .unwrap();
                locked_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
                transaction.commit().unwrap();
            });
            locked_rx.await.unwrap();
            let caller = handler.clone();
            let pending = tokio::spawn(async move {
                if deleting {
                    caller
                        .handle(request(Method::DELETE, "/2015-03-31/functions/orders"))
                        .await
                } else {
                    create_via_handler(&caller).await
                }
            });
            // The request yields to its commit worker while retaining metadata admission.
            tokio::time::timeout(Duration::from_secs(5), async {
                while handler.metadata_gate.try_lock().is_ok() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            pending.abort();
            assert!(pending.await.unwrap_err().is_cancelled());
            assert!(handler.metadata_gate.try_lock().is_err());
            release_tx.send(()).unwrap();
            locker.await.unwrap();
            if deleting {
                let event = receive_event(&registry, &queue).await;
                assert_eq!(event["detail-type"], "Event Function Version Deleted");
                assert_eq!(event["detail"]["action"], "DeleteFunction");
            } else {
                received_event(&registry, &queue).await;
            }
            assert_eq!(
                handler
                    .store
                    .get("123456789012", "eu-west-1", "orders")
                    .is_some(),
                !deleting
            );
        }
        handler.state_events.shutdown().await;
        tokio::fs::remove_dir_all(root).await.unwrap();
    }

    struct BlockedDelivery;
    #[async_trait]
    impl NativeHandler for BlockedDelivery {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn in_memory_outbox_retries_after_timeout_and_shutdown_is_bounded() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("events"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("AWSEvents")),
            Arc::new(BlockedDelivery),
        );
        locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
        let handler = LambdaHandler::with_parts(Arc::downgrade(&registry), None);
        handler.set_state_events_retry_interval(Duration::from_millis(1));
        handler.set_state_events_delivery_timeout(Duration::from_millis(5));
        assert_eq!(create_via_handler(&handler).await.status(), 201);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(handler.state_events.memory.lock().unwrap().len(), 1);
        let queue = configure_target(&registry).await;
        received_event(&registry, &queue).await;
        tokio::time::timeout(Duration::from_secs(1), handler.state_events.shutdown())
            .await
            .unwrap();
        assert!(handler.state_events.memory.lock().unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_does_not_lose_worker_completion_notification() {
        for _ in 0..128 {
            let worker = Arc::new(StateEventWorker::default());
            worker.kick(None, Weak::new());
            tokio::time::timeout(Duration::from_secs(1), worker.shutdown())
                .await
                .unwrap();
            assert!(!worker.state.lock().unwrap().running);
        }
    }

    struct EntryFailure;
    #[async_trait]
    impl NativeHandler for EntryFailure {
        async fn handle(&self, _request: ServiceRequest) -> Response {
            Response::builder()
                .status(200)
                .body(Body::from(
                    json!({"FailedEntryCount":1,"Entries":[{"ErrorCode":"InternalFailure"}]})
                        .to_string(),
                ))
                .unwrap()
        }
    }

    #[tokio::test]
    async fn put_events_http_success_with_entry_failure_is_not_acknowledged() {
        let registry = ServiceRegistry::with_known_services();
        registry.register_native(
            ServiceName::new("events"),
            ServiceMetadata::new(AwsProtocol::Json11, Some("AWSEvents")),
            Arc::new(EntryFailure),
        );
        locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
        let event = StateEvent::from_result(
            &request(Method::POST, "/2015-03-31/functions"),
            &(201, Some(configuration())),
            None,
        )
        .remove(0);
        assert!(!event.deliver(&registry).await);
    }
}
