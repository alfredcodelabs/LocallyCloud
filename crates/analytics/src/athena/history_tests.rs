//! Durable-history guarantees through the service and its SQLite commit boundary.
use super::*;
use locallycloud_state::{StateCipher, StateDb};
use std::path::PathBuf;

const OWNER: &str = "111122223333";
const REGION: &str = "us-east-1";
const GROUP: &str = "history";

async fn fixture() -> (PathBuf, Arc<StateDb>) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-state")
        .join(format!("athena-history-test-{}", Uuid::new_v4()));
    let path = root.join("state.sqlite3");
    let db = tokio::task::spawn_blocking(move || Arc::new(StateDb::open(path).unwrap()))
        .await
        .unwrap();
    (root, db)
}

async fn restore(db: Arc<StateDb>) -> (Arc<ServiceRegistry>, AthenaHandler) {
    let state = tokio::task::spawn_blocking(move || {
        Arc::new(
            crate::state::AnalyticsState::with_state(db, StateCipher::with_key(&[39; 32])).unwrap(),
        )
    })
    .await
    .unwrap();
    let registry = ServiceRegistry::with_known_services();
    let handler = AthenaHandler::with_state(state, Arc::downgrade(&registry), None);
    (registry, handler)
}

async fn call(
    handler: &AthenaHandler,
    account: &str,
    region: &str,
    operation: &str,
    body: Value,
) -> Result<Value, AthenaError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(CONTENT_TYPE),
    );
    headers.insert(
        "x-amz-target",
        HeaderValue::from_str(&format!("{TARGET_PREFIX}.{operation}")).unwrap(),
    );
    handler
        .process(&ServiceRequest {
            method: Method::POST,
            uri: Uri::from_static("/"),
            headers,
            body: Bytes::from(body.to_string()),
            account_id: account.into(),
            region: region.into(),
            request_id: "history-test".into(),
        })
        .await
}

async fn group(handler: &AthenaHandler, account: &str, region: &str) {
    call(
        handler,
        account,
        region,
        "CreateWorkGroup",
        json!({"Name":GROUP,"Configuration":{"ManagedQueryResultsConfiguration":{"Enabled":true}}}),
    )
    .await
    .unwrap();
}

async fn completed(handler: &AthenaHandler, id: &str) -> Value {
    for _ in 0..500 {
        let active = handler
            .query(OWNER, REGION, id)
            .unwrap()
            .lock()
            .unwrap()
            .state
            .is_active();
        if !active {
            return call(
                handler,
                OWNER,
                REGION,
                "GetQueryExecution",
                json!({"QueryExecutionId":id}),
            )
            .await
            .unwrap();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let state = handler
        .query(OWNER, REGION, id)
        .unwrap()
        .lock()
        .unwrap()
        .state;
    panic!("query did not reach a terminal state: {state:?}");
}

async fn sql(db: Arc<StateDb>, statement: &'static str) {
    tokio::task::spawn_blocking(move || db.connection().unwrap().execute_batch(statement).unwrap())
        .await
        .unwrap();
}

// Seed an interrupted accepted job without creating an old worker that could survive a handler drop.
async fn seed_active(handler: AthenaHandler, scope: Scope, state: QueryState) -> String {
    tokio::task::spawn_blocking(move || {
        let _gate = handler.lifecycle.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let persistence = history::QueryPersistence::new(
            handler.state.persistence.as_ref().unwrap().clone(),
            scope.clone(),
            handler.lifecycle.clone(),
        );
        let record = QueryRecord {
            lazy_result: false,
            mutation: QueryMutation::None,
            lifecycle: handler.lifecycle.clone(),
            persistence: Some(persistence.clone()),
            id: id.clone(),
            spec: QuerySpec {
                query_string: "SELECT 9 AS proof".into(),
                context: None,
                result_configuration: ResultConfiguration {
                    output_location: String::new(),
                },
                work_group: Some(GROUP.into()),
                engine: workgroups::Engine::V3,
                selected_engine: "Athena engine version 3".into(),
                managed_results: true,
            },
            effective_output_location: S3Location {
                bucket: String::new(),
                key: output_key("", &id),
            },
            state,
            submission_time: now_epoch().unwrap(),
            completion_time: None,
            reason: None,
            failure_kind: None,
            scanned_bytes: 0,
            result: None,
            result_token: Uuid::new_v4().to_string(),
            caller: None,
        };
        persistence.insert(&record, None).unwrap();
        handler.queries.insert(
            QueryKey {
                scope,
                id: id.clone(),
            },
            Arc::new(Mutex::new(record)),
        );
        id
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn list_query_executions_pages_by_workgroup_and_scope_after_restart() {
    let (root, db) = fixture().await;
    let (_registry, handler) = restore(db.clone()).await;
    let other = "999900001111";
    for (account, region) in [(OWNER, REGION), (OWNER, "us-west-2"), (other, REGION)] {
        group(&handler, account, region).await;
    }
    let oldest = seed_active(
        handler.clone(),
        Scope::new(OWNER, REGION),
        QueryState::Queued,
    )
    .await;
    let newest = seed_active(
        handler.clone(),
        Scope::new(OWNER, REGION),
        QueryState::Running,
    )
    .await;
    for (account, region) in [(OWNER, "us-west-2"), (other, REGION)] {
        seed_active(
            handler.clone(),
            Scope::new(account, region),
            QueryState::Queued,
        )
        .await;
    }
    async fn list(
        handler: &AthenaHandler,
        account: &str,
        region: &str,
        input: Value,
    ) -> Result<Value, AthenaError> {
        call(handler, account, region, "ListQueryExecutions", input).await
    }
    let first = list(
        &handler,
        OWNER,
        REGION,
        json!({"WorkGroup":GROUP,"MaxResults":1}),
    )
    .await
    .unwrap();
    assert_eq!(first["QueryExecutionIds"], json!([newest]));
    let token = first["NextToken"].clone();
    assert!(token.is_string());
    drop(handler);
    let (_registry, handler) = restore(db).await;
    let next = json!({"WorkGroup":GROUP,"MaxResults":1,"NextToken":token});
    assert_eq!(
        list(&handler, OWNER, REGION, next.clone()).await.unwrap(),
        json!({"QueryExecutionIds":[oldest]})
    );
    for (account, region, input) in [
        (other, REGION, next.clone()),
        (OWNER, "us-west-2", next),
        (OWNER, REGION, json!({"NextToken":token})),
        (OWNER, REGION, json!({"MaxResults":0})),
        (OWNER, REGION, json!({"MaxResults":51})),
        (OWNER, REGION, json!({"WorkGroup":"missing"})),
        (OWNER, REGION, json!({"NextToken":"invalid"})),
    ] {
        assert!(matches!(
            list(&handler, account, region, input).await,
            Err(AthenaError::InvalidRequest(_))
        ));
    }
    assert_eq!(
        list(&handler, OWNER, REGION, json!({})).await.unwrap(),
        json!({"QueryExecutionIds":[]})
    );
    drop(handler);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn iceberg_commit_conflict_remains_structured_after_restart() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    let id = seed_active(
        handler.clone(),
        Scope::new(OWNER, REGION),
        QueryState::Running,
    )
    .await;
    let record = handler.query(OWNER, REGION, &id).unwrap();
    let WorkerFailure::Failed {
        reason,
        scanned,
        kind,
    } = WorkerFailure::iceberg_commit_conflict(0)
    else {
        panic!("expected a terminal worker error");
    };
    fail_query(&record, reason, scanned, kind).await;
    drop(record);
    drop(handler);
    drop(registry);
    let (_registry, handler) = restore(db.clone()).await;
    let result = call(
        &handler,
        OWNER,
        REGION,
        "GetQueryExecution",
        json!({"QueryExecutionId":id}),
    )
    .await
    .unwrap();
    let status = &result["QueryExecution"]["Status"];
    assert_eq!(status["State"], "FAILED");
    assert_eq!(
        status["AthenaError"],
        json!({
            "ErrorCategory": 2, "ErrorType": 233, "Retryable": false,
            "ErrorMessage": status["StateChangeReason"]
        })
    );
    drop(handler);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn restart_preserves_terminal_queries_tokens_cursors_and_lazy_rows() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    group(&handler, OWNER, REGION).await;
    let token = Uuid::new_v4().to_string();
    let request = json!({"QueryString":"SELECT 1 AS id, '' AS empty, NULL AS missing", "WorkGroup":GROUP,"ClientRequestToken":token});
    let accepted = call(
        &handler,
        OWNER,
        REGION,
        "StartQueryExecution",
        request.clone(),
    )
    .await
    .unwrap();
    let id = accepted["QueryExecutionId"].as_str().unwrap();
    let before = completed(&handler, id).await;
    assert_eq!(before["QueryExecution"]["Status"]["State"], "SUCCEEDED");
    let page = call(
        &handler,
        OWNER,
        REGION,
        "GetQueryResults",
        json!({"QueryExecutionId":id,"MaxResults":1}),
    )
    .await
    .unwrap();
    let cursor = page["NextToken"].as_str().unwrap();
    let tail = call(
        &handler,
        OWNER,
        REGION,
        "GetQueryResults",
        json!({"QueryExecutionId":id,"MaxResults":2,"NextToken":cursor}),
    )
    .await
    .unwrap();
    assert_eq!(
        tail["ResultSet"]["Rows"][0]["Data"],
        json!([{"VarCharValue":"1"},{"VarCharValue":""},{}])
    );
    {
        let record = handler.query(OWNER, REGION, id).unwrap();
        let record = record.lock().unwrap();
        assert!(record.lazy_result);
        assert_eq!(record.result.as_ref().unwrap().rows.len(), 1);
    }
    let failed = call(&handler, OWNER, REGION, "StartQueryExecution", json!({"QueryString":"NOT A SELECT","WorkGroup":GROUP,"ClientRequestToken":Uuid::new_v4().to_string()})).await.unwrap();
    let failed_id = failed["QueryExecutionId"].as_str().unwrap();
    assert_eq!(
        completed(&handler, failed_id).await["QueryExecution"]["Status"]["State"],
        "FAILED"
    );
    drop(handler);
    drop(registry);
    let (registry, restored) = restore(db.clone()).await;
    assert_eq!(
        call(
            &restored,
            OWNER,
            REGION,
            "GetQueryExecution",
            json!({"QueryExecutionId":id})
        )
        .await
        .unwrap(),
        before
    );
    assert_eq!(
        call(
            &restored,
            OWNER,
            REGION,
            "GetQueryResults",
            json!({"QueryExecutionId":id,"MaxResults":2,"NextToken":cursor})
        )
        .await
        .unwrap(),
        tail
    );
    assert_eq!(
        call(
            &restored,
            OWNER,
            REGION,
            "StartQueryExecution",
            request.clone()
        )
        .await
        .unwrap(),
        accepted
    );
    let mut changed = request;
    changed["QueryString"] = json!("SELECT 2 AS id");
    assert!(matches!(
        call(&restored, OWNER, REGION, "StartQueryExecution", changed).await,
        Err(AthenaError::InvalidRequest(_))
    ));
    assert!(restored.query("444455556666", REGION, id).is_err());
    assert!(restored.query(OWNER, "eu-west-1", id).is_err());
    let record = restored.query(OWNER, REGION, id).unwrap();
    assert!(record.lock().unwrap().caller.is_none());
    assert_eq!(
        record.lock().unwrap().result.as_ref().unwrap().rows.len(),
        1
    );
    assert_eq!(
        completed(&restored, failed_id).await["QueryExecution"]["Status"]["State"],
        "FAILED"
    );
    sql(db.clone(), "UPDATE athena_queries SET result_payload=NULL;").await;
    assert!(matches!(
        call(
            &restored,
            OWNER,
            REGION,
            "GetQueryResults",
            json!({"QueryExecutionId":id})
        )
        .await,
        Err(AthenaError::ModeledInvalidRequest {
            code: "RESULT_NOT_FOUND",
            ..
        })
    ));
    drop(record);
    drop(restored);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn restart_marks_unfinished_jobs_failed_and_keeps_cancellation() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    group(&handler, OWNER, REGION).await;
    let scope = Scope::new(OWNER, REGION);
    let queued = seed_active(handler.clone(), scope.clone(), QueryState::Queued).await;
    let running = seed_active(handler.clone(), scope.clone(), QueryState::Running).await;
    let cancelled = seed_active(handler.clone(), scope.clone(), QueryState::Queued).await;
    call(
        &handler,
        OWNER,
        REGION,
        "StopQueryExecution",
        json!({"QueryExecutionId":cancelled}),
    )
    .await
    .unwrap();
    drop(handler);
    drop(registry);
    let (registry, handler) = restore(db.clone()).await;
    for id in [&queued, &running] {
        let record = handler.query(OWNER, REGION, id).unwrap();
        let record = record.lock().unwrap();
        assert_eq!(record.state, QueryState::Failed);
        assert!(record.completion_time.is_some());
        assert!(record.reason.as_deref().unwrap().contains("restarted"));
        assert!(record.result.is_none());
        assert!(record.caller.is_none());
    }
    assert_eq!(
        handler
            .query(OWNER, REGION, &cancelled)
            .unwrap()
            .lock()
            .unwrap()
            .state,
        QueryState::Cancelled
    );
    drop(handler);
    drop(registry);
    let (registry, handler) = restore(db.clone()).await;
    assert_eq!(
        handler
            .query(OWNER, REGION, &queued)
            .unwrap()
            .lock()
            .unwrap()
            .state,
        QueryState::Failed
    );
    drop(handler);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn restart_recovers_iceberg_receipt_after_catalog_advances_and_preserves_legacy_history() {
    use crate::state::{DatabaseInput, DatabaseRecord, TableInput, TableRecord};

    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    group(&handler, OWNER, REGION).await;
    let scope = Scope::new(OWNER, REGION);
    let confirmed = seed_active(handler.clone(), scope.clone(), QueryState::Running).await;
    let interrupted = seed_active(handler.clone(), scope.clone(), QueryState::Running).await;
    let legacy = seed_active(handler.clone(), scope.clone(), QueryState::Running).await;
    let actual = "s3://catalog/entries/metadata/published.json";
    let advanced = "s3://catalog/entries/metadata/advanced.json";
    let rolled_back = "s3://catalog/entries/metadata/rolled-back.json";
    for (id, pointer, receipt_required) in [
        (&confirmed, actual, true),
        (&interrupted, advanced, true),
        (&legacy, advanced, false),
    ] {
        let record = handler.query(OWNER, REGION, id).unwrap();
        assert!(commit_query_async(
            &record,
            |_| true,
            move |query| {
                query.spec.query_string = "UPDATE lake.entries SET flag = true".into();
                query.mutation = QueryMutation::Publishing(Some(IcebergPublication {
                    database: "lake".into(),
                    table: "entries".into(),
                    metadata_location: pointer.into(),
                    updated: 4,
                    scanned: 256,
                    receipt_required,
                }));
            }
        )
        .await
        .unwrap());
    }
    call(
        &handler,
        OWNER,
        REGION,
        "StopQueryExecution",
        json!({"QueryExecutionId": confirmed}),
    )
    .await
    .unwrap();
    assert_eq!(
        handler
            .query(OWNER, REGION, &confirmed)
            .unwrap()
            .lock()
            .unwrap()
            .state,
        QueryState::Running
    );
    let persistence = handler.state.persistence.as_ref().unwrap().clone();
    let committed_query = confirmed.clone();
    tokio::task::spawn_blocking(move || {
        let now = now_epoch().unwrap();
        persistence
            .save_database(
                &scope,
                &DatabaseRecord {
                    input: DatabaseInput {
                        name: "lake".into(),
                        fields: Default::default(),
                    },
                    create_time: now,
                    update_time: now,
                    tables: Default::default(),
                },
            )
            .unwrap();
        let table = |location, previous, version_id| TableRecord {
            input: TableInput {
                name: "entries".into(),
                fields: [(
                    "Parameters".into(),
                    json!({
                        "metadata_location": location, "previous_metadata_location": previous
                    }),
                )]
                .into_iter()
                .collect(),
            },
            create_time: now,
            update_time: now,
            version_id,
            partitions: Vec::new(),
        };
        persistence
            .commit_iceberg_table(
                &scope,
                "lake",
                &table(actual, None, 2),
                &committed_query,
                actual,
            )
            .unwrap();
        let middle = "s3://catalog/entries/metadata/middle.json";
        persistence
            .save_table(&scope, "lake", &table(middle, Some(actual), 3))
            .unwrap();
        persistence
            .save_table(&scope, "lake", &table(advanced, Some(middle), 4))
            .unwrap();
        assert!(persistence
            .commit_iceberg_table(
                &scope,
                "lake",
                &table(rolled_back, Some(advanced), 5),
                &Uuid::new_v4().to_string(),
                rolled_back,
            )
            .is_err());
    })
    .await
    .unwrap();
    drop(handler);
    drop(registry);
    let (registry, handler) = restore(db.clone()).await;
    assert!(!handler
        .state
        .iceberg_publication_visible(&Scope::new(OWNER, REGION), "lake", "entries", rolled_back,)
        .unwrap());
    let results = call(
        &handler,
        OWNER,
        REGION,
        "GetQueryResults",
        json!({"QueryExecutionId": confirmed}),
    )
    .await
    .unwrap();
    assert_eq!(results["UpdateCount"], 4);
    assert_eq!(
        completed(&handler, &legacy).await["QueryExecution"]["Status"]["State"],
        "SUCCEEDED"
    );
    let status = completed(&handler, &interrupted).await;
    assert_eq!(status["QueryExecution"]["Status"]["State"], "FAILED");
    assert!(status["QueryExecution"]["Status"]["StateChangeReason"]
        .as_str()
        .unwrap()
        .contains("could be confirmed"));
    call(
        &handler,
        OWNER,
        REGION,
        "DeleteWorkGroup",
        json!({"WorkGroup":GROUP,"RecursiveDeleteOption":true}),
    )
    .await
    .unwrap();
    let state_for_check = db.clone();
    let receipts = tokio::task::spawn_blocking(move || {
        state_for_check
            .connection()
            .unwrap()
            .query_row("SELECT count(*) FROM athena_iceberg_commits", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(receipts, 0);
    drop(handler);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn rejected_storage_writes_preserve_acceptance_stop_and_workgroup_state() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    group(&handler, OWNER, REGION).await;
    sql(db.clone(), "CREATE TRIGGER reject_accept BEFORE INSERT ON athena_queries BEGIN SELECT RAISE(ABORT,'fixture'); END;").await;
    let input = json!({"QueryString":"SELECT 7 AS proof","WorkGroup":GROUP,"ClientRequestToken":Uuid::new_v4().to_string()});
    assert!(matches!(
        call(&handler, OWNER, REGION, "StartQueryExecution", input).await,
        Err(AthenaError::Internal)
    ));
    assert!(handler.queries.is_empty());
    assert!(handler.tokens.is_empty());
    sql(db.clone(), "DROP TRIGGER reject_accept; CREATE TRIGGER reject_result BEFORE UPDATE ON athena_queries WHEN NEW.result_payload IS NOT NULL BEGIN SELECT RAISE(ABORT,'fixture'); END;").await;
    let failed = call(&handler, OWNER, REGION, "StartQueryExecution", json!({"QueryString":"SELECT 8 AS proof","WorkGroup":GROUP,"ClientRequestToken":Uuid::new_v4().to_string()})).await.unwrap();
    let failed_id = failed["QueryExecutionId"].as_str().unwrap();
    assert_eq!(
        completed(&handler, failed_id).await["QueryExecution"]["Status"]["State"],
        "FAILED"
    );
    assert!(handler
        .query(OWNER, REGION, failed_id)
        .unwrap()
        .lock()
        .unwrap()
        .result
        .is_none());
    sql(db.clone(), "DROP TRIGGER reject_result;").await;
    let state = handler.state.clone();
    let saved_id = failed_id.to_owned();
    tokio::task::spawn_blocking(move || {
        let mut found = false;
        state
            .persistence
            .as_ref()
            .unwrap()
            .restore_queries(|_, id, _, bytes, _| {
                if id == saved_id {
                    assert_eq!(
                        serde_json::from_slice::<Value>(bytes).unwrap()["state"],
                        "FAILED"
                    );
                    found = true;
                }
                Ok(())
            })
            .unwrap();
        assert!(found);
    })
    .await
    .unwrap();
    let scope = Scope::new(OWNER, REGION);
    let id = seed_active(handler.clone(), scope.clone(), QueryState::Queued).await;
    let record = handler.query(OWNER, REGION, &id).unwrap();
    sql(db.clone(), "CREATE TRIGGER reject_change BEFORE UPDATE ON athena_queries BEGIN SELECT RAISE(ABORT,'fixture'); END;").await;
    assert!(matches!(
        call(
            &handler,
            OWNER,
            REGION,
            "StopQueryExecution",
            json!({"QueryExecutionId":id})
        )
        .await,
        Err(AthenaError::Internal)
    ));
    assert_eq!(record.lock().unwrap().state, QueryState::Queued);
    sql(db.clone(), "DROP TRIGGER reject_change; CREATE TRIGGER reject_delete BEFORE DELETE ON athena_queries BEGIN SELECT RAISE(ABORT,'fixture'); END;").await;
    assert!(matches!(
        call(
            &handler,
            OWNER,
            REGION,
            "DeleteWorkGroup",
            json!({"WorkGroup":GROUP,"RecursiveDeleteOption":true})
        )
        .await,
        Err(AthenaError::Internal)
    ));
    assert!(handler.query(OWNER, REGION, &id).is_ok());
    assert_eq!(record.lock().unwrap().state, QueryState::Queued);
    assert!(workgroups::resolve(&handler.state, &scope, GROUP).is_ok());
    sql(db.clone(), "DROP TRIGGER reject_delete;").await;
    call(
        &handler,
        OWNER,
        REGION,
        "DeleteWorkGroup",
        json!({"WorkGroup":GROUP,"RecursiveDeleteOption":true}),
    )
    .await
    .unwrap();
    assert!(handler.query(OWNER, REGION, &id).is_err());
    assert!(workgroups::resolve(&handler.state, &scope, GROUP).is_err());
    assert_eq!(record.lock().unwrap().state, QueryState::Cancelled);
    assert!(!commit_query(
        &record,
        |query| query.state.is_active(),
        |query| query.state = QueryState::Running
    )
    .unwrap());
    drop(record);
    drop(handler);
    drop(registry);
    let (registry, handler) = restore(db.clone()).await;
    assert!(handler.queries.is_empty());
    drop(handler);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn blocked_history_write_keeps_prior_state_readable() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    group(&handler, OWNER, REGION).await;
    let id = seed_active(
        handler.clone(),
        Scope::new(OWNER, REGION),
        QueryState::Queued,
    )
    .await;
    let record = handler.query(OWNER, REGION, &id).unwrap();
    let (held_tx, held_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let holding_db = db.clone();
    let holder = tokio::task::spawn_blocking(move || {
        let connection = holding_db.connection().unwrap();
        connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        held_tx.send(()).unwrap();
        let released = release_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .is_ok();
        connection.execute_batch("ROLLBACK").unwrap();
        released
    });
    held_rx.await.unwrap();
    let writing = record.clone();
    let writer = tokio::task::spawn_blocking(move || {
        commit_query(
            &writing,
            |query| query.state == QueryState::Queued,
            |query| query.state = QueryState::Running,
        )
    });
    let mut waiting = false;
    for _ in 0..1000 {
        if handler.lifecycle.try_lock().is_err() {
            waiting = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert!(waiting, "writer never acquired lifecycle gate");
    let metadata = call(
        &handler,
        OWNER,
        REGION,
        "GetQueryExecution",
        json!({"QueryExecutionId":id}),
    )
    .await
    .unwrap();
    assert_eq!(metadata["QueryExecution"]["Status"]["State"], "QUEUED");
    release_tx.send(()).unwrap();
    assert!(holder.await.unwrap());
    assert!(writer.await.unwrap().unwrap());
    drop(record);
    drop(handler);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}

#[tokio::test]
async fn managed_unload_manifest_and_idempotency_survive_athena_restore() {
    let (root, db) = fixture().await;
    let (registry, handler) = restore(db.clone()).await;
    locallycloud_core::integration::InternalDispatcher::ensure_standalone(&registry);
    locallycloud_s3::register(&registry);
    let scope = Scope::new(OWNER, REGION);
    let weak = Arc::downgrade(&registry);
    let created = s3_request(
        &weak,
        &scope,
        None,
        "s3:CreateBucket",
        "arn:aws:s3:::unload-history".into(),
        Method::PUT,
        "/unload-history".parse().unwrap(),
        HeaderMap::new(),
        Bytes::new(),
    )
    .await
    .unwrap();
    assert!(created.status().is_success());
    group(&handler, OWNER, REGION).await;
    let request = json!({"QueryString":"UNLOAD (SELECT 1 AS id) TO 's3://unload-history/exported/' WITH (format='PARQUET', compression='SNAPPY')",
        "WorkGroup":GROUP,"ClientRequestToken":Uuid::new_v4().to_string()});
    let accepted = call(
        &handler,
        OWNER,
        REGION,
        "StartQueryExecution",
        request.clone(),
    )
    .await
    .unwrap();
    let id = accepted["QueryExecutionId"].as_str().unwrap();
    let status = completed(&handler, id).await;
    assert_eq!(
        status["QueryExecution"]["Status"]["State"], "SUCCEEDED",
        "{status}"
    );
    let read = json!({"QueryExecutionId":id,"QueryResultType":"DATA_MANIFEST"});
    let before = call(&handler, OWNER, REGION, "GetQueryResults", read.clone())
        .await
        .unwrap();
    assert_eq!(before["ResultSet"]["Rows"].as_array().unwrap().len(), 1);
    drop(handler);
    let restore_db = db.clone();
    let state = tokio::task::spawn_blocking(move || {
        Arc::new(
            crate::state::AnalyticsState::with_state(restore_db, StateCipher::with_key(&[39; 32]))
                .unwrap(),
        )
    })
    .await
    .unwrap();
    let handler = AthenaHandler::with_state(state, weak.clone(), None);
    let after = call(&handler, OWNER, REGION, "GetQueryResults", read)
        .await
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(
        call(&handler, OWNER, REGION, "StartQueryExecution", request)
            .await
            .unwrap(),
        accepted
    );
    let objects = list_objects(
        &weak,
        &scope,
        None,
        &parse_s3_location("s3://unload-history/exported/").unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(objects.len(), 1);
    drop(handler);
    drop(registry);
    drop(db);
    tokio::fs::remove_dir_all(root).await.unwrap();
}
