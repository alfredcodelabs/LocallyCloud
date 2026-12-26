use super::*;

impl LambdaHandler {
    fn sync_reserved(&self, account: &str, region: &str, name: &str) {
        let arn = function_arn(region, account, name);
        match self.store.get_reserved_concurrency(account, region, name) {
            Some(Some(value)) => self.concurrency.set_reserved(&arn, value),
            _ => self.concurrency.clear_reserved(&arn),
        }
    }

    pub(super) async fn route_durable(
        &self,
        req: &ServiceRequest,
    ) -> Result<(u16, Option<Value>), LambdaError> {
        let Some(target) = metadata_target(req)? else {
            return self.route(req).await;
        };
        // ponytail: serialize control-plane changes; per-function gates if metadata throughput warrants it.
        let guard = self.metadata_gate.clone().lock_owned().await;
        let (account, region) = (&req.account_id, &req.region);
        let name = target.name().to_string();
        let persistence = self.persistence.lock().unwrap().clone();
        if let MetadataTarget::FunctionDeletion { path_name, .. } = target {
            let before = if persistence.is_none() {
                self.state_events.ensure_memory_capacity()?;
                self.store
                    .get(account, region, &name)
                    .map(|function| function.to_configuration_json())
            } else {
                None
            };
            let request = req.clone();
            let execution = self.execution.clone();
            let store = self.store.clone();
            let state_events = self.state_events.clone();
            let registry = self.registry.clone();
            let concurrency = self.concurrency.clone();
            let arn = function_arn(region, account, &name);
            // Keep metadata serialized and start outbox delivery even if the request disconnects.
            return tokio::spawn(async move {
                let _guard = guard;
                let response = Self::delete_function_request(
                    execution.initialized().cloned(),
                    store,
                    &request,
                    &path_name,
                )
                .await?;
                if persistence.is_none() {
                    state_events.enqueue_memory(function_state_events::StateEvent::from_result(
                        &request,
                        &response,
                        before.as_ref(),
                    ));
                }
                state_events.kick(persistence, registry);
                concurrency.clear_reserved(&arn);
                Ok(response)
            })
            .await
            .map_err(crate::persistence::state_error)?;
        }
        let Some(persistence) = persistence else {
            if function_state_events::StateEvent::is_lifecycle(req) {
                self.state_events.ensure_memory_capacity()?;
            }
            let before = self
                .store
                .get(account, region, &name)
                .map(|function| function.to_configuration_json());
            let response = self.route(req).await?;
            self.state_events
                .enqueue_memory(function_state_events::StateEvent::from_result(
                    req,
                    &response,
                    before.as_ref(),
                ));
            self.state_events.kick(None, self.registry.clone());
            if target.is_function() {
                self.sync_reserved(account, region, &name);
            }
            return Ok(response);
        };
        let mut staged =
            LambdaHandler::with_config_parts(self.registry.clone(), None, self.concurrency_config);
        // Admission reads the original scope; staged changes become visible only after commit.
        staged.concurrency = self.concurrency.clone();
        staged.execution = self.execution.clone();
        *staged.ec2.lock().unwrap() = self.ec2.lock().unwrap().clone();
        if target.is_function() {
            staged.store = Arc::new(self.store.stage_one(account, region, &name));
            staged.layers = self.layers.clone();
        } else {
            staged.store = self.store.clone();
            staged.layers = Arc::new(self.layers.stage_one(account, region, &name));
        }
        let response = staged.route(req).await?;
        let events = function_state_events::StateEvent::from_result(req, &response, None);
        let worker_persistence = persistence.clone();
        let state_events = self.state_events.clone();
        let registry = self.registry.clone();
        let original_store = self.store.clone();
        let original_layers = self.layers.clone();
        let concurrency = self.concurrency.clone();
        let account = account.clone();
        let region = region.clone();
        let committed_name = name.clone();
        let is_function = target.is_function();
        let controller = self.esm_controller();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            if is_function {
                persistence.commit_function_with_events(
                    &original_store,
                    &staged.store,
                    &account,
                    &region,
                    &committed_name,
                    &events,
                )?;
                // The commit worker outlives a disconnected request; start delivery there.
                state_events.kick(Some(worker_persistence), registry);
                let arn = function_arn(&region, &account, &committed_name);
                match original_store.get_reserved_concurrency(&account, &region, &committed_name) {
                    Some(Some(value)) => concurrency.set_reserved(&arn, value),
                    _ => concurrency.clear_reserved(&arn),
                }
                controller.write(|controller| {
                    for mapping in controller.esm.list(Some(&arn), None) {
                        controller.reconcile(&account, &region, &mapping)?;
                    }
                    Ok(())
                })?;
            } else {
                persistence.commit_layer(
                    &original_layers,
                    &staged.layers,
                    &account,
                    &region,
                    &committed_name,
                )?;
            }
            Ok::<_, LambdaError>(())
        })
        .await
        .map_err(|_| crate::persistence::state_error("Lambda commit worker failed"))??;
        Ok(response)
    }
}

enum MetadataTarget {
    Function(String),
    FunctionDeletion { name: String, path_name: String },
    Layer(String),
}
impl MetadataTarget {
    fn name(&self) -> &str {
        match self {
            Self::Function(name) | Self::Layer(name) => name,
            Self::FunctionDeletion { name, .. } => name,
        }
    }
    fn is_function(&self) -> bool {
        matches!(self, Self::Function(_))
    }
}
fn metadata_target(req: &ServiceRequest) -> Result<Option<MetadataTarget>, LambdaError> {
    if req.method == Method::GET || req.method == Method::HEAD {
        return Ok(None);
    }
    let segments = req
        .uri
        .path()
        .trim_matches('/')
        .split('/')
        .collect::<Vec<_>>();
    match segments.as_slice() {
        ["2015-03-31", "functions"] if req.method == Method::POST => {
            let input = parse_json(&req.body)?;
            let name = require_nonempty_string(&input, "FunctionName")?;
            Ok(Some(MetadataTarget::Function(resolve_function_name(
                name,
                &req.region,
            )?)))
        }
        // A dry run only validates: no metadata transaction, commit or lifecycle event.
        ["2015-03-31", "functions", _, "code"]
            if req.method == Method::PUT
                && crate::control_plane::dry_run(&parse_json(&req.body)?)? =>
        {
            Ok(None)
        }
        ["2015-03-31", "functions", path_name] if req.method == Method::DELETE => {
            Ok(Some(MetadataTarget::FunctionDeletion {
                name: resolve_function_name(&percent_decode_path(path_name), &req.region)?,
                path_name: (*path_name).to_owned(),
            }))
        }
        [_, "functions", name, ..] => Ok(Some(MetadataTarget::Function(resolve_function_name(
            &percent_decode_path(name),
            &req.region,
        )?))),
        ["2017-03-31", "tags", arn] => {
            let arn = percent_decode_path(arn);
            if arn.contains(":event-source-mapping:") {
                Ok(None)
            } else {
                Ok(Some(MetadataTarget::Function(resolve_function_name(
                    &arn,
                    &req.region,
                )?)))
            }
        }
        ["2018-10-31", "layers", name, ..] => {
            let reference = crate::layer_policy::LayerReference::from_path(
                name,
                "1",
                &req.region,
                &req.account_id,
            )?;
            reference.require_owner(&req.account_id)?;
            Ok(Some(MetadataTarget::Layer(reference.name)))
        }
        _ => Ok(None),
    }
}
