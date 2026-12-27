//! Start and stop configured instances without changing their network identity.
use super::*;

#[derive(Clone, Copy)]
pub(super) enum InstanceControl {
    Start,
    Stop,
}

enum Transition {
    Keep,
    CancelResume,
    Start {
        zone: String,
        profile: Option<Ec2InstanceProfile>,
    },
    Stop,
}

struct Target {
    key: (String, String),
    instance: Instance,
    transition: Transition,
}

fn missing_instance() -> Ec2Error {
    Ec2Error::new("InvalidInstanceID.NotFound", "The instance does not exist")
}

fn state_change(id: &str, previous: InstanceState, current: InstanceState) -> String {
    format!("<item><instanceId>{}</instanceId><currentState><code>{}</code><name>{}</name></currentState><previousState><code>{}</code><name>{}</name></previousState></item>", escape(id), instance_state_code(current), instance_state(current), instance_state_code(previous), instance_state(previous))
}

impl Ec2Handler {
    pub(super) async fn control_instances(
        &self,
        request: &ServiceRequest,
        input: &Input,
        action: InstanceControl,
    ) -> Result<String, Ec2Error> {
        for field in input.fields.keys().map(String::as_str) {
            match (action, field) {
                (_, "Action" | "Version" | "DryRun") => {}
                (_, field) if indexed_key(field, "InstanceId").is_some() => {}
                (InstanceControl::Stop, "Force" | "Hibernate" | "SkipOsShutdown") => {
                    match input.one(field)? {
                        Some("false") => {}
                        Some("true") => return Err(Ec2Error::unsupported(field)),
                        _ => {
                            return Err(Ec2Error::new(
                                "InvalidParameterValue",
                                format!("{field} must be true or false"),
                            ))
                        }
                    }
                }
                (InstanceControl::Start, "AdditionalInfo") if input.one(field)? == Some("") => {}
                (_, field) => return Err(Ec2Error::unsupported(field)),
            }
        }
        let mut ids = input.indexed("InstanceId")?;
        if ids.is_empty() || ids.iter().any(String::is_empty) {
            return Err(Ec2Error::new("MissingParameter", "InstanceId is required"));
        }
        let mut seen = std::collections::HashSet::new();
        ids.retain(|id| seen.insert(id.clone()));
        input.dry_run()?;
        let handler = self.clone();
        let account = request.account_id.clone();
        let region = request.region.clone();
        // The worker keeps the lifecycle permit until all admitted work finishes.
        tokio::spawn(async move {
            let _permit = handler
                .instance_operations
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| {
                    Ec2Error::new("InternalError", "EC2 instance operations unavailable")
                })?;
            handler
                .apply_instance_control(&account, &region, &ids, action)
                .await
        })
        .await
        .map_err(|_| Ec2Error::new("InternalError", "EC2 instance control worker unavailable"))?
    }

    pub(super) async fn apply_instance_control(
        &self,
        account: &str,
        region: &str,
        ids: &[String],
        action: InstanceControl,
    ) -> Result<String, Ec2Error> {
        let targets = {
            let states = self
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            ids.iter()
                .map(|id| {
                    let key = self
                        .owned_resource_key(&states, account, region, ResourceKind::Instance, id)
                        .ok_or_else(missing_instance)?;
                    let scope = states.get(&key).ok_or_else(missing_instance)?;
                    let instance = scope.instances.get(id).ok_or_else(missing_instance)?;
                    self.recovery.require_complete(id)?;
                    let transition = match (action, instance.state) {
                        (InstanceControl::Stop, InstanceState::Stopped)
                            if instance.resume_on_restart =>
                        {
                            Transition::CancelResume
                        }
                        (InstanceControl::Start, InstanceState::Running)
                        | (InstanceControl::Stop, InstanceState::Stopped) => Transition::Keep,
                        (InstanceControl::Start, InstanceState::Stopped) => {
                            self.prepare_resume(scope, instance)?
                        }
                        (
                            InstanceControl::Stop,
                            InstanceState::Running | InstanceState::Stopping,
                        ) => Transition::Stop,
                        (InstanceControl::Start, _) => {
                            return Err(Ec2Error::new(
                                "IncorrectInstanceState",
                                "The instance is not in a state from which it can be started",
                            ))
                        }
                        (InstanceControl::Stop, _) => {
                            return Err(Ec2Error::new(
                                "IncorrectInstanceState",
                                "The instance is not in a state from which it can be stopped",
                            ))
                        }
                    };
                    Ok(Target {
                        key,
                        instance: instance.clone(),
                        transition,
                    })
                })
                .collect::<Result<Vec<_>, Ec2Error>>()?
        };
        let runtime = self.runtime.as_ref().ok_or_else(|| {
            Ec2Error::new("UnsupportedOperation", "Instance runtime is not configured")
        })?;
        let mut body = String::new();
        for (id, target) in ids.iter().zip(targets) {
            let previous = target.instance.state;
            let current = match target.transition {
                Transition::Keep => previous,
                Transition::CancelResume => {
                    self.commit_control_state(
                        &target.key,
                        id,
                        InstanceState::Stopped,
                        InstanceState::Stopped,
                        None,
                    )
                    .await?;
                    InstanceState::Stopped
                }
                Transition::Start { zone, profile } => {
                    self.resume_instance(runtime, target.key, target.instance, zone, profile)
                        .await?;
                    InstanceState::Running
                }
                Transition::Stop => {
                    if previous == InstanceState::Running {
                        self.commit_control_state(
                            &target.key,
                            id,
                            previous,
                            InstanceState::Stopping,
                            None,
                        )
                        .await?;
                    }
                    runtime
                        .stop_instance(id)
                        .await
                        .map_err(|_| Ec2Error::new("InternalError", "Could not stop instance"))?;
                    self.commit_control_state(
                        &target.key,
                        id,
                        InstanceState::Stopping,
                        InstanceState::Stopped,
                        None,
                    )
                    .await?;
                    InstanceState::Stopped
                }
            };
            body.push_str(&state_change(id, previous, current));
        }
        Ok(format!("<instancesSet>{body}</instancesSet>"))
    }

    fn prepare_resume(
        &self,
        scope: &ScopeState,
        instance: &Instance,
    ) -> Result<Transition, Ec2Error> {
        let spec = &instance.spec;
        if !scope
            .network_interfaces
            .get(&instance.eni_id)
            .is_some_and(|eni| {
                eni.vpc_id == spec.vpc_id
                    && eni.subnet_id == spec.subnet_id
                    && eni.private_ip == spec.private_ip
                    && eni.group_ids == spec.security_group_ids
            })
        {
            return Err(Ec2Error::new(
                "IncorrectInstanceState",
                "The instance network configuration is unavailable",
            ));
        }
        let zone = scope
            .subnets
            .get(&spec.subnet_id)
            .map(|subnet| subnet.zone.clone())
            .ok_or_else(|| {
                Ec2Error::new(
                    "IncorrectInstanceState",
                    "The instance subnet is unavailable",
                )
            })?;
        Ok(Transition::Start {
            zone,
            profile: self.restore_instance_profile(instance)?,
        })
    }

    pub(super) async fn commit_control_state(
        &self,
        key: &(String, String),
        id: &str,
        expected: InstanceState,
        next: InstanceState,
        endpoint: Option<SocketAddr>,
    ) -> Result<(), Ec2Error> {
        let handler = self.clone();
        let key = key.clone();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            let mut states = handler
                .scopes
                .lock()
                .map_err(|_| Self::sharing_unavailable())?;
            let scope = states.get(&key).ok_or_else(missing_instance)?;
            let mut instance = scope
                .instances
                .get(&id)
                .cloned()
                .ok_or_else(missing_instance)?;
            if instance.state != expected {
                return Err(Ec2Error::new(
                    "IncorrectInstanceState",
                    "The instance state changed",
                ));
            }
            instance.state = next;
            instance.endpoint = endpoint;
            if next == InstanceState::Pending {
                instance.ecs_termination = None;
            }
            if matches!(next, InstanceState::Running | InstanceState::Stopping)
                || (expected == InstanceState::Stopped && next == InstanceState::Stopped)
            {
                instance.resume_on_restart = false;
            }
            handler.persist_instance_state(&mut states, &key, &instance)?;
            let scope = states.get_mut(&key).ok_or_else(missing_instance)?;
            if next == InstanceState::Stopping {
                scope.revoke_instance_bridges(&id);
            }
            scope.instances.insert(id, instance);
            Ok(())
        })
        .await
        .map_err(|_| {
            Ec2Error::new(
                "InternalError",
                "EC2 instance persistence worker unavailable",
            )
        })?
    }

    pub(super) fn persist_instance_state(
        &self,
        states: &mut HashMap<(String, String), ScopeState>,
        key: &(String, String),
        instance: &Instance,
    ) -> Result<(), Ec2Error> {
        let eni = public_ipv4::for_instance_state(states, key, instance)?;
        let mut changes = vec![Change::put(
            "instance",
            &instance.spec.instance_id,
            instance,
        )?];
        if let Some(eni) = &eni {
            changes.push(Change::put("eni", &eni.id, eni)?);
        }
        self.persist(key, &changes)?;
        if let Some(eni) = eni {
            states
                .get_mut(key)
                .ok_or_else(missing_instance)?
                .network_interfaces
                .insert(eni.id.clone(), eni);
        }
        Ok(())
    }

    async fn resume_instance(
        &self,
        runtime: &Arc<dyn InstanceRuntime>,
        key: (String, String),
        old: Instance,
        zone: String,
        profile: Option<Ec2InstanceProfile>,
    ) -> Result<(), Ec2Error> {
        let id = old.spec.instance_id.clone();
        self.commit_control_state(
            &key,
            &id,
            InstanceState::Stopped,
            InstanceState::Pending,
            None,
        )
        .await?;
        let result = async {
            start_instance_guest(
                runtime.as_ref(),
                &old.spec,
                InstanceLaunchIdentity {
                    account_id: &old.owner,
                    region: &key.1,
                    availability_zone: &zone,
                    profile: profile.as_ref(),
                },
            )
            .await?;
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|_| Ec2Error::new("InternalError", "Could not bind instance proxy"))?;
            let endpoint = listener
                .local_addr()
                .map_err(|_| Ec2Error::new("InternalError", "Could not inspect instance proxy"))?;
            self.commit_control_state(
                &key,
                &id,
                InstanceState::Pending,
                InstanceState::Running,
                Some(endpoint),
            )
            .await?;
            let handler = self.clone();
            let proxy_key = key.clone();
            let spec = old.spec.clone();
            let proxy_runtime = runtime.clone();
            tokio::spawn(async move {
                serve_instance_proxy(listener, handler, proxy_key, spec, proxy_runtime).await;
            });
            runtime.instance_started(&old.spec).await;
            Ok(())
        }
        .await;
        if result.is_err() {
            let stopped = runtime.stop_instance(&id).await.is_ok();
            let handler = self.clone();
            let operation_key = key.clone();
            let restored = tokio::task::spawn_blocking(move || {
                let mut states = handler
                    .scopes
                    .lock()
                    .map_err(|_| Ec2Error::new("InternalError", "EC2 rollback unavailable"))?;
                let scope = states.get_mut(&operation_key).ok_or_else(|| {
                    Ec2Error::new("InternalError", "EC2 rollback ownership changed")
                })?;
                let mut fallback = scope
                    .instances
                    .get(&id)
                    .cloned()
                    .ok_or_else(missing_instance)?;
                fallback.endpoint = None;
                fallback.state = if stopped {
                    InstanceState::Stopped
                } else {
                    InstanceState::ShuttingDown
                };
                let persisted =
                    handler.persist(&operation_key, &[Change::put("instance", &id, &fallback)?]);
                // Failed pending/running commits restore as stopped on restart. Do not
                // expose a live endpoint or discard ownership when cleanup needs retry.
                scope.instances.insert(id, fallback);
                persisted
            })
            .await;
            if !stopped || !matches!(restored, Ok(Ok(()))) {
                return Err(Ec2Error::new(
                    "InternalError",
                    "Instance start failed; runtime or persistence cleanup remains pending",
                ));
            }
        }
        result
    }
}
