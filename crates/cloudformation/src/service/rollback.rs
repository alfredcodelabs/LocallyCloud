//! Durable continuation of failed update compensation.
use super::*;

const MAX_CLIENT_TOKEN_BYTES: usize = 128;

pub(super) fn validate_request(q: &Query) -> Result<(), CfnError> {
    if q.params
        .keys()
        .any(|key| key.starts_with("ResourcesToSkip"))
    {
        return Err(CfnError::Unsupported("ResourcesToSkip is not implemented; repair the failed resource and retry without skipping resources".into()));
    }
    if let Some(token) = q.params.get("ClientRequestToken") {
        if token.is_empty()
            || token.len() > MAX_CLIENT_TOKEN_BYTES
            || !token
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(CfnError::Validation("Invalid ClientRequestToken".into()));
        }
    }
    Ok(())
}

pub(super) async fn restore_updated(
    provisioner: &Provisioner,
    action: &ReconcileAction,
    current: &ResolvedResource,
) -> Result<ResolvedResource, CfnError> {
    let ReconcileAction::Updated {
        logical_id,
        resource_type,
        applied_properties,
        previous_properties,
        deferred_previous,
        ..
    } = action
    else {
        return Err(CfnError::Internal);
    };
    if resource_type == "AWS::KinesisFirehose::DeliveryStream"
        && applied_properties == previous_properties
    {
        return provisioner
            .restore_firehose_buffering(logical_id, current, previous_properties)
            .await;
    }
    if let Some(previous) = deferred_previous {
        provisioner
            .deprovision_named(
                logical_id,
                resource_type,
                &current.ref_value,
                applied_properties,
            )
            .await
            .map(|()| previous.clone())
    } else {
        provisioner
            .update(
                logical_id,
                resource_type,
                current,
                applied_properties,
                previous_properties,
                Replacement::Rollback,
            )
            .await
    }
}

impl CfnHandler {
    pub(super) async fn continue_update_rollback(
        &self,
        q: &Query,
        region: &str,
        account: &str,
    ) -> Result<String, CfnError> {
        validate_request(q)?;
        let name = q
            .get("StackName")
            .ok_or_else(|| CfnError::Validation("StackName is required".into()))?;
        let mut stack = self
            .store
            .find(account, region, &name)
            .ok_or_else(|| CfnError::Validation(format!("Stack [{name}] does not exist")))?;
        if !matches!(
            stack.status,
            StackStatus::UpdateRollbackFailed | StackStatus::UpdateRollbackInProgress
        ) {
            return Err(CfnError::Validation(
                "ContinueUpdateRollback requires UPDATE_ROLLBACK_FAILED".into(),
            ));
        }
        let provisioner = self
            .provisioner(region, account)
            .with_stack(&stack.stack_id, &self.response_endpoint);
        let template = Template::parse(&stack.template_body)?;
        let resolved = stack
            .resources
            .iter()
            .map(|resource| {
                (
                    resource.logical_id.clone(),
                    ResolvedResource {
                        ref_value: resource.physical_id.clone(),
                        attributes: resource.attributes.clone(),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>();
        let conditions = template.evaluate_conditions(region, account, &stack.parameters)?;
        let ctx = ResolveCtx {
            region,
            account,
            stack_name: &stack.stack_name,
            partition: "aws",
            resources: &resolved,
            parameters: &stack.parameters,
            conditions: &conditions,
        };
        let declarations = template
            .resources()
            .into_iter()
            .map(|decl| (decl.logical_id.clone(), decl))
            .collect::<BTreeMap<_, _>>();
        let mut pending = Vec::new();
        let mut failures = Vec::new();
        for (index, resource) in stack.resources.iter().enumerate() {
            if let Some(rollback) = &resource.rollback {
                pending.push((rollback.sequence, index, rollback.action.clone()));
            } else if matches!(
                resource.status.as_str(),
                "UPDATE_ROLLBACK_FAILED" | "UPDATE_FAILED" | "DELETE_FAILED"
            ) {
                // Legacy stacks lack the attempted properties when the original update failed.
                // Lifecycle properties are useful only if they prove a change from the old template.
                let recovered = declarations
                    .get(&resource.logical_id)
                    .map(|decl| {
                        if decl.resource_type != resource.resource_type {
                            return Err(CfnError::Validation(format!(
                                "{}: the prior resource type cannot be reconstructed safely",
                                resource.logical_id
                            )));
                        }
                        let previous = resolve(&decl.properties, &ctx)?;
                        let applied = resource
                            .lifecycle
                            .as_ref()
                            .map(|lifecycle| lifecycle.properties.clone());
                        if applied.as_ref().is_none_or(|applied| *applied == previous)
                            && resource.resource_type != "AWS::KinesisFirehose::DeliveryStream"
                        {
                            return Err(CfnError::Validation(format!(
                                "{}: rollback journal and applied properties are unavailable",
                                resource.logical_id
                            )));
                        }
                        Ok(ReconcileAction::Updated {
                            logical_id: resource.logical_id.clone(),
                            resource_type: resource.resource_type.clone(),
                            applied_properties: applied.unwrap_or_else(|| previous.clone()),
                            previous_properties: previous.clone(),
                            previous_lifecycle: Some(Box::new(crate::model::ResourceLifecycle {
                                properties: previous,
                                depends_on: decl
                                    .depends_on
                                    .iter()
                                    .cloned()
                                    .chain(crate::template::referenced_ids(&decl.properties))
                                    .collect(),
                                retain_on_delete: decl.deletion_policy.retains_on_delete(),
                            })),
                            deferred_previous: None,
                        })
                    })
                    .unwrap_or_else(|| {
                        resource
                            .lifecycle
                            .as_ref()
                            .map(|lifecycle| ReconcileAction::Created {
                                logical_id: resource.logical_id.clone(),
                                resource_type: resource.resource_type.clone(),
                                properties: lifecycle.properties.clone(),
                                retain: false,
                            })
                            .ok_or_else(|| {
                                CfnError::Validation(format!(
                                    "{}: previous resource declaration is unavailable",
                                    resource.logical_id
                                ))
                            })
                    });
                match recovered {
                    Ok(action) => pending.push((index, index, action)),
                    Err(error) => failures.push(error.to_string()),
                }
            }
        }
        pending.sort_by_key(|(sequence, _, _)| *sequence);
        if pending.is_empty() && failures.is_empty() {
            return Err(CfnError::Validation(
                "No recoverable rollback actions are recorded; refusing to mark resources restored"
                    .into(),
            ));
        }
        for (sequence, index, action) in pending.into_iter().rev() {
            let mut resource = stack.resources[index].clone();
            let current = ResolvedResource {
                ref_value: resource.physical_id.clone(),
                attributes: resource.attributes.clone(),
            };
            let started = event(
                &resource.logical_id,
                &resource.resource_type,
                "UPDATE_ROLLBACK_IN_PROGRESS",
                None,
            );
            resource.status = "UPDATE_ROLLBACK_IN_PROGRESS".into();
            resource.rollback = Some(PendingRollback {
                sequence,
                action: action.clone(),
            });
            self.store
                .record_progress(
                    account,
                    region,
                    &stack.stack_name,
                    &resource.logical_id,
                    Some(&resource),
                    std::slice::from_ref(&started),
                )
                .await?;
            stack.events.push(started);
            let mut removed = false;
            let restored = match &action {
                action @ ReconcileAction::Updated { .. } => {
                    restore_updated(&provisioner, action, &current).await
                }
                ReconcileAction::Created {
                    properties, retain, ..
                } => {
                    let dependent_failed = stack.resources.iter().any(|candidate| {
                        candidate.logical_id != resource.logical_id
                            && candidate.status.ends_with("FAILED")
                            && candidate.lifecycle.as_ref().is_some_and(|lifecycle| {
                                lifecycle.depends_on.contains(&resource.logical_id)
                            })
                    });
                    if dependent_failed {
                        Err(CfnError::Validation("Dependency retained because a dependent resource could not be restored".into()))
                    } else if *retain {
                        removed = true;
                        Ok(current.clone())
                    } else {
                        provisioner
                            .deprovision_named(
                                &resource.logical_id,
                                &resource.resource_type,
                                &resource.physical_id,
                                properties,
                            )
                            .await
                            .map(|()| {
                                removed = true;
                                current.clone()
                            })
                    }
                }
            };
            let (status, reason) = match restored {
                Ok(restored) => {
                    resource.physical_id = restored.ref_value.clone();
                    resource.attributes = restored.attributes;
                    resource
                        .pending_cleanup
                        .retain(|retired| retired.physical_id != restored.ref_value);
                    if let ReconcileAction::Updated {
                        previous_lifecycle,
                        previous_properties,
                        ..
                    } = &action
                    {
                        resource.lifecycle = previous_lifecycle.as_deref().cloned().or_else(|| {
                            Some(crate::model::ResourceLifecycle {
                                properties: previous_properties.clone(),
                                depends_on: vec![],
                                retain_on_delete: false,
                            })
                        });
                    }
                    resource.rollback = None;
                    (
                        if matches!(action, ReconcileAction::Created { retain: true, .. }) {
                            "DELETE_SKIPPED"
                        } else if removed {
                            "DELETE_COMPLETE"
                        } else {
                            "UPDATE_ROLLBACK_COMPLETE"
                        },
                        None,
                    )
                }
                Err(error) => {
                    let reason = error.to_string();
                    failures.push(format!("{}: {reason}", resource.logical_id));
                    ("UPDATE_ROLLBACK_FAILED", Some(reason))
                }
            };
            resource.status = status.into();
            let completed = event(
                &resource.logical_id,
                &resource.resource_type,
                status,
                reason,
            );
            self.store
                .record_progress(
                    account,
                    region,
                    &stack.stack_name,
                    &resource.logical_id,
                    (!removed).then_some(&resource),
                    std::slice::from_ref(&completed),
                )
                .await?;
            stack.events.push(completed);
            stack.resources[index] = resource;
            if removed {
                stack.resources[index].status = "DELETE_COMPLETE".into();
            }
        }
        stack
            .resources
            .retain(|resource| resource.status != "DELETE_COMPLETE");
        for decl in template.active_resources(&conditions)? {
            if !stack.resources.iter().any(|resource| {
                resource.logical_id == decl.logical_id
                    && resource.resource_type == decl.resource_type
            }) {
                failures.push(format!(
                    "{}: prior resource ownership is missing and cannot be restored automatically",
                    decl.logical_id
                ));
            }
        }
        stack.status = if failures.is_empty() {
            StackStatus::UpdateRollbackComplete
        } else {
            StackStatus::UpdateRollbackFailed
        };
        stack.events.push(event(
            &stack.stack_name,
            STACK_TYPE,
            stack.status.as_str(),
            (!failures.is_empty()).then(|| failures.join("; ")),
        ));
        let store = self.store.clone();
        let account = account.to_owned();
        let region = region.to_owned();
        tokio::task::spawn_blocking(move || store.put(&account, &region, stack))
            .await
            .map_err(|_| CfnError::Internal)??;
        Ok(String::new())
    }
}

#[cfg(test)]
mod tests;
