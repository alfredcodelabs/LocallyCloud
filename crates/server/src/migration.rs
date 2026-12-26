//! Explicit offline storage migration using the existing injected service capabilities.
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use locallycloud_core::config::LocallyCloudConfig;
use locallycloud_core::handler::ServiceRequest;
use locallycloud_core::integration::InternalDispatcher;
use locallycloud_core::proxy::{LegacyHealth, ProxyConfig};
use locallycloud_core::registry::ServiceRegistry;

pub async fn ec2_orphan(
    state_config: &crate::startup_config::StateConfig,
    id: String,
    bundle: &Path,
) -> Result<(), locallycloud_ec2::Ec2StateError> {
    if !tokio::fs::symlink_metadata(&state_config.path)
        .await?
        .is_file()
    {
        return Err(std::io::Error::other("select an existing LocallyCloud state file").into());
    }
    let state = Arc::new(state_config.open().await?);
    let _lease = state.lock_runtime()?;
    locallycloud_ec2::verify_legacy_recovery_instance(state, id.clone()).await?;
    let runtime = locallycloud_compute::youki::YoukiRuntime::discover()
        .ok_or_else(|| std::io::Error::other("legacy EC2 recovery requires crun or youki"))?;
    runtime.recover_legacy_service(&id, bundle).await?;
    Ok(())
}

pub async fn s3(
    config: &LocallyCloudConfig,
    state_config: &crate::startup_config::StateConfig,
    iam_config: locallycloud_iam_sts::IamConfig,
    credentials: locallycloud_iam_sts::IamCredentials,
) -> Result<(), String> {
    let state = state_config
        .open()
        .await
        .map_err(|error| error.to_string())?;
    let _guard = state.lock_runtime().map_err(|error| error.to_string())?;
    let state = Arc::new(state);
    let registry = ServiceRegistry::with_known_services();
    let bootstrap_access_key = credentials.bootstrap_access_key_id().map(str::to_owned);
    locallycloud_iam_sts::register_with_account_and_inputs(
        &registry,
        &config.account_id,
        iam_config,
        credentials,
    )
    .map_err(|error| error.to_string())?;
    locallycloud_kms::register_with_state(&registry, state.clone())?;
    let handler = locallycloud_s3::service::S3Handler::for_migration(&registry, state)?;
    let dispatcher = Arc::new(InternalDispatcher::new_shared(
        &registry,
        ProxyConfig {
            backend_url: "http://127.0.0.1:1".into(),
            upstream_timeout: Duration::from_secs(1),
        },
        LegacyHealth::new(false),
        config.default_region.clone(),
        config.account_id.clone(),
    ));
    registry.set_internal_dispatcher(dispatcher);
    // This is an offline administrative process, not an HTTP request. The existing
    // bootstrap identity still has to satisfy customer KMS key policy and IAM checks.
    let mut request = ServiceRequest {
        method: "POST".parse().unwrap(),
        uri: "/".parse().unwrap(),
        headers: Default::default(),
        body: Default::default(),
        region: config.default_region.clone(),
        account_id: config.account_id.clone(),
        request_id: "offline-s3-migration".into(),
    };
    if let Some(access) = bootstrap_access_key {
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access}/19700101/{}/s3/aws4_request",
            config.default_region
        );
        request.headers.insert(
            "authorization",
            authorization
                .parse()
                .map_err(|_| "invalid bootstrap access key")?,
        );
    }
    let count = handler
        .migrate_legacy_encryption(&request)
        .await
        .map_err(|error| error.to_string())?;
    println!("Migrated {count} legacy S3 bodies; rerunning the command resumes remaining buckets.");
    Ok(())
}
