//! Offline account provisioning with the same durable credential rules as server startup.

use std::sync::Arc;

use crate::startup_config::StartupConfig;
use locallycloud_core::registry::ServiceRegistry;

pub(crate) async fn bootstrap(startup: StartupConfig) -> Result<(), &'static str> {
    if startup.iam_credentials.bootstrap_access_key_id().is_none() {
        return Err("set LOCALLYCLOUD_BOOTSTRAP_ACCESS_KEY_ID and LOCALLYCLOUD_BOOTSTRAP_SECRET_ACCESS_KEY for the configured account");
    }
    let state = Arc::new(
        startup
            .state
            .open()
            .await
            .map_err(|_| "cannot open account state")?,
    );
    let account = startup.common.account_id;
    let display_account = account.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = state
            .lock_runtime()
            .map_err(|_| "stop the server before provisioning accounts")?;
        locallycloud_iam_sts::service::register_with_state_and_inputs(
            &ServiceRegistry::with_known_services(),
            &account,
            state.clone(),
            startup.iam,
            startup.iam_credentials,
        )
        .map_err(|_| {
            "cannot provision account credentials; check account and credential collisions"
        })
    })
    .await
    .map_err(|_| "account provisioning worker failed")??;
    println!("Account {display_account} is provisioned. Existing credentials and revocation state are preserved.");
    Ok(())
}
