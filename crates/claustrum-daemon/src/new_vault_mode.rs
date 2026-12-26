use std::sync::Arc;

use credentials_core::EncryptedStore;

pub(crate) async fn settle(store: &Arc<EncryptedStore>) {
    let store = Arc::clone(store);
    match tokio::task::spawn_blocking(move || store.write_grants_compatibility_setting()).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => tracing::warn!(
            target: "claustrum.bots",
            "could not write the bot permission setting for older vault versions"
        ),
        Err(_) => tracing::warn!(
            target: "claustrum.bots",
            "bot permission setting store task stopped"
        ),
    }
}

#[cfg(test)]
#[path = "new_vault_mode_tests.rs"]
pub(crate) mod tests;
