//! At every start: a vault that never held signed bot permissions begins with approval
//! cards. The store decides from its own rows; the one fact it cannot know is whether the
//! CortexKit service has a policy root pinned for this computer.

use std::sync::Arc;

use credentials_core::{
    store::{ServicePolicyRoot, StoreOpError},
    EncryptedStore,
};

use crate::federation::outbound::RegistrationClaims;

/// Settle the bot permission mode before any route is served. This never stops a start:
/// on a failure the mode stays as it was and the next start tries again.
pub(crate) async fn settle(
    store: &Arc<EncryptedStore>,
    control: &RegistrationClaims,
    ops: &[String],
) {
    match on_store(store, |store| store.may_start_with_approval_cards()).await {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => return warn(&error),
    }
    let root = if ops
        .iter()
        .any(|op| op == subc_protocol::policy_root::GET_OP)
    {
        control.policy_root().await
    } else if ops.is_empty() {
        ServicePolicyRoot::Unknown
    } else {
        // Every service this version supports either offers the operation or no longer
        // knows policy roots at all, so there is none that could be pinned.
        ServicePolicyRoot::Absent
    };
    if root == ServicePolicyRoot::Unknown {
        tracing::warn!(
            target: "claustrum.bots",
            "the CortexKit service did not say whether this computer has a policy root; \
             the bot permission mode is unchanged until the next start"
        );
        return;
    }
    match on_store(store, move |store| store.start_with_approval_cards(root)).await {
        Ok(true) => tracing::info!(
            target: "claustrum.bots",
            "new vault: GitHub bots get their permissions from approval cards"
        ),
        Ok(false) => {}
        Err(error) => warn(&error),
    }
}

fn warn(error: &StoreOpError) {
    tracing::warn!(
        target: "claustrum.bots",
        %error,
        "could not settle the bot permission mode; it is unchanged until the next start"
    );
}

async fn on_store<T: Send + 'static>(
    store: &Arc<EncryptedStore>,
    work: impl FnOnce(&EncryptedStore) -> Result<T, StoreOpError> + Send + 'static,
) -> Result<T, StoreOpError> {
    let store = Arc::clone(store);
    tokio::task::spawn_blocking(move || work(&store))
        .await
        .unwrap_or_else(|_| Err(StoreOpError::Store("store task failed".into())))
}

#[cfg(test)]
#[path = "new_vault_mode_tests.rs"]
pub(crate) mod tests;
