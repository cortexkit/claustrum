//! Whether Approvals on this computer can show a rule that names a port or an IP address.
//! The store refuses to save such a secret, or to file a card for it, until it can.

use std::{sync::Arc, time::Duration};

use credentials_core::{agent_secret::PORT_RULE_CAPABILITY, store::EncryptedStore};
use serde_json::{json, Value};

use crate::federation::OutboundClient;

/// How long to wait for the supervisor's list of modules.
pub(crate) const CATALOG_WAIT: Duration = Duration::from_millis(500);

fn declared(catalog: &Value) -> bool {
    catalog["modules"].as_array().is_some_and(|modules| {
        modules.iter().any(|entry| {
            entry["module_id"] == "cingulate"
                && entry["capabilities"]["provides"]
                    .as_array()
                    .is_some_and(|provides| {
                        provides.iter().any(|item| item == PORT_RULE_CAPABILITY)
                    })
        })
    })
}

/// Record what a `catalog.list` reply that was read for another reason says.
#[allow(dead_code, reason = "the federation probe library reads no catalog")]
pub(crate) fn note_catalog(store: &EncryptedStore, catalog: Option<&Value>) {
    store.set_approvals_show_ports(catalog.is_some_and(declared));
}

/// Ask the supervisor now and record the answer. Without an answer the store keeps
/// refusing: a card that can't show the port would hide where the key goes.
pub(crate) async fn refresh(
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
) -> bool {
    let catalog = match outbound {
        Some(outbound) => outbound
            .control_request(&json!({"op": "catalog.list"}), CATALOG_WAIT)
            .await
            .ok(),
        None => None,
    };
    let shown = catalog.as_ref().is_some_and(declared);
    store.set_approvals_show_ports(shown);
    shown
}

/// Whether a reply says that Approvals can't show the secret's address.
#[allow(
    dead_code,
    reason = "only the daemon retries after reading the catalog"
)]
pub(crate) fn unsupported_body(reply: &Value) -> bool {
    reply["error"]["code"] == "secret_port_unsupported"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_approvals_own_declaration_counts() {
        let catalog = |module: &str, provides: Value| json!({"modules":[{"module_id":module,"capabilities":{"provides":provides}}]});
        assert!(declared(&catalog(
            "cingulate",
            json!(["grant-card-batch/v1", PORT_RULE_CAPABILITY])
        )));
        assert!(!declared(&catalog(
            "cingulate",
            json!(["signature-list/v1"])
        )));
        assert!(!declared(&catalog(
            "claustrum",
            json!([PORT_RULE_CAPABILITY])
        )));
        assert!(!declared(&json!({"modules":[{"module_id":"cingulate"}]})));
        assert!(!declared(&json!({})));
    }
}
