//! Whether Approvals and Code Tools on this computer read a rule that names a port or an IP
//! address. The store refuses to save such a secret, or to file a card for it, until both do.

use std::{sync::Arc, time::Duration};

use credentials_core::{agent_secret::PORT_RULE_CAPABILITY, store::EncryptedStore};
use serde_json::{json, Value};

use crate::{
    federation::OutboundClient,
    supervisor_catalog::{module_id, modules, provides},
};

/// How long to wait for the supervisor's list of modules.
pub(crate) const CATALOG_WAIT: Duration = Duration::from_millis(500);

/// The modules that must read such a rule: Approvals shows it on the card, and Code Tools
/// puts the key into a command's connection to that port.
const READERS: [&str; 2] = ["cingulate", "aft"];

/// Whether every reader declares the capability.
fn declared(catalog: &Value) -> bool {
    let modules = modules(catalog).unwrap_or_default();
    READERS.iter().all(|reader| {
        modules
            .iter()
            .filter(|entry| module_id(entry) == Some(*reader))
            .filter_map(provides)
            .flatten()
            .any(|capability| capability == PORT_RULE_CAPABILITY)
    })
}

/// Record what a `catalog.list` reply that was read for another reason says.
#[allow(dead_code, reason = "the federation probe library reads no catalog")]
pub(crate) fn note_catalog(store: &EncryptedStore, catalog: Option<&Value>) {
    store.set_port_rules_ready(catalog.is_some_and(declared));
}

/// Ask the supervisor now and record the answer. Without an answer the store keeps
/// refusing: a card that can't show the port would hide where the key goes, and a key that
/// Code Tools can't place helps nobody.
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
    let ready = catalog.as_ref().is_some_and(declared);
    store.set_port_rules_ready(ready);
    ready
}

/// Whether a reply says that a module here can't read the secret's address.
pub(crate) fn unsupported_body(reply: &Value) -> bool {
    reply["error"]["code"] == "secret_port_unsupported"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approvals_and_code_tools_must_each_declare_it_themselves() {
        let entry = |module: &str, provides: &[&str]| json!({"module_id":module,"capabilities":{"provides":provides}});
        let catalog = |entries: &[Value]| json!({"modules":entries});
        let approvals = entry("cingulate", &["grant-card-batch/v1", PORT_RULE_CAPABILITY]);
        let tools = entry("aft", &[PORT_RULE_CAPABILITY]);
        assert!(declared(&catalog(&[approvals.clone(), tools.clone()])));
        assert!(declared(&catalog(&[tools.clone(), approvals.clone()])));
        for incomplete in [
            vec![approvals.clone()],
            vec![tools.clone()],
            vec![approvals.clone(), entry("aft", &["other/v1"])],
            vec![entry("cingulate", &["signature-list/v1"]), tools.clone()],
            vec![approvals, entry("claustrum", &[PORT_RULE_CAPABILITY])],
            vec![tools, json!({"module_id":"cingulate"})],
        ] {
            assert!(!declared(&catalog(&incomplete)), "{incomplete:?}");
        }
        assert!(!declared(&json!({})));
    }
}
