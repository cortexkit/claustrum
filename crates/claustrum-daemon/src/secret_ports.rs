//! What the supervisor's list of modules says about saved secrets.
//!
//! Whether Approvals and Code Tools on this computer read a rule that names a port or an IP
//! address: the store refuses to save such a secret, or to file a card for it, until both do.
//!
//! And whether a module that files its own approval card leaves it open for a day.

use std::{sync::Arc, time::Duration};

use credentials_core::{
    agent_secret::{SecretSender, PORT_RULE_CAPABILITY},
    store::EncryptedStore,
};
use serde_json::{json, Value};

use crate::{federation::OutboundClient, supervisor_catalog::declares};

/// How long to wait for the supervisor's list of modules.
pub(crate) const CATALOG_WAIT: Duration = Duration::from_millis(500);

/// The modules that must read such a rule: Approvals shows it on the card, and Code Tools
/// puts the key into a command's connection to that port.
const READERS: [&str; 2] = ["cingulate", "aft"];

/// Whether every reader declares the capability.
fn declared(catalog: &Value) -> bool {
    READERS
        .iter()
        .all(|reader| declares(catalog, reader, &[PORT_RULE_CAPABILITY]))
}

/// Record what a `catalog.list` reply that was read for another reason says.
#[allow(dead_code, reason = "the federation probe library reads no catalog")]
pub(crate) fn note_catalog(store: &EncryptedStore, catalog: Option<&Value>) {
    store.set_port_rules_ready(catalog.is_some_and(declared));
}

/// The supervisor's list of modules now, or `None` without an answer in time.
pub(crate) async fn read_catalog(outbound: Option<&OutboundClient>) -> Option<Value> {
    outbound?
        .control_request(&json!({"op": "catalog.list"}), CATALOG_WAIT)
        .await
        .ok()
}

/// Ask the supervisor now and record the answer. Without an answer the store keeps
/// refusing: a card that can't show the port would hide where the key goes, and a key that
/// Code Tools can't place helps nobody.
pub(crate) async fn refresh(
    store: &Arc<EncryptedStore>,
    outbound: Option<&OutboundClient>,
) -> bool {
    let ready = read_catalog(outbound).await.as_ref().is_some_and(declared);
    store.set_port_rules_ready(ready);
    ready
}

/// What a module declares when the approval card that it files itself stays open after its call
/// ended. Without it, the module takes the card back, and Approvals would refuse every new card
/// for the same request until that ends.
const DAY_CARD_CAPABILITY: &str = "secret-card-day/v1";

/// The modules that use saved secrets for a Fonso and may file such a card.
fn day_card_senders(catalog: &Value) -> Vec<SecretSender> {
    [
        ("aft", SecretSender::Aft),
        ("cerebellum", SecretSender::Cerebellum),
    ]
    .into_iter()
    .filter(|(module, _)| declares(catalog, module, &[DAY_CARD_CAPABILITY]))
    .map(|(_, sender)| sender)
    .collect()
}

/// Ask the supervisor whose card may stay open for a day, and record the answer. No answer
/// means that nobody's may.
pub(crate) async fn refresh_day_card_senders(
    store: &EncryptedStore,
    outbound: Option<&OutboundClient>,
) {
    let catalog = read_catalog(outbound).await;
    store.set_day_card_senders(catalog.as_ref().map(day_card_senders).unwrap_or_default());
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
