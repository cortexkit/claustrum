//! Delivers committed terminal permission changes on the vault's Approvals route.

use crate::{
    access_cingulate::Cingulate,
    federation::{OutboundClient, OutboundError},
    supervisor_catalog,
};
use credentials_core::store::{terminal_history::Kind, EncryptedStore};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc};

pub(super) async fn run(store: Arc<EncryptedStore>, outbound: OutboundClient) {
    loop {
        send_pending(&store, &outbound).await;
        tokio::time::sleep(super::PASS_INTERVAL).await;
    }
}

async fn send_pending(store: &Arc<EncryptedStore>, outbound: &OutboundClient) {
    pass(
        store,
        || async {
            outbound
                .control_request(
                    &json!({"op":"catalog.list"}),
                    crate::federation::HOME_OP_DEADLINE,
                )
                .await
                .ok()
        },
        |kind, params| async move {
            let cingulate = Cingulate::new(outbound);
            terminal_reply(cingulate.call_raw(kind.method(), params).await)
        },
    )
    .await;
}

fn terminal_reply(reply: Result<Value, OutboundError>) -> bool {
    let refused = |code: Option<&str>, class: Option<&str>| {
        code != Some("elicitation_store_error")
            && (code == Some("invalid_params") || class == Some("permanent"))
    };
    match reply {
        Ok(reply) => {
            reply["recorded"] == true
                || refused(
                    reply["error"]["code"].as_str(),
                    reply["error"]["class"].as_str(),
                )
        }
        Err(OutboundError::ModuleRefused { code, refusal, .. }) => refused(
            Some(&code),
            refusal.as_ref().and_then(|body| body["class"].as_str()),
        ),
        // A failure to open the Approvals route or obtain its reply does not say
        // whether Approvals recorded the report. Keep the same id for the retry.
        Err(_) => false,
    }
}

async fn pass<Catalog, SendReport>(
    store: &Arc<EncryptedStore>,
    catalog: impl FnOnce() -> Catalog,
    mut send: impl FnMut(Kind, Value) -> SendReport,
) where
    Catalog: Future<Output = Option<Value>>,
    SendReport: Future<Output = bool>,
{
    let db = Arc::clone(store);
    let Ok(Ok(end)) = tokio::task::spawn_blocking(move || {
        if db.terminal_history_end()? == 0 {
            return Ok(0);
        }
        db.expire_terminal_reports()?;
        db.terminal_history_end()
    })
    .await
    else {
        return;
    };
    if end == 0 {
        return;
    }
    let Some(catalog) = catalog().await else {
        return;
    };
    for (kind, capability) in [
        (Kind::Given, "history-given/v1"),
        (Kind::Removed, "history-removals/v1"),
    ] {
        let db = Arc::clone(store);
        match capability_status(&catalog, capability) {
            None => continue,
            Some(false) => {
                let _ =
                    tokio::task::spawn_blocking(move || db.forget_terminal_reports(kind, 1, end))
                        .await;
            }
            Some(true) => {
                let mut after = 0;
                loop {
                    let db = Arc::clone(store);
                    let Ok(Ok(Some((seq, params)))) = tokio::task::spawn_blocking(move || {
                        db.next_terminal_report(kind, after, end)
                    })
                    .await
                    else {
                        break;
                    };
                    if !send(kind, params).await {
                        break;
                    }
                    let db = Arc::clone(store);
                    if !matches!(
                        tokio::task::spawn_blocking(
                            move || db.forget_terminal_reports(kind, seq, seq)
                        )
                        .await,
                        Ok(Ok(()))
                    ) {
                        break;
                    }
                    after = seq;
                }
            }
        }
    }
}

fn capability_status(catalog: &Value, capability: &str) -> Option<bool> {
    if supervisor_catalog::declares(catalog, "cingulate", &[capability]) {
        return Some(true);
    }
    if catalog["catalog_complete"] != true {
        return None;
    }
    for entry in supervisor_catalog::modules(catalog)? {
        if supervisor_catalog::module_id(entry).filter(|id| !id.is_empty())? == "cingulate"
            && entry.get("capabilities").is_some()
        {
            // A malformed declaration is not evidence that the capability is absent.
            let caps = entry["capabilities"].as_object()?;
            if caps.contains_key("provides")
                && !supervisor_catalog::provides(entry)?
                    .iter()
                    .all(Value::is_string)
            {
                return None;
            }
        }
    }
    Some(false)
}

#[cfg(test)]
#[path = "terminal_history_tests.rs"]
mod tests;
