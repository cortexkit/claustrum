//! File fleet secret cards using the daemon's single consent feed worker.

use super::{
    broker_action_clock, read_feed, store_call, Cingulate, EncryptedStore, GrantFilingReply,
    OutboundError, PhoneRequests, CALL_TIMEOUT,
};
use serde_json::{json, Value};
use std::sync::Arc;

fn advertised(catalog: &Value) -> bool {
    catalog["modules"].as_array().is_some_and(|modules| {
        modules.iter().any(|entry| {
            entry["module_id"] == "cingulate"
                && entry["capabilities"]["provides"]
                    .as_array()
                    .is_some_and(|provides| {
                        [
                            "grant-card-alternatives/v1",
                            "secret-use-envelope/v1",
                            "secret-use-statement-fleet/v1",
                        ]
                        .iter()
                        .all(|required| provides.iter().any(|cap| cap == *required))
                    })
        })
    })
}

pub(super) async fn run_pass(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    mut feed_read: bool,
) {
    let clock = broker_action_clock();
    if store_call(store, move |store| {
        store.sweep_agent_card_filings(clock(), feed_read)
    })
    .await
    .is_err()
    {
        return;
    }
    let clock = broker_action_clock();
    let Ok(candidates) = store_call(store, move |store| {
        store.agent_card_filing_candidates(clock())
    })
    .await
    else {
        return;
    };
    let catalog = if candidates.is_empty() {
        None
    } else {
        let request = json!({"op":"catalog.list"});
        cingulate
            .0
            .control_request(&request, CALL_TIMEOUT)
            .await
            .ok()
    };
    if let Some(catalog) = &catalog {
        // Approvals may have been replaced by an older version since the last look.
        crate::secret_ports::note_catalog(store, Some(catalog));
    }
    if catalog.as_ref().is_some_and(advertised) {
        for id in candidates {
            let claim_id = id.clone();
            let clock = broker_action_clock();
            let Ok(Some(attempt)) = store_call(store, move |store| {
                store.claim_agent_card_filing(&claim_id, clock(), feed_read)
            })
            .await
            else {
                continue;
            };
            let result = cingulate.call_raw("consent.request", attempt.body).await;
            let reply = match result {
                Ok(body)
                    if body.pointer("/error/class").and_then(Value::as_str)
                        == Some("transient") =>
                {
                    GrantFilingReply::Unknown
                }
                Err(OutboundError::ModuleRefused { refusal, .. })
                    if refusal
                        .as_ref()
                        .is_some_and(|body| body["class"] == "transient") =>
                {
                    GrantFilingReply::Unknown
                }
                Err(OutboundError::Refused { .. }) => GrantFilingReply::Unknown,
                result => GrantFilingReply::from_result(result),
            };
            let retry = attempt.retry;
            let recorded = store_call(store, move |store| {
                let (card_id, failed) = match &reply {
                    GrantFilingReply::Filed(id) => (Some(id.as_str()), false),
                    GrantFilingReply::Unknown => (None, false),
                    GrantFilingReply::Failed => (None, true),
                };
                store.record_agent_card_filing(&id, card_id, retry, failed)
            })
            .await;
            if recorded.is_err() {
                return;
            }
            if retry {
                feed_read = read_feed(cingulate, store, phone, acknowledged).await == Some(true);
                let clock = broker_action_clock();
                let _ = store_call(store, move |store| {
                    store.sweep_agent_card_filings(clock(), feed_read)
                })
                .await;
            }
        }
    }
    let clock = broker_action_clock();
    let Ok(withdrawals) =
        store_call(store, move |store| store.agent_card_withdrawals(clock())).await
    else {
        return;
    };
    for id in withdrawals {
        if cingulate.withdraw(&id).await {
            let _ = store_call(store, move |store| store.confirm_agent_card_withdrawal(&id)).await;
        }
    }
}
