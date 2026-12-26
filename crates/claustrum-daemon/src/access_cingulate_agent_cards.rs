//! File fleet secret cards using the daemon's single consent feed worker.

use super::{
    approval_clock, read_feed, store_call, Cingulate, EncryptedStore, GrantFilingReply,
    OutboundError, PhoneRequests, CALL_TIMEOUT,
};
use crate::{
    secret_call_route::browser_reads_sign_in, secret_switch_preflight::CARD_FEATURES,
    supervisor_catalog::declares,
};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc, time::Duration};

/// What Approvals declares when it takes a card whose yes also covers pressing a website's
/// sign-in button.
const SIGN_IN_CAPABILITY: &str = "secret-sign-in/v1";
/// What Approvals declares when it leaves a choice that has run out off an open card. Then a
/// card with prepared permissions can wait for a day.
const CARD_WAITS_CAPABILITY: &str = "grant-card-waits/v1";
/// What an app names when it can show and answer such a card.
const SIGN_IN_FEATURE: &str = "secret-sign-in";
/// THRESHOLD: how long a card waits for Approvals to say whether the person's apps can show
/// that a yes also covers signing in. Without an answer the card asks only for the use of the
/// secret, and the browser asks again before it presses the button.
const APP_FEATURES_WAIT_LIMIT: Duration = Duration::from_secs(3);

/// Whether a card may also cover signing in: the installed Approvals takes it, and the
/// installed browser module can read the reply that such a permission gets. Otherwise the
/// person would say yes to something that the browser can't use.
pub(super) fn takes_sign_in(catalog: &Value) -> bool {
    declares(catalog, "cingulate", &[SIGN_IN_CAPABILITY]) && browser_reads_sign_in(catalog)
}

/// Read a `consent.app_features` reply. At least one app has looked at cards lately, and none
/// of them lacks what a card that covers signing in needs. An app that lacks it couldn't show
/// what the person agrees to, and Approvals would refuse its yes.
fn every_app_shows_sign_in(reply: &Value) -> bool {
    let shows = |app: &Value| {
        app["lacks"].as_array().is_some_and(|lacks| {
            lacks
                .iter()
                .all(|feature| feature.as_str().is_some_and(|name| name != SIGN_IN_FEATURE))
        })
    };
    reply["apps"]
        .as_array()
        .is_some_and(|apps| !apps.is_empty() && apps.iter().all(shows))
}

/// Every doubt is a no: no answer in time, a refusal, or a reply that can't be read.
async fn sign_in_is_shown(asking: impl Future<Output = Result<Value, OutboundError>>) -> bool {
    match tokio::time::timeout(APP_FEATURES_WAIT_LIMIT, asking).await {
        Ok(Ok(reply)) => every_app_shows_sign_in(&reply),
        Ok(Err(_)) | Err(_) => false,
    }
}

impl Cingulate<'_> {
    /// Whether every app with which the person answers cards can show that a yes also covers
    /// signing in. The caller also has to check [`takes_sign_in`].
    pub(super) async fn apps_show_sign_in(&self) -> bool {
        let features: Vec<&str> = CARD_FEATURES.into_iter().chain([SIGN_IN_FEATURE]).collect();
        sign_in_is_shown(self.call_raw("consent.app_features", json!({"features": features}))).await
    }
}

fn advertised(catalog: &Value) -> bool {
    declares(
        catalog,
        "cingulate",
        &[
            "grant-card-alternatives/v1",
            "secret-use-envelope/v1",
            "secret-use-statement-fleet/v1",
        ],
    )
}

/// Refusals of `consent.detach` that the same call would only get again. Approvals gives
/// others, such as `consent_unavailable`, while it can't use its store.
const LASTING_DETACH_REFUSALS: &[&str] = &[
    "elicitation_invalid_request",
    "elicitation_not_found",
    "elicitation_not_owner",
    "elicitation_requester_refused",
];

/// What `consent.detach` did for one card.
enum DetachOutcome {
    /// Approvals tells the chat when an answer comes, or never will: don't call again.
    Done,
    /// The card was settled already, and this is its record.
    Settled(Value),
    /// Nothing is known, so a later pass calls again.
    Unknown,
}

impl DetachOutcome {
    fn from_reply(reply: Result<Value, OutboundError>, card_id: &str) -> Self {
        let refused = |code: Option<&str>| {
            if code.is_some_and(|code| LASTING_DETACH_REFUSALS.contains(&code)) {
                Self::Done
            } else {
                Self::Unknown
            }
        };
        match reply {
            Err(OutboundError::ModuleRefused { code, .. }) => refused(Some(&code)),
            Err(_) => Self::Unknown,
            Ok(body) if body.get("error").is_some() => refused(body["error"]["code"].as_str()),
            Ok(card) if card["elicitation_id"] != card_id => Self::Unknown,
            Ok(card) => match card["state"].as_str() {
                Some("pending") if card["detached"] == true => Self::Done,
                Some("answered" | "expired" | "withdrawn") => Self::Settled(card),
                _ => Self::Unknown,
            },
        }
    }
}

/// Tell Approvals about the cards that no call waits for any more. It then gives a later
/// answer to the chat that asked.
async fn detach_unasked_cards(cingulate: &Cingulate<'_>, store: &Arc<EncryptedStore>) {
    let clock = approval_clock();
    let Ok(cards) = store_call(store, move |store| store.unasked_agent_cards(clock())).await else {
        return;
    };
    if cards.is_empty()
        || !cingulate
            .0
            .control_request(&json!({"op":"catalog.list"}), CALL_TIMEOUT)
            .await
            .as_ref()
            .is_ok_and(|catalog| declares(catalog, "cingulate", &["consent-detach-vault/v1"]))
    {
        return;
    }
    for card in cards {
        // A call may have asked again while an earlier card was handled.
        if !store.agent_card_is_unasked(&card.request_id) {
            continue;
        }
        let reply = cingulate
            .call_raw("consent.detach", json!({"elicitation_id": card.card_id}))
            .await;
        match DetachOutcome::from_reply(reply, &card.card_id) {
            DetachOutcome::Done => {}
            DetachOutcome::Settled(record) => {
                let clock = approval_clock();
                let applied = store_call(store, move |store| {
                    store.apply_agent_card_record(&record, clock())
                })
                .await;
                if applied.is_err() {
                    continue;
                }
            }
            DetachOutcome::Unknown => continue,
        }
        store.agent_card_detached(&card.request_id);
    }
}

pub(super) async fn run_pass(
    cingulate: &Cingulate<'_>,
    store: &Arc<EncryptedStore>,
    phone: &Arc<PhoneRequests>,
    acknowledged: &mut Option<i64>,
    mut feed_read: bool,
) {
    let clock = approval_clock();
    if store_call(store, move |store| {
        store.sweep_agent_card_filings(clock(), feed_read)
    })
    .await
    .is_err()
    {
        return;
    }
    let clock = approval_clock();
    let Ok((candidates, for_login)) = store_call(store, move |store| {
        let now = clock();
        Ok((
            store.agent_card_filing_candidates(now)?,
            store.unsent_login_card(now)?,
        ))
    })
    .await
    else {
        return;
    };
    let (catalog, apps_show_sign_in) = if candidates.is_empty() {
        (None, false)
    } else {
        let request = json!({"op":"catalog.list"});
        // Both at once, so that a card for a saved login doesn't wait for a second answer.
        tokio::join!(
            async {
                let catalog = cingulate.0.control_request(&request, CALL_TIMEOUT);
                catalog.await.ok()
            },
            async { for_login && cingulate.apps_show_sign_in().await }
        )
    };
    let sign_in = apps_show_sign_in && catalog.as_ref().is_some_and(takes_sign_in);
    let waits_a_day = catalog
        .as_ref()
        .is_some_and(|catalog| declares(catalog, "cingulate", &[CARD_WAITS_CAPABILITY]));
    if let Some(catalog) = &catalog {
        // Approvals may have been replaced by an older version since the last look.
        crate::secret_ports::note_catalog(store, Some(catalog));
    }
    if catalog.as_ref().is_some_and(advertised) {
        for id in candidates {
            let claim_id = id.clone();
            let clock = approval_clock();
            let Ok(Some(attempt)) = store_call(store, move |store| {
                store.claim_agent_card_filing(&claim_id, clock(), feed_read, sign_in, waits_a_day)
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
                let clock = approval_clock();
                let _ = store_call(store, move |store| {
                    store.sweep_agent_card_filings(clock(), feed_read)
                })
                .await;
            }
        }
    }
    let clock = approval_clock();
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
    detach_unasked_cards(cingulate, store).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice;

    #[test]
    fn a_card_covers_signing_in_only_when_every_app_seen_can_show_it() {
        let app = |lacks: Value| json!({"kind":"phone", "lacks":lacks});
        let reply = |apps: &[Value]| json!({"apps":apps});
        let shows = app(json!([]));
        let lacks = app(json!([SIGN_IN_FEATURE]));
        assert!(every_app_shows_sign_in(&reply(slice::from_ref(&shows))));
        assert!(every_app_shows_sign_in(&reply(&[
            shows.clone(),
            shows.clone()
        ])));
        // An app that lacks something else shows neither form of the card.
        let other = app(json!(["grant-card-secrets"]));
        assert!(every_app_shows_sign_in(&reply(&[shows.clone(), other])));
        for no in [
            reply(&[]),
            reply(slice::from_ref(&lacks)),
            reply(&[shows.clone(), lacks.clone()]),
            reply(&[lacks, shows.clone()]),
            reply(&[shows.clone(), app(json!([7]))]),
            reply(&[shows.clone(), json!({"kind":"phone"})]),
            json!({"apps":{}}),
            json!({"error":{"code":"unknown_method"}}),
            Value::Null,
        ] {
            assert!(!every_app_shows_sign_in(&no), "{no}");
        }
    }

    #[test]
    fn a_card_covers_signing_in_only_if_approvals_and_the_browser_module_declare_it() {
        let entry = |module: &str, provides: &[&str]| json!({"module_id":module, "capabilities":{"provides":provides}});
        let catalog = |entries: &[Value]| json!({"modules":entries});
        let approvals = entry("cingulate", &["other/v1", SIGN_IN_CAPABILITY]);
        let browser = entry("cerebellum", &["other/v1", "saved-login-sign-in/v1"]);
        assert!(takes_sign_in(&catalog(&[
            approvals.clone(),
            browser.clone()
        ])));
        for other in [
            catalog(&[entry("cingulate", &["other/v1"]), browser.clone()]),
            catalog(&[entry("aft", &[SIGN_IN_CAPABILITY]), browser]),
            catalog(slice::from_ref(&approvals)),
            catalog(&[
                approvals.clone(),
                entry("cerebellum", &["secret-use-fleet/v1"]),
            ]),
            catalog(&[approvals, entry("aft", &["saved-login-sign-in/v1"])]),
            json!({}),
        ] {
            assert!(!takes_sign_in(&other), "{other}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn approvals_may_answer_about_the_apps_after_3000_ms_and_not_after_3001() {
        let answer_after = |ms| async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(json!({"apps":[{"kind":"phone", "lacks":[]}]}))
        };
        assert!(sign_in_is_shown(answer_after(3_000)).await);
        assert!(!sign_in_is_shown(answer_after(3_001)).await);
    }

    #[test]
    fn a_detach_reply_about_another_card_says_nothing() {
        for state in ["pending", "answered", "withdrawn"] {
            let reply = json!({"elicitation_id":"el_1", "state":state, "detached":true});
            let read = |card| DetachOutcome::from_reply(Ok(reply.clone()), card);
            assert!(!matches!(read("el_1"), DetachOutcome::Unknown), "{state}");
            assert!(matches!(read("el_2"), DetachOutcome::Unknown), "{state}");
        }
    }
}
