//! File fleet secret cards using the daemon's single consent feed worker.

use super::{
    approval_clock, card_filing_reply, read_feed, store_call, Cingulate, EncryptedStore,
    GrantFilingReply, OutboundError, PhoneRequests, CALL_TIMEOUT,
};
use crate::{
    secret_call_route::browser_reads_sign_in,
    secret_switch_preflight::CARD_FEATURES,
    secret_use::ProgramInputReadiness,
    supervisor_catalog::{declares, module_id, modules, provides},
};
use serde_json::{json, Value};
use std::{future::Future, sync::Arc, time::Duration};

/// What Approvals declares when it takes a card whose yes also covers pressing a website's
/// sign-in button.
const SIGN_IN_CAPABILITY: &str = "secret-sign-in/v1";
/// What an app names when it can show and answer such a card.
const SIGN_IN_FEATURE: &str = "secret-sign-in";
const HOUR_CAPABILITY: &str = "grant-hour/v1";
const HOUR_FEATURE: &str = "grant-hour";
const PROGRAM_INPUT_CAPABILITY: &str = "secret-program-input/v1";
const PROGRAM_INPUT_FEATURES: [&str; 3] = [
    "secret-use-approval",
    "secret-use-envelope",
    "secret-program-input",
];
/// THRESHOLD: how long a card waits to learn if Approvals and the apps can show its choices.
const APP_FEATURES_WAIT_LIMIT: Duration = Duration::from_secs(3);

fn program_input_readiness(apps: &Value, catalog: &Value) -> ProgramInputReadiness {
    use ProgramInputReadiness::{NoAppCanShow, Ready, Unavailable};
    if apps.get("error").is_some()
        || catalog.get("error").is_some()
        || !declares(catalog, "cingulate", &[PROGRAM_INPUT_CAPABILITY])
    {
        return Unavailable;
    }
    let Some(apps) = apps["apps"].as_array() else {
        return Unavailable;
    };
    let mut all_read = true;
    for app in apps {
        match (app["kind"].as_str(), app["lacks"].as_array()) {
            (Some(kind), Some(lacks)) if !kind.is_empty() => {
                if lacks.is_empty() {
                    return Ready;
                }
            }
            _ => all_read = false,
        }
    }
    // An app that can't be read might be the one that shows the card.
    if all_read {
        NoAppCanShow
    } else {
        Unavailable
    }
}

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
    /// Ask just before creating a new head card. Filing checks again with its own budget.
    pub(crate) async fn grant_hour_ready(&self) -> bool {
        use crate::secret_ports::{read_catalog, CATALOG_WAIT};

        let (catalog, apps) = tokio::join!(
            read_catalog(Some(self.0)),
            self.apps_show_hour(CATALOG_WAIT)
        );
        apps == HourReadiness::Ready
            && hour_catalog_readiness(catalog.as_ref()) == HourReadiness::Ready
            && catalog.as_ref().is_some_and(advertised)
    }

    /// A single app must show and answer the whole card. Use one budget for the
    /// two independent reads, and don't reuse a previous affirmative answer.
    pub(crate) async fn program_input_readiness(&self) -> ProgramInputReadiness {
        let catalog = json!({"op":"catalog.list"});
        let both = async {
            tokio::join!(
                self.call_bounded(
                    "consent.app_features",
                    json!({"features":PROGRAM_INPUT_FEATURES}),
                    APP_FEATURES_WAIT_LIMIT
                ),
                self.0.control_request(&catalog, APP_FEATURES_WAIT_LIMIT)
            )
        };
        match tokio::time::timeout(APP_FEATURES_WAIT_LIMIT, both).await {
            Ok((Ok(apps), Ok(catalog))) => program_input_readiness(&apps, &catalog),
            Ok(_) | Err(_) => ProgramInputReadiness::Unavailable,
        }
    }

    /// Whether every app with which the person answers cards can show that a yes also covers
    /// signing in. The caller also has to check [`takes_sign_in`].
    pub(super) async fn apps_show_sign_in(&self) -> bool {
        let features: Vec<&str> = CARD_FEATURES.into_iter().chain([SIGN_IN_FEATURE]).collect();
        sign_in_is_shown(self.call_raw("consent.app_features", json!({"features": features}))).await
    }

    pub(super) async fn apps_show_hour(&self, budget: Duration) -> HourReadiness {
        let features: Vec<&str> = CARD_FEATURES.into_iter().chain([HOUR_FEATURE]).collect();
        match tokio::time::timeout(
            budget,
            self.call_raw("consent.app_features", json!({"features": features})),
        )
        .await
        {
            Ok(Ok(reply)) => hour_app_readiness(&reply),
            Ok(Err(_)) | Err(_) => HourReadiness::Unknown,
        }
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum HourReadiness {
    Ready,
    NotReady,
    Unknown,
}

fn hour_app_readiness(reply: &Value) -> HourReadiness {
    let Some(apps) = reply.get("apps").and_then(Value::as_array) else {
        return HourReadiness::Unknown;
    };
    if reply.get("error").is_some() {
        return HourReadiness::Unknown;
    }
    if !apps.is_empty()
        && apps
            .iter()
            .all(|app| app["lacks"].as_array().is_some_and(Vec::is_empty))
    {
        HourReadiness::Ready
    } else {
        HourReadiness::NotReady
    }
}

pub(super) fn hour_catalog_readiness(catalog: Option<&Value>) -> HourReadiness {
    let Some(catalog) = catalog.filter(|catalog| catalog.get("error").is_none()) else {
        return HourReadiness::Unknown;
    };
    let Some(entries) = modules(catalog) else {
        return HourReadiness::Unknown;
    };
    let mut approvals = entries.iter().filter(|e| module_id(e) == Some("cingulate"));
    let Some(entry) = approvals.next() else {
        return HourReadiness::Unknown;
    };
    // During a restart, Approvals temporarily loses its list of capabilities. Only a
    // running provider can confirm that the hour option is missing and end an unsent card.
    if approvals.next().is_some() || entry["state"] != "running" {
        return HourReadiness::Unknown;
    }
    let capabilities = &entry["capabilities"];
    if !capabilities.is_null() && !capabilities.is_object() {
        return HourReadiness::Unknown;
    }
    if capabilities.get("provides").is_some() {
        let Some(caps) = provides(entry).filter(|caps| caps.iter().all(Value::is_string)) else {
            return HourReadiness::Unknown;
        };
        if caps.iter().any(|cap| cap == HOUR_CAPABILITY) {
            return HourReadiness::Ready;
        }
    }
    match catalog["catalog_complete"].as_bool() {
        Some(true) => HourReadiness::NotReady,
        _ => HourReadiness::Unknown,
    }
}

struct FilingReadiness {
    advertised: bool,
    catalog_hour: HourReadiness,
    app_hour: HourReadiness,
    sign_in: bool,
}

impl FilingReadiness {
    async fn read(
        cingulate: &Cingulate<'_>,
        store: &Arc<EncryptedStore>,
        for_hour: bool,
        for_login: bool,
    ) -> Self {
        let request = json!({"op":"catalog.list"});
        let (catalog, app_hour, apps_show_sign_in) = tokio::join!(
            async {
                cingulate
                    .0
                    .control_request(&request, CALL_TIMEOUT)
                    .await
                    .ok()
            },
            async {
                if for_hour {
                    cingulate.apps_show_hour(APP_FEATURES_WAIT_LIMIT).await
                } else {
                    HourReadiness::Unknown
                }
            },
            async { for_login && cingulate.apps_show_sign_in().await }
        );
        if let Some(catalog) = &catalog {
            // Approvals may have been replaced by an older version since the last look.
            crate::secret_ports::note_catalog(store, Some(catalog));
        }
        Self {
            advertised: catalog.as_ref().is_some_and(advertised),
            catalog_hour: hour_catalog_readiness(catalog.as_ref()),
            app_hour,
            sign_in: apps_show_sign_in && catalog.as_ref().is_some_and(takes_sign_in),
        }
    }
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
        let selected = card.clone();
        let clock = approval_clock();
        if !matches!(
            store_call(store, move |store| store
                .agent_card_may_detach(&selected, clock()))
            .await,
            Ok(true)
        ) {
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
    let Ok(candidates) =
        store_call(store, move |store| store.agent_card_filing_plan(clock())).await
    else {
        return;
    };
    if !candidates.is_empty() {
        let initial = async {
            if candidates.iter().any(|card| !card.program_input) {
                // Boxed like the reads below: a pass runs deep inside a request, and these
                // calls held inline fill most of a thread's stack in a debug build.
                Some(
                    Box::pin(FilingReadiness::read(
                        cingulate,
                        store,
                        candidates
                            .iter()
                            .any(|card| card.has_hour && card.attempts == 0),
                        candidates.iter().any(|card| card.unsent_login),
                    ))
                    .await,
                )
            } else {
                None
            }
        };
        let (initial, program_ready) = tokio::join!(initial, async {
            candidates.iter().any(|card| card.program_input)
                && Box::pin(cingulate.program_input_readiness()).await
                    == ProgramInputReadiness::Ready
        });
        let mut filed_in_pass = false;
        for card in candidates {
            let id = card.request_id;
            let unsent = card.attempts == 0;
            if card.program_input && !program_ready {
                // A lost card keeps its request and original bytes while the apps
                // cannot show it. The next filing pass checks readiness again.
                continue;
            }
            // A request (and the feed read after a retry) may have taken long enough for an
            // app or Approvals to change. Cards without an hour grant keep the original snapshot.
            let current;
            let readiness = if card.has_hour && filed_in_pass {
                current = Box::pin(FilingReadiness::read(
                    cingulate,
                    store,
                    unsent,
                    card.unsent_login,
                ))
                .await;
                Some(&current)
            } else {
                initial.as_ref()
            };
            if let Some(readiness) = readiness.filter(|_| card.has_hour) {
                if readiness.catalog_hour == HourReadiness::NotReady
                    || (unsent && readiness.app_hour == HourReadiness::NotReady)
                {
                    let clock = approval_clock();
                    let _ = store_call(store, move |store| {
                        store.end_unsupported_hour_filing(&id, clock(), card.attempts)
                    })
                    .await;
                    continue;
                }
                if readiness.catalog_hour != HourReadiness::Ready
                    || (unsent && readiness.app_hour != HourReadiness::Ready)
                {
                    continue;
                }
            }
            if !card.program_input && !readiness.is_some_and(|ready| ready.advertised) {
                continue;
            }
            let claim_id = id.clone();
            let clock = approval_clock();
            let sign_in = !card.program_input && readiness.is_some_and(|ready| ready.sign_in);
            let Ok(Some(attempt)) = store_call(store, move |store| {
                store.claim_agent_card_filing(&claim_id, clock(), feed_read, sign_in)
            })
            .await
            else {
                continue;
            };
            filed_in_pass = true;
            let reply =
                card_filing_reply(cingulate.call_raw("consent.request", attempt.body).await);
            let retry = attempt.retry;
            let failed_hour_retry =
                card.has_hour && retry && matches!(reply, GrantFilingReply::Failed);
            let recorded_id = id.clone();
            let recorded = store_call(store, move |store| {
                let (card_id, failed) = match &reply {
                    GrantFilingReply::Filed(id) => (Some(id.as_str()), false),
                    GrantFilingReply::Unknown => (None, false),
                    GrantFilingReply::Failed => (None, !failed_hour_retry),
                };
                store.record_agent_card_filing(&recorded_id, card_id, retry, failed)
            })
            .await;
            if recorded.is_err() {
                return;
            }
            if retry {
                // A failed retry tells us nothing about the original card until this read
                // commits and acknowledges the last page. Do not retain an incomplete read's
                // failure for a later pass to act on.
                feed_read = read_feed(cingulate, store, phone, acknowledged).await == Some(true);
                let clock = approval_clock();
                let _ = store_call(store, move |store| {
                    let now = clock();
                    if failed_hour_retry && feed_read {
                        store.end_failed_hour_retry(&id, now, attempt.attempts)?;
                    }
                    store.sweep_agent_card_filings(now, feed_read)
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

    #[tokio::test(start_paused = true)]
    async fn program_approval_reports_unavailable_when_it_cannot_get_the_link_in_time() {
        use std::{
            future::{poll_fn, Future},
            task::Poll,
        };

        let root = credentials_core::test_support::TestTempDir::new("program-readiness-busy-link");
        let outbound = crate::federation::OutboundClient::new(root.join("connection.json"), None);
        outbound
            .with_connection_slot_held_for_test(async {
                let cingulate = Cingulate::new(&outbound);
                let readiness = cingulate.program_input_readiness();
                tokio::pin!(readiness);
                assert!(poll_fn(|cx| Poll::Ready(readiness.as_mut().poll(cx)))
                    .await
                    .is_pending());

                tokio::time::advance(Duration::from_millis(3_001)).await;

                assert!(matches!(
                    poll_fn(|cx| Poll::Ready(readiness.as_mut().poll(cx))).await,
                    Poll::Ready(ProgramInputReadiness::Unavailable)
                ));
            })
            .await;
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
