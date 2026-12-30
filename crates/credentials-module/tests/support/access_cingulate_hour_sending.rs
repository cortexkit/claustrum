use super::{subject_names::FixedClock, *};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    agent_secret::{AskingScope, SecretSender, SecretUse, UseTarget},
    fleet_record_guard::VerifiedAgentStamp,
    key::{MasterKey, MASTER_KEY_LEN},
    store::{FleetAgentUse, FleetAgentUseAttempt, FleetCardMode, OpenCard},
};

#[path = "access_cingulate_hour_retry.rs"]
mod hour_retry;

const NOW: i64 = 1_800_000_000_000;
const HOUR_CAP: &str = "grant-hour/v1";
const FEATURE_QUERY: [&str; 5] = [
    "grant-card",
    "grant-card-secrets",
    "grant-card-alternatives",
    "secret-use-envelope",
    "grant-hour",
];
const ORIGIN: &str = "https://x.test";

#[test]
fn only_a_registered_approvals_can_confirm_a_missing_hour_option() {
    use agent_cards::{hour_catalog_readiness, HourReadiness};
    let running = json!({"module_id": "cingulate", "state": "running", "ready": false});
    let provided = catalog(true, true, false)[0].clone();
    let read =
        |rows| hour_catalog_readiness(Some(&json!({"catalog_complete":true,"modules":rows})));
    assert!(read(vec![running.clone()]) == HourReadiness::NotReady);
    for missing in [json!(null), json!({}), json!({"provides":[]})] {
        let mut row = running.clone();
        row["capabilities"] = missing;
        assert!(read(vec![row]) == HourReadiness::NotReady);
    }
    assert!(read(vec![provided.clone()]) == HourReadiness::Ready);
    let older = json!({"modules":[provided]});
    assert!(hour_catalog_readiness(Some(&older)) == HourReadiness::Ready);
    assert!(read(vec![running.clone(), provided]) == HourReadiness::Unknown);
    for bad in [json!(false), json!({"provides":1}), json!({"provides":[1]})] {
        let mut row = running.clone();
        row["capabilities"] = bad;
        assert!(read(vec![row]) == HourReadiness::Unknown);
    }
}

#[test]
fn unreadable_hour_catalog_is_not_evidence_of_a_downgrade() {
    use agent_cards::{hour_catalog_readiness, HourReadiness};
    for reply in [
        None,
        Some(json!({})),
        Some(json!({"modules":42})),
        Some(json!({"error":{"code":"unavailable"},"modules":[{"module_id":"cingulate"}]})),
    ] {
        assert!(
            hour_catalog_readiness(reply.as_ref()) == HourReadiness::Unknown,
            "{reply:?}"
        );
    }
}

fn catalog(hour: bool, baseline: bool, sign_in: bool) -> Vec<Value> {
    let mut caps = FLEET_AGENT_CARD_CAPABILITIES.to_vec();
    if !baseline {
        caps.pop();
    }
    caps.extend(hour.then_some(HOUR_CAP));
    caps.extend(sign_in.then_some("secret-sign-in/v1"));
    let mut modules = fleet_agent_catalog(&caps);
    modules[0]["state"] = json!("running");
    modules.push(
        json!({"module_id":"cerebellum", "capabilities":{"provides":["saved-login-sign-in/v1"]}}),
    );
    modules
}

struct Sending {
    fixture: Fixture,
    store: Arc<EncryptedStore>,
    db_path: std::path::PathBuf,
}

impl Sending {
    async fn new() -> Self {
        let fixture = Fixture::new().await;
        fleet_agent_card_seed(&fixture);
        fixture.stand.set_catalog_complete(Some(true));
        fixture
            .stand
            .set_catalog_modules(catalog(true, true, false));
        fixture.answer(APP_FEATURES, apps(&[("phone", &[])]));
        fixture.answer(FILINGS, card_reply("hour-card"));
        // The rig keeps its original store open for the admin surface. Use its seed data in
        // a separate vault whose store the test can actually close and reopen.
        let db_path = fixture._root.join("hour-sending.db");
        fixture
            .rig
            .db()
            .execute("VACUUM INTO ?1", [db_path.to_str().unwrap()])
            .unwrap();
        Self {
            store: Self::open(&db_path),
            fixture,
            db_path,
        }
    }

    fn open(db_path: &std::path::Path) -> Arc<EncryptedStore> {
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db_path.to_str().unwrap().into(),
            },
        };
        let sqlite = credentials_core::test_support::open_ready_sqlite(&descriptor).unwrap();
        let store = EncryptedStore::open(
            sqlite,
            MasterKey::from_bytes([crate::operator_op_tests::SEED; MASTER_KEY_LEN]),
        )
        .unwrap();
        store.fleet_records_caught_up(MIGRATION_FLEET, 0).unwrap();
        Arc::new(store)
    }

    fn restart(&mut self) {
        drop(std::mem::replace(
            &mut self.store,
            Arc::clone(&self.fixture.rig.store),
        ));
        self.store = Self::open(&self.db_path);
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.db_path).unwrap()
    }

    fn ask(&self, agent: &str, epoch: u64, now: i64, login: bool, mode: FleetCardMode) -> OpenCard {
        let scope = AskingScope {
            owner: "prefrontal".into(),
            kind: "head".into(),
            scope_ref: agent.into(),
            epoch,
        };
        let target = if login {
            UseTarget::SiteLogin {
                origin: ORIGIN.into(),
            }
        } else {
            UseTarget::ApiKey {
                scheme: "https".into(),
                host: "x.test".into(),
                port: 443,
                path: "/repos/a".into(),
                query: None,
            }
        };
        let call = SecretUse {
            name: if login { "review-login" } else { "review-key" }.into(),
            sender: if login {
                SecretSender::Cerebellum
            } else {
                SecretSender::Aft
            },
            scope: scope.clone(),
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some(agent.into()),
            target,
        };
        let FleetAgentUseAttempt::Done(FleetAgentUse::ApprovalRequired {
            card: Some(card), ..
        }) = self
            .store
            .fleet_agent_use_with_card_mode(
                MIGRATION_MACHINE,
                VerifiedAgentStamp::Head {
                    scope: &scope,
                    agent_id: Some(agent),
                },
                &scope,
                &call,
                false,
                mode,
                || now,
            )
            .unwrap()
        else {
            panic!("expected a card")
        };
        card
    }

    fn hour(&self, agent: &str, now: i64) -> OpenCard {
        self.ask(agent, 1, now, false, FleetCardMode::GrantHour)
    }

    fn state(&self, card: &OpenCard) -> (bool, i64, Option<String>, Option<String>, bool) {
        self.db()
            .query_row(
                "SELECT active, attempts, card_id, settled_card_id, answer_until_ms IS NOT NULL
             FROM secret_agent_cards WHERE request_id=?1",
                [&card.request_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap()
    }

    fn claim(&self, card: &OpenCard) -> Value {
        self.store
            .claim_agent_card_filing(&card.request_id, NOW + 2, true, false)
            .unwrap()
            .unwrap()
            .body
    }

    async fn pass(&self, now: i64) {
        let _clock = FixedClock::at(now);
        let outbound = self.fixture.client();
        wait_for_signal(agent_cards::run_pass(
            &Cingulate::new(&outbound),
            &self.store,
            &Arc::default(),
            &mut Some(self.store.access_answers_cursor().unwrap()),
            true,
        ))
        .await;
    }
}

#[tokio::test]
async fn restarting_approvals_does_not_cancel_an_unsent_hour() {
    let t = Sending::new().await;
    let card = t.hour("first", NOW);
    for (state, complete) in [
        ("restarting", Some(true)),
        ("starting", Some(true)),
        ("stopped", Some(true)),
        ("running", Some(false)),
        ("running", None),
    ] {
        t.fixture.stand.set_catalog_complete(complete);
        t.fixture
            .stand
            .set_catalog_modules(vec![json!({"module_id":"cingulate", "state":state})]);
        t.pass(NOW + 1).await;
        assert_eq!(t.state(&card), (true, 0, None, None, false), "{state}");
        assert!(t.fixture.requests(FILINGS).is_empty());
    }
    t.fixture.stand.set_catalog_complete(Some(true));
    t.fixture
        .stand
        .set_catalog_modules(catalog(true, true, false));
    t.pass(NOW + 2).await;
    assert_eq!(t.state(&card).2.as_deref(), Some("hour-card"));
    assert_eq!(t.fixture.requests(FILINGS).len(), 1);
}

#[tokio::test]
async fn first_hour_send_needs_positive_apps_and_catalog_after_restart() {
    let capable = catalog(true, true, false);
    let ready = json!({"apps":[{"kind":"future-app", "lacks":[]}]});
    for (reply, modules, ends) in [
        (json!({"apps":[]}), capable.clone(), true),
        (
            json!({"apps":[{"lacks":[]},{"lacks":["grant-hour"]}]}),
            capable.clone(),
            true,
        ),
        (json!({"apps":[{"lacks":[]},{}]}), capable.clone(), true),
        (json!({"apps":[{"lacks":{}}]}), capable.clone(), true),
        (json!({"apps":[{"lacks":[42]}]}), capable.clone(), true),
        (
            json!({"error":{"code":"unavailable"},"apps":[]}),
            capable.clone(),
            false,
        ),
        (json!({}), capable.clone(), false),
        (json!({"apps":{}}), capable.clone(), false),
        (ready.clone(), vec![], false),
        (ready.clone(), catalog(true, false, false), false),
        (ready.clone(), catalog(false, true, false), true),
        (ready.clone(), catalog(false, false, false), true),
    ] {
        let mut t = Sending::new().await;
        let card = t.hour("first", NOW);
        t.restart();
        t.fixture.stand.set_catalog_modules(modules);
        t.fixture.answer(APP_FEATURES, Reply::Ok(reply.clone()));
        t.pass(NOW + 1).await;
        assert_eq!(
            t.fixture.requests(APP_FEATURES),
            [json!({"features":FEATURE_QUERY})]
        );
        assert!(t.fixture.requests(FILINGS).is_empty());
        assert_eq!(t.state(&card), (!ends, 0, None, None, false), "{reply}");
        if ends {
            let old = t.ask("first", 1, NOW + 2, false, FleetCardMode::Old);
            assert_ne!(old.request_id, card.request_id);
            assert!(old.expires_at_ms < card.expires_at_ms);
            t.fixture
                .stand
                .set_catalog_modules(catalog(false, true, false));
            t.pass(NOW + 2).await;
            let bodies = t.fixture.requests(FILINGS);
            assert_eq!(bodies.len(), 1);
            assert!(bodies[0]["grant"].get("hour").is_none());
            assert_eq!(t.state(&old).1, 1);
        } else {
            assert_eq!(t.hour("first", NOW + 2), card);
            t.fixture.stand.set_catalog_modules(capable.clone());
            t.fixture.answer(APP_FEATURES, Reply::Ok(ready.clone()));
            t.pass(NOW + 2).await;
            let bodies = t.fixture.requests(FILINGS);
            assert_eq!(bodies.len(), 1);
            assert!(bodies[0]["grant"]["hour"].is_object());
            assert_eq!(
                t.state(&card),
                (true, 1, Some("hour-card".into()), None, false)
            );
            assert_eq!(t.hour("first", NOW + 3), card);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn hour_app_readiness_timeout_leaves_the_card_unsent() {
    let mut t = Sending::new().await;
    let card = t.hour("first", NOW);
    t.restart();
    let hold = Held::new();
    t.fixture.answer(APP_FEATURES, Reply::Hold(hold.clone()));
    let timeout = async {
        wait_for_signal(hold.arrived()).await;
        tokio::time::advance(Duration::from_secs(3)).await;
    };
    tokio::join!(t.pass(NOW + 1), timeout);
    assert!(t.fixture.requests(FILINGS).is_empty());
    assert_eq!(t.state(&card), (true, 0, None, None, false));
    assert_eq!(t.hour("first", NOW + 2), card);
    t.fixture.answer(APP_FEATURES, apps(&[("desktop", &[])]));
    t.pass(NOW + 2).await;
    assert_eq!(t.state(&card).1, 1);
}

#[tokio::test]
async fn first_hour_filing_does_not_lend_its_readiness_to_the_next_card() {
    for (reply, ends) in [
        (apps(&[("desktop", &["grant-hour"])]), true),
        (Reply::Ok(json!({})), false),
    ] {
        let mut t = Sending::new().await;
        let first = t.hour("first", NOW);
        let second = t.hour("second", NOW + 1);
        assert!(first.request_id < second.request_id);
        t.restart();
        let hold = Held::new();
        t.fixture.answer(FILINGS, Reply::Hold(hold.clone()));
        let change = async {
            wait_for_signal(hold.arrived()).await;
            t.fixture.answer(APP_FEATURES, reply);
            t.fixture.answer(FILINGS, card_reply("second-card"));
            hold.release(card_reply("first-card"));
        };
        tokio::join!(t.pass(NOW + 2), change);
        assert_eq!(t.fixture.requests(FILINGS).len(), 1);
        assert_eq!(
            t.fixture.requests(APP_FEATURES),
            vec![json!({"features":FEATURE_QUERY}); 2]
        );
        assert_eq!(t.state(&first).2.as_deref(), Some("first-card"));
        assert_eq!(t.state(&second), (!ends, 0, None, None, false));
        assert_eq!(t.hour("second", NOW + 3) == second, !ends);
    }
}

fn seed_login(t: &Sending) {
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut};
    use credentials_core::secret::Secret;
    t.store
        .secret_put_audited(
            &SecretPut {
                port: None,
                name: "review-login".into(),
                kind: "site_login".into(),
                host: None,
                path_prefix: None,
                location: None,
                origin: Some(ORIGIN.into()),
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: BASE64_URL_SAFE_NO_PAD.encode(
                    deposit_plaintext(&SecretMaterial::SiteLogin {
                        username: Secret::new("alice".into()),
                        password: Secret::new("fixture-password".into()),
                        otpauth: None,
                    })
                    .expose(),
                ),
            },
            "fixture",
        )
        .unwrap();
}

#[tokio::test]
async fn hour_login_rechecks_sign_in_after_the_previous_filing_and_retries_use_only() {
    for downgrade_app in [true, false] {
        let mut t = Sending::new().await;
        seed_login(&t);
        let first = t.hour("first", NOW);
        let login = t.ask("second", 1, NOW + 1, true, FleetCardMode::GrantHour);
        assert!(first.request_id < login.request_id);
        t.restart();
        t.fixture
            .stand
            .set_catalog_modules(catalog(true, true, true));
        fn is_sign_in(r: &Value) -> bool {
            r["features"]
                .as_array()
                .unwrap()
                .contains(&json!("secret-sign-in"))
        }
        let hold = Held::new();
        t.fixture.answer(FILINGS, Reply::Hold(hold.clone()));
        let change = async {
            wait_for_signal(hold.arrived()).await;
            assert_eq!(
                t.fixture
                    .requests(APP_FEATURES)
                    .iter()
                    .filter(|r| is_sign_in(r))
                    .count(),
                1
            );
            if downgrade_app {
                t.fixture.answer(
                    APP_FEATURES,
                    Reply::Handler(Responder(Arc::new(|params| {
                        Box::pin(async move {
                            if is_sign_in(&params) {
                                apps(&[("desktop", &[]), ("older-phone", &["secret-sign-in"])])
                            } else {
                                apps(&[("desktop", &[]), ("older-phone", &[])])
                            }
                        })
                    }))),
                );
            } else {
                t.fixture
                    .stand
                    .set_catalog_modules(catalog(true, true, false));
            }
            // Approvals has the login, but its filing reply is lost.
            t.fixture.answer(FILINGS, Reply::Ok(json!({})));
            hold.release(card_reply("first-card"));
        };
        tokio::join!(t.pass(NOW + 2), change);
        let queries = t.fixture.requests(APP_FEATURES);
        assert_eq!(queries.iter().filter(|r| is_sign_in(r)).count(), 2);
        assert_eq!(queries.iter().filter(|r| !is_sign_in(r)).count(), 2);
        let bodies = t.fixture.requests(FILINGS);
        assert_eq!(bodies.len(), 2);
        let body = &bodies[1];
        assert!(body["grant"]["hour"].is_object());
        let statement = decoded_card_field(&body["grant"]["local_statement_b64url"]);
        assert!(statement.get("sign_in").is_none());
        assert_eq!(statement["request_expires_at_ms"], login.expires_at_ms);
        assert_eq!(t.state(&login), (true, 1, None, None, false));
        t.restart();
        t.fixture
            .stand
            .set_catalog_modules(catalog(true, true, true));
        t.fixture.answer(APP_FEATURES, apps(&[("desktop", &[])]));
        t.fixture.answer(FILINGS, card_reply("login-card"));
        t.pass(NOW + 3).await;
        assert_eq!(t.fixture.requests(APP_FEATURES), queries);
        assert_eq!(&t.fixture.requests(FILINGS)[2], body);
        assert_eq!(t.ask("second", 1, NOW + 4, true, FleetCardMode::Old), login);
    }
}

#[tokio::test]
async fn hour_resends_refresh_the_catalog_without_asking_apps() {
    use credentials_core::store::{FiledCard, FiledCardKind};
    for state in ["lost reply", "lost card", "closed recovery"] {
        for updated in ["ready", "downgraded", "unlisted"] {
            let mut t = Sending::new().await;
            let first = t.hour("first", NOW);
            let second = t.hour("second", NOW + 1);
            assert!(first.request_id < second.request_id);
            let body = t.claim(&second);
            if state == "lost card" {
                t.store
                    .record_agent_card_filing(&second.request_id, Some("lost-card"), false, false)
                    .unwrap();
                assert!(t
                    .store
                    .forget_lost_card(
                        &FiledCard {
                            kind: FiledCardKind::Secret,
                            request: second.request_id.clone(),
                            card_id: "lost-card".into(),
                        },
                        NOW + 2
                    )
                    .unwrap());
            } else if state == "closed recovery" {
                t.claim(&first);
                t.db()
                    .execute("UPDATE secret_agent_cards SET active=0", [])
                    .unwrap();
                t.fixture.answer(WITHDRAW, card_reply("first-card"));
            }
            t.restart();
            let hold = Held::new();
            t.fixture.answer(FILINGS, Reply::Hold(hold.clone()));
            let reads = t.fixture.stand.catalog_reads();
            let change = async {
                wait_for_signal(hold.arrived()).await;
                // This reply would block a first send but must not be queried for a resend.
                t.fixture
                    .answer(APP_FEATURES, apps(&[("old-desktop", &["grant-hour"])]));
                t.fixture.stand.set_catalog_modules(match updated {
                    "ready" => catalog(true, true, false),
                    "downgraded" => catalog(false, false, false),
                    _ => vec![],
                });
                t.fixture.answer(FILINGS, card_reply("second-card"));
                hold.release(card_reply("first-card"));
            };
            tokio::join!(t.pass(NOW + 2), change);
            let ready = updated == "ready";
            let ended =
                state == "closed recovery" || (state == "lost card" && updated == "downgraded");
            assert_eq!(t.fixture.stand.catalog_reads(), reads + 2);
            assert_eq!(
                t.fixture.requests(APP_FEATURES).len(),
                usize::from(state != "closed recovery")
            );
            let emitted = t.fixture.requests(FILINGS);
            assert_eq!(
                emitted.len(),
                if ready { 2 } else { 1 },
                "{state} / {updated}"
            );
            if ready {
                assert_eq!(emitted[1], body);
            }
            assert_eq!(t.state(&second).0, !ended, "{state} / {updated}");
            assert_eq!(
                t.state(&second).1,
                if ready { 2 } else { 1 },
                "{state} / {updated}"
            );
            if !ended {
                assert_eq!(t.hour("second", NOW + 3), second);
                if ready {
                    // The newly returned old app did not prevent the original card from
                    // settling when an app with hour-grant support answered it.
                    t.restart();
                    t.fixture
                        .answer(ANSWERS, page(1, vec![permanent_answer(&body)]));
                    let clock = FixedClock::at(NOW + 3);
                    let client = t.fixture.client();
                    let cingulate = Cingulate::new(&client);
                    assert_eq!(
                        read_feed(&cingulate, &t.store, &Arc::default(), &mut Some(0)).await,
                        Some(true)
                    );
                    drop(clock);
                    assert_eq!(t.state(&second).3.as_deref(), Some("original-card"));
                    assert_eq!(t.hour("second", NOW + 4), second);
                }
            } else if state == "lost card" {
                let old = t.ask("second", 1, NOW + 3, false, FleetCardMode::Old);
                assert_ne!(old.request_id, second.request_id);
                assert!(old.expires_at_ms < second.expires_at_ms);
            }
        }
    }
}

fn failed_filing() -> Reply {
    Reply::Ok(json!({"error":{"code":"elicitation_invalid_request","class":"permanent"}}))
}

fn permanent_answer(body: &Value) -> Value {
    let mut answer = fleet_agent_card_answer(body, "original-card");
    answer["answered_at_ms"] = json!(NOW + 1);
    answer
}

#[tokio::test]
async fn failed_hour_retry_waits_for_its_last_feed_page_and_acknowledgement() {
    for ending in [
        "empty",
        "winner",
        "unreadable",
        "cannot apply",
        "unacknowledged",
    ] {
        let mut t = Sending::new().await;
        let card = t.hour("first", NOW);
        let body = t.claim(&card);
        let winner = permanent_answer(&body);
        t.restart();
        t.fixture.answer(FILINGS, failed_filing());
        let last = Held::new();
        let ack = Held::new();
        let after_first = last.clone();
        t.fixture.answer(
            ANSWERS,
            Reply::Handler(Responder(Arc::new(move |params| {
                let reply = if params["since"] == 0 {
                    Reply::Ok(json!({"cursor":1, "continuation":1, "records":[
                        {"elicitation_id":"other-card", "state":"expired", "settled_at":NOW}
                    ]}))
                } else {
                    assert_eq!(params["since"], 1);
                    Reply::Hold(after_first.clone())
                };
                Box::pin(async move { reply })
            }))),
        );
        let after_last = ack.clone();
        t.fixture.answer(
            ACK,
            Reply::Handler(Responder(Arc::new(move |params| {
                let reply = if params["cursor"] == 2 {
                    Reply::Hold(after_last.clone())
                } else {
                    Reply::Ok(json!({"ok":true}))
                };
                Box::pin(async move { reply })
            }))),
        );
        let inspect_feed = async {
            wait_for_signal(last.arrived()).await;
            assert_eq!(t.store.access_answers_cursor().unwrap(), 1);
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            last.release(match ending {
                "unreadable" => Reply::Ok(json!({})),
                "cannot apply" => page(2, vec![json!({"elicitation_id":"bad-with-no-state"})]),
                "winner" => page(2, vec![winner.clone()]),
                _ => page(2, vec![]),
            });
            if !matches!(ending, "unreadable" | "cannot apply") {
                wait_for_signal(ack.arrived()).await;
                assert_eq!(t.store.access_answers_cursor().unwrap(), 2);
                assert!(t.state(&card).0);
                ack.release(Reply::Ok(json!({"ok":ending != "unacknowledged"})));
            }
        };
        tokio::join!(t.pass(NOW + 2), inspect_feed);
        assert_eq!(t.fixture.requests(FILINGS), [body]);
        assert!(t.fixture.requests(APP_FEATURES).is_empty());
        assert_eq!(t.state(&card).0, ending != "empty");
        if ending == "winner" {
            assert_eq!(t.state(&card).3.as_deref(), Some("original-card"));
            assert_eq!(t.hour("first", NOW + 3), card);
        } else if ending != "empty" {
            let expected_cursor = if ending == "unacknowledged" { 2 } else { 1 };
            t.restart();
            assert_eq!(t.store.access_answers_cursor().unwrap(), expected_cursor);
            assert_eq!(t.hour("first", NOW + 3), card);
            t.fixture.answer(ANSWERS, page(expected_cursor, vec![]));
            t.fixture.answer(ACK, Reply::Ok(json!({"ok":true})));
            let client = t.fixture.client();
            let cingulate = Cingulate::new(&client);
            let clock = FixedClock::at(NOW + 3);
            let phone = Arc::default();
            let mut cursor = None;
            assert_eq!(
                read_feed(&cingulate, &t.store, &phone, &mut cursor).await,
                Some(true)
            );
            assert_eq!(t.state(&card), (true, 2, None, None, false));
            assert_eq!(
                t.fixture.requests(ANSWERS).last(),
                Some(&json!({"since":expected_cursor}))
            );
            drop(clock);
            t.pass(NOW + 4).await;
            assert_eq!(t.state(&card), (false, 3, None, None, false));
        }
    }
}

#[tokio::test]
async fn definitive_first_hour_failure_closes_but_a_legacy_card_retries_without_hour_support() {
    let mut t = Sending::new().await;
    let hour = t.hour("first", NOW);
    t.fixture.answer(FILINGS, failed_filing());
    t.restart();
    t.pass(NOW + 1).await;
    assert_eq!(t.state(&hour), (false, 1, None, None, false));
    assert!(t.fixture.requests(ANSWERS).is_empty());

    let old = t.ask("first", 1, NOW + 2, false, FleetCardMode::Old);
    assert_ne!(hour.request_id, old.request_id);
    t.fixture
        .stand
        .set_catalog_modules(catalog(false, true, false));
    t.fixture.answer(FILINGS, Reply::Ok(json!({})));
    t.pass(NOW + 2).await;
    assert_eq!(t.state(&old), (true, 1, None, None, false));
    t.restart();
    t.fixture.answer(FILINGS, card_reply("old-card"));
    t.pass(NOW + 3).await;
    assert_eq!(
        t.state(&old),
        (true, 2, Some("old-card".into()), None, false)
    );
    assert_eq!(t.ask("first", 1, NOW + 4, false, FleetCardMode::Old), old);
    let bodies = t.fixture.requests(FILINGS);
    assert_eq!(bodies.len(), 3);
    assert!(bodies[1]["grant"].get("hour").is_none());
    assert_eq!(bodies[1], bodies[2]);
}
