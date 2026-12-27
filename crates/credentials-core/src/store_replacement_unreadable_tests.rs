use super::*;
use crate::engine::{ReauthReason, Reconciliation, RefreshEngine};
use crate::engine_tests::{reached, ProviderGate};
use std::sync::Arc;
use std::time::Duration;

const LOGIN: &str = "oauth:rotating";
const APP: &str = "github_app:fixture";
const STATIC: &str = "apikey:fixture";
const CLAUDE: &str = "oauth:anthropic";
const COPILOT: &str = "copilot:github";

fn set_ledger_readable(store: &EncryptedStore, readable: bool) {
    let sql = if readable {
        "ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger"
    } else {
        "ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger"
    };
    store.with_raw_conn(|conn| conn.execute_batch(sql)).unwrap();
}

fn queue_unreadable_notice(store: &EncryptedStore, id: &str, at_ms: i64, state: ReplacementState) {
    let err = store
        .apply_replacement(Some(&event(id, at_ms, state)))
        .unwrap_err();
    assert!(matches!(err, StoreOpError::Store(message) if message.contains("replacement_ledger")));
}

fn make_login_store(desc: &StorageDescriptor) -> EncryptedStore {
    let store = open_store(desc, SEED);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    store
        .create(LOGIN, &login("stub", "access", "old-refresh"))
        .unwrap();
    store
}

fn assert_no_notice_write(store: &EncryptedStore) {
    assert!(!store.replacement_pending());
    assert!(fence_rows(store).is_empty());
    assert_eq!(
        ledger_rows(store),
        vec![(A.to_string(), 10, "kept".into(), "kept".into())]
    );
    assert_ledger_audit(store, &[("computer_kept", A, "kept")]);
}

#[tokio::test]
async fn unclassified_keep_allows_admission_commit_and_sign_in_after_read_recovery() {
    let (_root, desc) = tmp_descriptor();
    drop(make_login_store(&desc));
    let (engine, calls) = engine(open_store(&desc, SEED), StubAdapter::new("stub"));
    let store = engine.store();
    let before = write_state(store);
    let snapshot = store.get_with_stale_pending_and_digest(LOGIN).unwrap();
    let new = login("stub", "fresh-access", "fresh-refresh");
    let commit = || store.commit_refresh(LOGIN, 1, &snapshot.incarnation, &new, None);
    let sign_in = || {
        store.create(
            "oauth:fresh",
            &login("stub", "other-access", "other-refresh"),
        )
    };
    engine.set_before_open_intent_hook(|store| {
        set_ledger_readable(store, false);
        queue_unreadable_notice(store, A, 10, Kept);
    });
    assert!(matches!(
        engine.get(LOGIN, None, true).await,
        Err(EngineError::Store(StoreOpError::Store(_)))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(store.read_intent(LOGIN).unwrap().is_none());
    assert!(matches!(commit(), Err(StoreOpError::Store(_))));
    assert!(matches!(sign_in(), Err(StoreOpError::Store(_))));
    assert!(!store.replacement_pending());

    set_ledger_readable(store, true);
    assert_eq!(write_state(store), before);
    assert_eq!(store.get(LOGIN).unwrap().record_version, 1);
    assert!(store.replacement.queue.lock().unwrap().committed.is_none());
    // A public commit can classify the notice without waiting for the watch to retry.
    assert_eq!(commit().unwrap(), 2);
    assert!(store.replacement.queue.lock().unwrap().committed.is_some());
    sign_in().unwrap();
    let renewed = engine.get(LOGIN, None, true).await.unwrap();
    assert_rotated(&renewed, 3);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(store.read_intent(LOGIN).unwrap().is_none());
    assert_eq!(store.retry_replacement().unwrap(), Ignored);
    assert_no_notice_write(store);
}

#[test]
fn first_durable_admission_classifies_a_transition_behind_an_unclassified_replay() {
    let (_root, desc) = tmp_descriptor();
    drop(make_login_store(&desc));
    let store = open_store(&desc, SEED);
    let snapshot = store.get_with_stale_pending_and_digest(LOGIN).unwrap();
    let before = write_state(&store);
    set_ledger_readable(&store, false);
    queue_unreadable_notice(&store, A, 10, Kept);
    queue_unreadable_notice(&store, B, 11, Replaced);
    assert!(!store.replacement_pending());
    set_ledger_readable(&store, true);
    assert!(store.get(LOGIN).is_ok(), "a read does not classify notices");

    let error = refusal(&store, || {
        store.open_intent_for_snapshot(LOGIN, &snapshot, &refresh_token_hash("old-refresh"))
    });
    assert!(matches!(error, StoreOpError::NeedsReauth));
    assert!(matches!(store.get(LOGIN), Err(StoreOpError::NeedsReauth)));
    assert_eq!(write_state(&store), before);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert!(held(&store));
    assert_eq!(store.meta(LOGIN).unwrap().state, RecordState::NeedsReauth);
    assert_eq!(fence_rows(&store).len(), 1);
    assert_ledger_audit(
        &store,
        &[
            ("computer_kept", A, "kept"),
            ("computer_replaced", B, "replaced"),
        ],
    );
}

fn assert_rotated(record: &VaultRecord, version: u64) {
    assert_eq!(record.record_version, version);
    assert_eq!(record.payload.expose(), b"refreshed-access");
    assert_eq!(
        record.oauth.as_ref().unwrap().refresh_token.expose(),
        "rotated-refresh"
    );
}

#[tokio::test]
async fn replay_and_inconsistent_notices_do_not_interrupt_a_flight_that_seeded_the_ledger() {
    for (id, at_ms, expected) in [
        (A, 10, Ignored),
        (B, 9, Inconsistent),
        (B, 10, Inconsistent),
        (A, 11, Inconsistent),
    ] {
        let (_root, desc) = tmp_descriptor();
        drop(make_login_store(&desc));
        let gate = ProviderGate::default();
        let (engine, calls) = engine(
            open_store(&desc, SEED),
            StubAdapter::new("stub").with_gate(gate.clone()),
        );
        let store = engine.store();
        assert!(store.replacement.queue.lock().unwrap().committed.is_none());
        let mut read = tokio::spawn({
            let engine = engine.clone();
            async move { engine.get(LOGIN, None, true).await }
        });
        reached(gate.entered.notified(), &mut read).await;
        assert!(store.replacement.queue.lock().unwrap().committed.is_some());
        assert_eq!(apply(store, id, at_ms, Kept), expected);
        gate.release.notify_one();
        assert_rotated(&read.await.unwrap().unwrap(), 2);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert!(store.read_intent(LOGIN).unwrap().is_none());
        assert_no_notice_write(store);
    }
}

#[tokio::test(start_paused = true)]
async fn paused_flight_retries_an_unreadable_ledger_but_not_a_known_transition() {
    for (id, recover_during_save) in [(A, true), (A, false), (B, false)] {
        let (_root, desc) = tmp_descriptor();
        drop(make_login_store(&desc));
        let gate = ProviderGate::default();
        let (flight, calls) = engine(
            open_store(&desc, SEED),
            StubAdapter::new("stub").with_gate(gate.clone()),
        );
        let store = flight.store();
        let mut read = tokio::spawn({
            let flight = flight.clone();
            async move { flight.get(LOGIN, None, true).await }
        });
        reached(gate.entered.notified(), &mut read).await;
        let intent = store.read_intent(LOGIN).unwrap().unwrap();
        let before = write_state(store);
        set_ledger_readable(store, false);
        if id == A {
            assert_eq!(apply(store, A, 10, Kept), Ignored);
        } else {
            queue_unreadable_notice(store, B, 11, Replaced);
        }
        let started = tokio::time::Instant::now();
        gate.release.notify_one();
        if recover_during_save {
            // Advance the paused clock past the initial failed save, but not the next try.
            let repair_after = Duration::from_millis(100);
            tokio::select! {
                result = &mut read => panic!("the save did not wait for repair: {result:?}"),
                _ = tokio::time::sleep(repair_after) => set_ledger_readable(store, true),
            }
            assert_rotated(&read.await.unwrap().unwrap(), 2);
            assert!(started.elapsed() > repair_after);
            assert!(store.read_intent(LOGIN).unwrap().is_none());
        } else {
            let result = read.await.unwrap();
            if id == A {
                assert!(matches!(
                    result,
                    Err(EngineError::Store(StoreOpError::Store(_)))
                ));
                assert!(started.elapsed() <= crate::engine::SAVE_RETRY_LIMIT);
                assert!(
                    started.elapsed()
                        >= crate::engine::SAVE_RETRY_LIMIT - Duration::from_millis(250)
                );
            } else {
                assert!(matches!(
                    result,
                    Err(EngineError::Store(StoreOpError::NeedsReauth))
                ));
                assert_eq!(
                    started.elapsed(),
                    Duration::ZERO,
                    "a pending hold is not a save retry"
                );
            }
            assert_eq!(store.read_intent(LOGIN).unwrap(), Some(intent));
            assert!(matches!(
                flight.get(LOGIN, None, false).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
            set_ledger_readable(store, true);
            assert_eq!(write_state(store), before);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        if id == B {
            assert_eq!(store.retry_replacement().unwrap(), Applied);
            assert!(store.read_intent(LOGIN).unwrap().is_none());
            assert!(held(store));
            assert_eq!(store.meta(LOGIN).unwrap().state, RecordState::NeedsReauth);
            assert_ledger_audit(
                store,
                &[
                    ("computer_kept", A, "kept"),
                    ("computer_replaced", B, "replaced"),
                ],
            );
            continue;
        }
        assert_eq!(store.retry_replacement().unwrap(), Ignored);
        assert_no_notice_write(store);
        drop(flight);
        let (reopened, _) = engine(open_store(&desc, SEED), StubAdapter::new("stub"));
        let outcomes = reopened.reconcile().await.unwrap();
        if recover_during_save {
            assert!(outcomes.is_empty());
            assert_rotated(&reopened.store().get(LOGIN).unwrap(), 2);
        } else {
            assert!(
                matches!(outcomes.as_slice(), [Reconciliation::NeedsReauth { credential_id, reason: ReauthReason::NoValidityCheck }] if credential_id == LOGIN)
            );
            assert!(reopened.store().read_intent(LOGIN).unwrap().is_none());
            assert_eq!(reopened.store().meta(LOGIN).unwrap().record_version, 1);
        }
        assert_no_notice_write(reopened.store());
    }
}

#[test]
fn unresolved_notice_refuses_new_move_and_settlement_until_the_ledger_can_be_read() {
    use super::pending_tests::{begin, enrollment};

    let (_root, desc) = tmp_descriptor();
    let store = make_login_store(&desc);
    enrollment(&store);
    let leaving = "oauth:leaving";
    store
        .create(leaving, &login("stub", "leaving-access", "leaving-refresh"))
        .unwrap();
    begin(&store, leaving, B).unwrap();
    assert!(store.note_login_move_attempt(B).unwrap());
    drop(store);
    let store = open_store(&desc, SEED);
    let before = write_state(&store);
    let settle = || store.finish_login_move_audited(B, "pairing-1");
    set_ledger_readable(&store, false);
    queue_unreadable_notice(&store, A, 10, Kept);
    assert!(matches!(
        begin(&store, LOGIN, A),
        Err(StoreOpError::Store(_))
    ));
    assert!(matches!(settle(), Err(StoreOpError::Store(_))));
    set_ledger_readable(&store, true);
    assert_eq!(write_state(&store), before);
    assert!(settle().unwrap());
    assert!(store.replacement.queue.lock().unwrap().committed.is_some());
    begin(&store, LOGIN, A).unwrap();
    assert_eq!(store.retry_replacement().unwrap(), Ignored);
    assert_no_notice_write(&store);
}

#[tokio::test]
async fn reconciliation_can_seed_the_ledger_before_the_watch_starts() {
    let (_root, desc) = tmp_descriptor();
    let store = make_login_store(&desc);
    store
        .open_intent(LOGIN, 1, &refresh_token_hash("old-refresh"))
        .unwrap();
    drop(store);
    let (engine, _) = engine(open_store(&desc, SEED), StubAdapter::new("stub"));
    let store = engine.store();
    assert!(store.replacement.queue.lock().unwrap().committed.is_none());
    assert!(
        matches!(engine.reconcile().await.unwrap().as_slice(), [Reconciliation::NeedsReauth { credential_id, reason: ReauthReason::NoValidityCheck }] if credential_id == LOGIN)
    );
    set_ledger_readable(store, false);
    assert_eq!(apply(store, A, 10, Kept), Ignored);
    set_ledger_readable(store, true);
    assert_no_notice_write(store);
}

#[tokio::test]
async fn unresolved_notice_defers_claude_and_copilot_admission_but_not_app_or_static_reads() {
    use crate::engine::CopilotUsageError;
    use crate::refresh_adapters::{fixture::FixtureTransport, github_copilot::ADAPTER_NAME};

    for claude_first in [true, false] {
        let (_root, desc) = tmp_descriptor();
        let store = make_login_store(&desc);
        store
            .create(CLAUDE, &login("anthropic", "claude-access", ""))
            .unwrap();
        store
            .create(
                COPILOT,
                &login(ADAPTER_NAME, "copilot-access", "copilot-token"),
            )
            .unwrap();
        store
            .create(APP, &login(APP_ADAPTER, "app-access", "app-fixture"))
            .unwrap();
        store
            .create(STATIC, &static_record(CredentialKind::Opaque))
            .unwrap();
        drop(store);

        let store = Arc::new(open_store(&desc, SEED));
        let target = store.copilot_usage_target(COPILOT).unwrap();
        let before = write_state(&store);
        let http = Arc::new(FixtureTransport::ok(401, Vec::new()));
        let engine = RefreshEngine::new(store.clone(), vec![], http.clone());
        set_ledger_readable(&store, false);
        queue_unreadable_notice(&store, A, 10, Kept);
        assert!(matches!(
            store.long_lived_plan_probe(CLAUDE),
            Err(StoreOpError::Store(_))
        ));
        assert!(matches!(
            engine.prepare_claude_identity_probe(CLAUDE).await,
            Err(EngineError::Store(StoreOpError::Store(_)))
        ));
        assert!(matches!(
            engine.copilot_usage(target.clone()).await,
            Err(CopilotUsageError::Store(StoreOpError::Store(_)))
        ));
        assert!(http.requests().is_empty());
        assert!(engine.get(APP, None, false).await.is_ok());
        assert_eq!(
            engine.get(STATIC, None, false).await.unwrap().kind,
            CredentialKind::Opaque
        );

        set_ledger_readable(&store, true);
        assert_eq!(write_state(&store), before);
        assert!(store.replacement.queue.lock().unwrap().committed.is_none());
        if claude_first {
            assert!(engine
                .prepare_claude_identity_probe(CLAUDE)
                .await
                .unwrap()
                .is_some());
        } else {
            assert!(engine.copilot_usage(target.clone()).await.is_ok());
        }
        assert!(store.replacement.queue.lock().unwrap().committed.is_some());
        if claude_first {
            assert!(engine.copilot_usage(target).await.is_ok());
        } else {
            assert!(engine
                .prepare_claude_identity_probe(CLAUDE)
                .await
                .unwrap()
                .is_some());
        }
        assert_eq!(http.requests().len(), 1);
        assert_eq!(store.retry_replacement().unwrap(), Ignored);
        assert_no_notice_write(&store);
    }
}
