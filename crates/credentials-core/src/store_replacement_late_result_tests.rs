use super::super::pending_tests::{allow_ledger_writes, fail_ledger_writes, failed_notice};
use super::*;
use crate::engine::RefreshEngine;
use crate::engine_tests::{queue_get_for_refresh, reached};
use crate::refresh_adapters::RefreshError;
use crate::test_support::TestTempDir;
use std::sync::atomic::AtomicUsize;

#[derive(Clone, Copy, Debug)]
enum Reply {
    Success,
    Transport,
    RateLimited,
    EmptyAccess,
    InvalidGrant,
    MissingSubscription,
}

impl Reply {
    const ALL: [Self; 6] = [
        Self::Success,
        Self::Transport,
        Self::RateLimited,
        Self::EmptyAccess,
        Self::InvalidGrant,
        Self::MissingSubscription,
    ];

    fn adapter(self, gate: ProviderGate) -> StubAdapter {
        let adapter = StubAdapter::new("stub").with_gate(gate);
        match self {
            Self::Success => adapter,
            Self::Transport => adapter.with_failure("transport"),
            Self::RateLimited => adapter.with_failure("rate_limited"),
            Self::EmptyAccess => adapter.with_access_token(""),
            Self::InvalidGrant => adapter.with_failure("invalid_grant"),
            Self::MissingSubscription => adapter.with_failure("subscription_required"),
        }
    }

    fn assert_superseded(self, result: ReadResult) {
        assert!(
            matches!(
                (self, &result),
                (
                    Self::Success,
                    Err(EngineError::Store(StoreOpError::CasMismatch))
                ) | (
                    Self::Transport,
                    Err(EngineError::RefreshFailed(RefreshError::Transport(_)))
                ) | (
                    Self::RateLimited,
                    Err(EngineError::RefreshFailed(RefreshError::Status(429, _)))
                ) | (
                    Self::EmptyAccess,
                    Err(EngineError::RefreshFailed(RefreshError::Decode(_)))
                ) | (
                    Self::InvalidGrant,
                    Err(EngineError::RefreshFailed(RefreshError::InvalidGrant(_)))
                ) | (
                    Self::MissingSubscription,
                    Err(EngineError::RefreshFailed(
                        RefreshError::SubscriptionRequired
                    ))
                )
            ),
            "unexpected result for a superseded {self:?}: {result:?}"
        );
    }
}

type ReadResult = Result<VaultRecord, EngineError>;

fn failure_rows(store: &EncryptedStore) -> (i64, i64) {
    store.with_raw_conn(|conn| conn.query_row(
        "SELECT (SELECT COUNT(*) FROM auth_events WHERE credential_id = ?1 AND kind = 'refresh_failed'),
                (SELECT COUNT(*) FROM refresh_outages WHERE credential_id = ?1)",
        [ID], |row| Ok((row.get(0)?, row.get(1)?)),
    )).unwrap()
}

#[test]
fn a_failed_exchange_must_match_each_identity_before_it_can_report_an_outage() {
    for (error, terminal) in [
        (RefreshError::Transport("offline".into()), false),
        (RefreshError::InvalidGrant("ended".into()), true),
        (RefreshError::SubscriptionRequired, true),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(ID, &login("stub", "old-access", "old-refresh"))
            .unwrap();
        let read = || store.get_with_stale_pending_and_digest(ID).unwrap();
        let current = read();
        let intent = store
            .open_intent_for_snapshot(ID, &current, &refresh_token_hash("old-refresh"))
            .unwrap();
        let before = write_state(&store);
        // Change just one field each time, so that another check can't mask a missing one.
        for i in 0..3 {
            let mut mismatch = read();
            let mut other = intent.clone();
            match i {
                0 => mismatch.incarnation.push('x'),
                1 => mismatch.sign_in_id.push('x'),
                _ => other.started_at_ms += 1,
            }
            assert!(!store
                .record_refresh_failure(&mismatch, &other, &error, 100)
                .unwrap());
            assert_eq!(write_state(&store), before);
            assert_eq!(failure_rows(&store), (0, 0));
        }
        assert!(store
            .record_refresh_failure(&current, &intent, &error, 101)
            .unwrap());
        assert!(store.read_intent(ID).unwrap().is_none());
        assert_eq!(failure_rows(&store), (1, 1));
        let audit = store.read_audit(None).unwrap();
        assert_eq!(
            audit
                .iter()
                .filter(|row| row.op == AuditOp::Invalidate.as_str()
                    && row.credential_id.as_deref() == Some(ID))
                .count(),
            usize::from(terminal)
        );
        assert_eq!(
            store.meta(ID).unwrap().state == RecordState::NeedsReauth,
            terminal
        );
    }
}

#[test]
fn a_failed_diagnostic_keeps_neither_a_partial_event_nor_a_spent_intent() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(ID, &login("stub", "old-access", "old-refresh"))
        .unwrap();
    let read = store.get_with_stale_pending_and_digest(ID).unwrap();
    let intent = store
        .open_intent_for_snapshot(ID, &read, &refresh_token_hash("old-refresh"))
        .unwrap();
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER stop_outage BEFORE INSERT ON refresh_outages
         BEGIN SELECT RAISE(ABORT, 'outage fixture'); END;",
            )
        })
        .unwrap();
    let error = RefreshError::Transport("offline".into());
    assert!(!store
        .record_refresh_failure(&read, &intent, &error, 100)
        .unwrap());
    assert!(store.read_intent(ID).unwrap().is_none());
    assert_eq!(failure_rows(&store), (0, 0));
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
}

struct Flight {
    _root: TestTempDir,
    engine: RefreshEngine,
    calls: Arc<AtomicUsize>,
    gate: ProviderGate,
    leader: tokio::task::JoinHandle<ReadResult>,
}

impl Flight {
    async fn pause(reply: Reply, earlier_keep: bool) -> Self {
        let (root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        if earlier_keep {
            assert_eq!(apply(&store, A, 10, Kept), Applied);
        }
        store
            .create(ID, &login("stub", "old-access", "old-refresh"))
            .unwrap();
        let gate = ProviderGate::default();
        let (engine, calls) = engine(store, reply.adapter(gate.clone()));
        let mut leader = tokio::spawn({
            let engine = engine.clone();
            async move { engine.get(ID, None, true).await }
        });
        reached(gate.entered.notified(), &mut leader).await;
        let intent = engine.store().read_intent(ID).unwrap().unwrap();
        assert_eq!(intent.record_version, 1);
        assert_eq!(intent.old_refresh_hash, refresh_token_hash("old-refresh"));
        Self {
            _root: root,
            engine,
            calls,
            gate,
            leader,
        }
    }

    async fn finish(&mut self) -> ReadResult {
        self.gate.release.notify_one();
        let result = (&mut self.leader).await.unwrap();
        // Let an unexpected second exchange finish so it fails the call-count assertion.
        self.gate.release.notify_one();
        result
    }
}

fn assert_needs_reauth(result: ReadResult, reply: Reply) {
    assert!(
        matches!(result, Err(EngineError::Store(StoreOpError::NeedsReauth))),
        "expected NeedsReauth after {reply:?}, got {result:?}"
    );
}

#[tokio::test]
async fn pending_replacement_refuses_late_success_without_changing_the_open_intent() {
    let mut flight = Flight::pause(Reply::Success, false).await;
    let engine = flight.engine.clone();
    let store = engine.store();
    fail_ledger_writes(store);
    failed_notice(store, A, 10, Replaced);
    let before = write_state(store);
    assert_needs_reauth(flight.finish().await, Reply::Success);
    assert_eq!(flight.calls.load(Ordering::SeqCst), 1);
    assert!(store.read_intent(ID).unwrap().is_some());
    assert_eq!(write_state(store), before);
    allow_ledger_writes(store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert!(store.read_intent(ID).unwrap().is_none());
}

#[tokio::test]
async fn pending_replacement_owns_parking_after_invalid_grant_or_missing_subscription() {
    for (reply, error) in [
        (
            Reply::InvalidGrant,
            RefreshError::InvalidGrant("fixture declined".into()),
        ),
        (
            Reply::MissingSubscription,
            RefreshError::SubscriptionRequired,
        ),
    ] {
        let mut flight = Flight::pause(reply, false).await;
        let engine = flight.engine.clone();
        let store = engine.store();
        let snapshot = store.get_with_stale_pending_and_digest(ID).unwrap();
        let original_intent = store.read_intent(ID).unwrap().unwrap();
        store
            .create(
                "oauth:other",
                &login("stub", "other-access", "other-refresh"),
            )
            .unwrap();
        open_fixture_intent(store, "oauth:other", "other-refresh");
        let other_intent = store.read_intent("oauth:other").unwrap().unwrap();
        let sealed = saved_bytes(store, ID);
        let audit = store.read_audit(None).unwrap();
        fail_ledger_writes(store);
        failed_notice(store, A, 10, Replaced);

        let mut mismatch = original_intent.clone();
        mismatch.started_at_ms += 1;
        assert!(matches!(
            store.record_refresh_failure(&snapshot, &mismatch, &error, 100),
            Err(StoreOpError::NeedsReauth)
        ));
        assert_eq!(store.read_intent(ID).unwrap(), Some(original_intent));
        assert_needs_reauth(flight.finish().await, reply);
        assert_eq!(flight.calls.load(Ordering::SeqCst), 1);
        assert!(store.read_intent(ID).unwrap().is_none());
        assert_eq!(
            store.read_intent("oauth:other").unwrap(),
            Some(other_intent)
        );
        assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
        assert_eq!(saved_bytes(store, ID), sealed);
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert!(ledger_rows(store).is_empty());

        allow_ledger_writes(store);
        assert_eq!(store.retry_replacement().unwrap(), Applied);
        assert_eq!(store.meta(ID).unwrap().state, RecordState::NeedsReauth);
        assert_eq!(saved_bytes(store, ID), sealed);
        assert!(store.read_intent(ID).unwrap().is_none());
        assert_ledger_audit(store, &[("computer_replaced", A, "replaced")]);
        assert_eq!(
            store
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|row| row.op == "invalidate" && row.credential_id.as_deref() == Some(ID))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn late_provider_result_cannot_restore_a_parked_login() {
    for reply in Reply::ALL {
        for keep in [None, Some((A, 10)), Some((B, 11))] {
            let newer_keep = keep == Some((B, 11));
            let mut flight = Flight::pause(reply, newer_keep).await;
            let waiter = queue_get_for_refresh(&flight.engine, ID).await;
            let engine = flight.engine.clone();
            let calls = Arc::clone(&flight.calls);
            let store = engine.store();
            if !newer_keep {
                assert_eq!(apply(store, A, 10, Replaced), Applied);
            }
            if let Some((id, at_ms)) = keep {
                assert_eq!(apply(store, id, at_ms, Kept), Applied);
            }
            assert_eq!(store.meta(ID).unwrap().state, RecordState::NeedsReauth);
            assert!(store.read_intent(ID).unwrap().is_none());
            let parked = write_state(store);

            assert_needs_reauth(flight.finish().await, reply);
            assert_needs_reauth(waiter.await.unwrap(), reply);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(write_state(store), parked);
        }
    }
}

#[tokio::test]
async fn late_provider_result_leaves_the_new_sign_in_and_its_intent_untouched() {
    for reply in Reply::ALL {
        for unresolved in [false, true] {
            let mut flight = Flight::pause(reply, false).await;
            let waiter = queue_get_for_refresh(&flight.engine, ID).await;
            let engine = flight.engine.clone();
            let calls = Arc::clone(&flight.calls);
            let store = engine.store();

            let old = store.get_with_stale_pending_and_digest(ID).unwrap();
            assert_eq!(apply(store, A, 10, Replaced), Applied);
            assert_eq!(apply(store, A, 10, Kept), Applied);
            store
                .overwrite_unconditional_audited(
                    ID,
                    &login("stub", "new-access", "new-refresh"),
                    AuditCtx::admin(AuditOp::Login),
                )
                .unwrap();
            let next = store.get_with_stale_pending_and_digest(ID).unwrap();
            assert_eq!(old.incarnation, next.incarnation);
            assert_ne!(old.sign_in_id, next.sign_in_id);
            let intent = unresolved.then(|| {
                store
                    .open_intent_for_snapshot(ID, &next, &refresh_token_hash("new-refresh"))
                    .unwrap()
            });
            let new_sign_in = write_state(store);

            reply.assert_superseded(flight.finish().await);
            let read = waiter.await.unwrap();
            if unresolved {
                assert_needs_reauth(read, reply);
            } else {
                let record = read.unwrap();
                assert_eq!(record.payload.expose(), b"new-access");
                assert_eq!(record.record_version, next.record.record_version);
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(store.read_intent(ID).unwrap(), intent);
            assert_eq!(write_state(store), new_sign_in);
        }
    }
}

#[tokio::test]
async fn late_terminal_failure_of_an_active_fenced_login_only_clears_its_own_intent() {
    for reply in [Reply::InvalidGrant, Reply::MissingSubscription] {
        for other_intent in [false, true] {
            let mut flight = Flight::pause(reply, false).await;
            let engine = flight.engine.clone();
            let store = engine.store();
            let sealed = saved_bytes(store, ID);
            let original_intent = store.read_intent(ID).unwrap().unwrap();
            // Replacement blocks the unreadable sign-in by identity but leaves the row
            // active. Restore the bytes before an ordinary read can quarantine it.
            replace_bytes(store, ID, &[0, 1]);
            assert_eq!(apply(store, A, 10, Replaced), Applied);
            replace_bytes(store, ID, &sealed);
            assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
            assert_eq!(
                store.read_intent(ID).unwrap().as_ref(),
                Some(&original_intent)
            );
            let expected = other_intent.then(|| {
                // Change only one intent field, keeping the same row and version.
                store.with_raw_conn(|conn| conn.execute(
                    "UPDATE refresh_intent SET started_at_ms = started_at_ms + 1 WHERE credential_id = ?1",
                    [ID],
                )).unwrap();
                store.read_intent(ID).unwrap().unwrap()
            });
            let audit_entries = store.read_audit(None).unwrap().len();

            assert_needs_reauth(flight.finish().await, reply);
            assert_eq!(store.read_intent(ID).unwrap(), expected);
            assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
            assert_eq!(saved_bytes(store, ID), sealed);
            assert_eq!(store.read_audit(None).unwrap().len(), audit_entries);
            assert_eq!(flight.calls.load(Ordering::SeqCst), 1);
        }
    }
}
