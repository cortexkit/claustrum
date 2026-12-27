use super::*;
use crate::store::NewLoginMove;
use crate::test_support::log_capture::CapturedLogs;
use std::sync::Arc;

const ROTATING: &str = "oauth:rotating";
const YEAR: &str = "oauth:year";
const LEAVING: &str = "oauth:leaving";
const STATIC: &str = "apikey:fixture";
const MACHINE: &str = "signing:ck-account-machine:1";
const APP: &str = "github_app:fixture";
const MOVE: &str = "cccccccccccccccccccccccccccccccc";

fn sql(store: &EncryptedStore, statement: &str) {
    store
        .with_raw_conn(|conn| conn.execute_batch(statement))
        .unwrap();
}

pub(super) fn fail_ledger_writes(store: &EncryptedStore) {
    sql(
        store,
        "CREATE TRIGGER reject_notice BEFORE INSERT ON replacement_ledger \
        BEGIN SELECT RAISE(ABORT, 'fixture ledger write failure'); END;",
    );
}

pub(super) fn allow_ledger_writes(store: &EncryptedStore) {
    sql(store, "DROP TRIGGER reject_notice;");
}

pub(super) fn failed_notice(store: &EncryptedStore, id: &str, at_ms: i64, state: ReplacementState) {
    let error = store
        .apply_replacement(Some(&event(id, at_ms, state)))
        .unwrap_err();
    assert!(matches!(error, StoreOpError::Store(_)));
    assert!(error.to_string().contains("fixture ledger write failure"));
}

#[test]
fn repeated_snapshots_do_not_grow_the_pending_replacement_queue() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Replaced);
    for _ in 0..4 {
        for notice in [
            event(A, 10, Kept),
            event(A, 10, Replaced),
            event(B, 11, Replaced),
        ] {
            store.queue_replacement(&notice).unwrap();
        }
    }
    assert_eq!(store.replacement.queue.lock().unwrap().entries.len(), 3);
    assert!(ledger_rows(&store).is_empty());
    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert!(held(&store));
    assert_ledger_audit(
        &store,
        &[
            ("computer_replaced", A, "replaced"),
            ("computer_kept", A, "kept"),
            ("computer_replaced", B, "replaced"),
        ],
    );
}

pub(super) fn enrollment(store: &EncryptedStore) {
    store
        .set_federation_self_member_audited(
            "fed-computer:0123456789abcdef0123456789abcdef",
            AuditCtx::vault(AuditOp::FederationSelfSet),
        )
        .unwrap();
}

pub(super) fn begin(store: &EncryptedStore, id: &str, move_id: &str) -> Result<(), StoreOpError> {
    store
        .begin_login_move_audited(
            &NewLoginMove {
                move_id,
                credential_id: id,
                to: "fed-computer:fedcba9876543210fedcba9876543210",
                drop_handles: false,
            },
            "operator",
        )
        .map(|_| ())
}

#[tokio::test]
async fn pending_hold_refuses_reads_admission_public_commit_new_login_and_outbound_begin() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    enrollment(&store);
    for (id, adapter, refresh) in [
        (ROTATING, "stub", "renewal"),
        (YEAR, "anthropic", ""),
        (LEAVING, "stub", "leaving-renewal"),
        (APP, APP_ADAPTER, "app-key"),
    ] {
        store.create(id, &login(adapter, id, refresh)).unwrap();
    }
    store
        .create(STATIC, &static_record(CredentialKind::Opaque))
        .unwrap();
    store
        .create(MACHINE, &static_record(CredentialKind::SigningKey))
        .unwrap();
    begin(&store, LEAVING, MOVE).unwrap();
    let initial = store.get_with_stale_pending_and_digest(ROTATING).unwrap();
    let app = store.get_with_stale_pending_and_digest(APP).unwrap();
    let (engine, calls) = engine(store, StubAdapter::new(APP_ADAPTER));
    let store = engine.store();
    fail_ledger_writes(store);
    let before = write_state(store);
    let writes = store.subscribe_writes();
    failed_notice(store, A, 10, Replaced);
    assert_eq!(store.apply_replacement(None).unwrap(), Ignored);
    assert!(!held(store));
    check_provider_sign_in_start_read_only(database_path(&desc)).unwrap();
    assert!(matches!(
        store.check_provider_sign_in_start(),
        Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held
        ))
    ));
    for id in [ROTATING, YEAR, LEAVING] {
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
        assert!(matches!(
            engine.get(id, None, false).await,
            Err(EngineError::Store(StoreOpError::NeedsReauth))
        ));
    }
    assert!(!writes.has_changed().unwrap());
    let new = login("stub", "fresh", "fresh-token");
    assert!(matches!(
        store.open_intent_for_snapshot(ROTATING, &initial, &refresh_token_hash("renewal")),
        Err(StoreOpError::NeedsReauth)
    ));
    for (id, snapshot) in [(ROTATING, initial), (APP, app)] {
        assert!(matches!(
            store.commit_refresh(
                id,
                snapshot.record.record_version,
                &snapshot.incarnation,
                &new,
                None
            ),
            Err(StoreOpError::NeedsReauth)
        ));
    }
    assert!(matches!(
        store.create("oauth:new", &new),
        Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held
        ))
    ));
    assert!(matches!(
        begin(store, ROTATING, B),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(write_state(store), before);
    assert!(!writes.has_changed().unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    assert_eq!(
        engine.get(STATIC, None, false).await.unwrap().kind,
        CredentialKind::Opaque
    );
    assert_eq!(
        store
            .open_account_machine_key(&store.active_account_machine_key().unwrap())
            .unwrap()
            .kind,
        CredentialKind::SigningKey
    );
    assert_eq!(engine.get(APP, None, true).await.unwrap().record_version, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!held(store));
    allow_ledger_writes(store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert_eq!(store.retry_replacement().unwrap(), Ignored);
    assert!(held(store));
    assert!(matches!(
        check_provider_sign_in_start_read_only(database_path(&desc)),
        Err(StoreOpError::ReplacementLoginBlocked(
            ReplacementLoginBlock::Held
        ))
    ));
    assert_ledger_audit(store, &[("computer_replaced", A, "replaced")]);
}

#[test]
fn pending_notice_uses_the_ledger_read_by_admission_and_warns_once() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    store
        .create(
            ROTATING,
            &login("stub", "access-control", "refresh-control"),
        )
        .unwrap();
    drop(store);
    let store = open_store(&desc, SEED);
    let snapshot = store.get_with_stale_pending_and_digest(ROTATING).unwrap();
    let intent = store
        .open_intent_for_snapshot(ROTATING, &snapshot, &refresh_token_hash("refresh-control"))
        .unwrap();
    sql(
        &store,
        "ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger;",
    );
    let logs = CapturedLogs::new();
    logs.during(|| {
        assert_eq!(apply(&store, A, 10, Kept), Ignored);
        assert!(!store.replacement_pending());
        assert!(matches!(
            store.commit_refresh_with_previous(&snapshot, &intent, snapshot.record.clone(), None),
            Err(StoreOpError::Store(_))
        ));
        assert!(store
            .apply_replacement(Some(&event(B, 11, Replaced)))
            .is_err());
        assert!(store.retry_replacement().is_err());
        assert!(store.retry_replacement().is_err());
    });
    let warnings = logs.lines_where(|line| line.target == "claustrum.replacement");
    assert_eq!(warnings.len(), 1);
    assert_eq!(
        warnings[0].message(),
        "Could not save the computer replacement; will retry"
    );
    assert_eq!(warnings[0].fields.len(), 1);
    assert!(matches!(
        store.get(ROTATING),
        Err(StoreOpError::NeedsReauth)
    ));
    assert!(matches!(
        store.commit_refresh_with_previous(&snapshot, &intent, snapshot.record.clone(), None),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(store.read_intent(ROTATING).unwrap(), Some(intent));
    sql(
        &store,
        "ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger;",
    );
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert_ledger_audit(
        &store,
        &[
            ("computer_kept", A, "kept"),
            ("computer_replaced", B, "replaced"),
        ],
    );
}

#[tokio::test]
async fn pending_hold_between_the_locked_read_and_intent_makes_no_provider_call() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(ROTATING, &login("stub", "access", "renewal"))
        .unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    fail_ledger_writes(engine.store());
    let before = write_state(engine.store());
    engine.set_before_open_intent_hook(|store| failed_notice(store, A, 10, Replaced));
    assert!(matches!(
        engine.get(ROTATING, None, true).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(write_state(engine.store()), before);
}

#[test]
fn retries_settle_replaced_keep_and_queued_keep_without_another_notice() {
    for (first, queued) in [
        (Replaced, None),
        (Kept, None),
        (Replaced, Some((A, 10))),
        (Replaced, Some((B, 11))),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(ROTATING, &login("stub", "access", "renewal"))
            .unwrap();
        fail_ledger_writes(&store);
        failed_notice(&store, A, 10, first);
        if let Some((id, at_ms)) = queued {
            failed_notice(&store, id, at_ms, Kept);
        }
        assert!(store.replacement_pending());
        assert!(ledger_rows(&store).is_empty());
        assert!(fence_rows(&store).is_empty());
        allow_ledger_writes(&store);
        assert_eq!(store.retry_replacement().unwrap(), Applied);
        assert!(!store.replacement_pending());
        assert_eq!(
            store.meta(ROTATING).unwrap().state,
            RecordState::NeedsReauth
        );
        let mut audit = if first == Kept {
            vec![("computer_kept", A, "kept")]
        } else {
            vec![("computer_replaced", A, "replaced")]
        };
        if let Some((id, _)) = queued {
            audit.push(("computer_kept", id, "kept"));
        }
        assert_ledger_audit(&store, &audit);
        assert_eq!(held(&store), first == Replaced && queued.is_none());
    }

    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Kept);
    assert!(held(&store) && store.replacement_pending());
    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert!(!held(&store) && !store.replacement_pending());
    assert_ledger_audit(
        &store,
        &[
            ("computer_replaced", A, "replaced"),
            ("computer_kept", A, "kept"),
        ],
    );
}

#[test]
fn a_queued_transition_holds_through_notification_and_while_its_write_fails() {
    let (_root, desc) = tmp_descriptor();
    let store = Arc::new(open_store(&desc, SEED));
    let new = login("stub", "new", "new-refresh");
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Kept);
    failed_notice(&store, B, 11, Replaced);
    allow_ledger_writes(&store);
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(&format!(
        "CREATE TRIGGER reject_notice BEFORE INSERT ON replacement_ledger WHEN NEW.id = '{B}' \
        BEGIN SELECT RAISE(ABORT, 'fixture ledger write failure'); END;"
    ))
        })
        .unwrap();

    let writes = store.subscribe_writes();
    let during_notification = writes.clone();
    let probe_store = store.clone();
    let callback_login = new.clone();
    *store.replacement.before_notification.lock().unwrap() = Some(Box::new(move || {
        assert_ledger_audit(&probe_store, &[("computer_kept", A, "kept")]);
        assert!(!held(&probe_store));
        assert!(!during_notification.has_changed().unwrap());
        assert!(matches!(
            refusal(&probe_store, || probe_store
                .create(ROTATING, &callback_login)),
            StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)
        ));
    }));
    assert!(store
        .retry_replacement()
        .unwrap_err()
        .to_string()
        .contains("fixture ledger write failure"));
    assert!(writes.has_changed().unwrap());
    assert_ledger_audit(&store, &[("computer_kept", A, "kept")]);
    assert!(matches!(
        refusal(&store, || store.create(ROTATING, &new)),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)
    ));
    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert_ledger_audit(
        &store,
        &[
            ("computer_kept", A, "kept"),
            ("computer_replaced", B, "replaced"),
        ],
    );
    assert!(held(&store) && !store.replacement_pending());
}

#[test]
fn queued_notice_is_classified_after_its_predecessor_and_discards_a_mismatch() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Replaced);
    failed_notice(&store, A, 11, Kept);
    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Inconsistent);
    assert_eq!(store.retry_replacement().unwrap(), Ignored);
    assert!(held(&store) && !store.replacement_pending());
    assert_ledger_audit(&store, &[("computer_replaced", A, "replaced")]);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
}

#[test]
fn dropping_the_store_loses_only_the_pending_hold_and_a_snapshot_restores_it() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(ROTATING, &login("stub", "access", "renewal"))
        .unwrap();
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Replaced);
    drop(store);
    let store = open_store(&desc, SEED);
    assert!(store.get(ROTATING).is_ok());
    assert_eq!(store.retry_replacement().unwrap(), Ignored);
    assert!(ledger_rows(&store).is_empty());
    failed_notice(&store, A, 10, Replaced);
    assert!(matches!(
        store.get(ROTATING),
        Err(StoreOpError::NeedsReauth)
    ));
    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    assert!(held(&store));
}

#[test]
fn pending_capture_survives_removal_static_reuse_and_sent_move_settlement() {
    for first in [Replaced, Kept] {
        for disposition in ["removed", "static", "moved"] {
            let (_root, desc) = tmp_descriptor();
            let store = open_store(&desc, SEED);
            let old = login("stub", "old-access", "old-renewal");
            store.create(ROTATING, &old).unwrap();
            let identity = store
                .get_with_stale_pending_and_digest(ROTATING)
                .unwrap()
                .sign_in_id;
            if disposition == "moved" {
                enrollment(&store);
                begin(&store, ROTATING, MOVE).unwrap();
                assert!(store.note_login_move_attempt(MOVE).unwrap());
            }
            let disappear = || {
                if disposition == "moved" {
                    store
                        .finish_login_move_audited(MOVE, "pairing-1")
                        .map(|changed| assert!(changed))
                } else {
                    store
                        .remove_audited(ROTATING, AuditCtx::admin(AuditOp::Remove))
                        .map(|_| ())
                }
            };
            fail_ledger_writes(&store);
            store
                .replacement
                .capture_fault
                .store(true, Ordering::Relaxed);
            let error = store
                .apply_replacement(Some(&event(A, 10, first)))
                .unwrap_err();
            assert!(error
                .to_string()
                .contains("fixture replacement capture failure"));
            let expected = "replacement sign-in capture is not ready";
            assert!(
                matches!(refusal(&store, disappear), StoreOpError::Store(message) if message.contains(expected))
            );
            if disposition == "static" {
                assert!(
                    matches!(refusal(&store, || store.overwrite_unconditional_audited(
                    ROTATING, &login("stub", "different", "different-renewal"), AuditCtx::admin(AuditOp::Login),
                )), StoreOpError::Store(message) if message.contains(expected))
                );
                let bytes = saved_bytes(&store, ROTATING);
                replace_bytes(&store, ROTATING, &[0]);
                assert!(
                    matches!(refusal(&store, || store.overwrite_unconditional_audited(
                    ROTATING, &static_record(CredentialKind::Opaque), AuditCtx::admin(AuditOp::Overwrite),
                )), StoreOpError::Store(message) if message.contains(expected))
                );
                replace_bytes(&store, ROTATING, &bytes);
            }
            store
                .replacement
                .capture_fault
                .store(false, Ordering::Relaxed);
            assert!(store
                .retry_replacement()
                .unwrap_err()
                .to_string()
                .contains("fixture ledger write failure"));
            assert!(fence_rows(&store).is_empty());
            disappear().unwrap();
            if disposition == "static" {
                store
                    .create(ROTATING, &static_record(CredentialKind::Opaque))
                    .unwrap();
            }
            allow_ledger_writes(&store);
            assert_eq!(store.retry_replacement().unwrap(), Applied);
            assert_eq!(fence_rows(&store).len(), 1);
            assert_eq!(fence_rows(&store)[0].0, identity);
            assert!(fence_rows(&store)[0].1.is_some());
            if first == Replaced {
                assert_eq!(apply(&store, A, 10, Kept), Applied);
            }
            drop(store);
            let store = open_store(&desc, SEED);
            assert!(!held(&store));
            assert!(matches!(
                refusal(&store, || store.create("oauth:import", &old)),
                StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
            ));
            store
                .create("oauth:import", &login("stub", "new-access", "new-renewal"))
                .unwrap();
            if disposition == "static" {
                assert_eq!(store.get(ROTATING).unwrap().kind, CredentialKind::Opaque);
            }
        }
    }
}

#[test]
fn lease_loss_abandons_retries_and_notices_without_lifting_the_pending_hold() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(ROTATING, &login("stub", "access", "renewal"))
        .unwrap();
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Replaced);
    let before = write_state(&store);
    allow_ledger_writes(&store);
    // Let another writer advance the database epoch while this instance still has its old lease.
    sql(
        &store,
        "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0;",
    );
    assert!(matches!(
        store.retry_replacement(),
        Err(StoreOpError::Fenced { .. })
    ));
    assert!(store.is_fenced_out());
    // Even forcing the epoch back cannot make a process that observed fencing resume.
    sql(
        &store,
        "UPDATE cortexkit_fence SET epoch = epoch - 1 WHERE id = 0;",
    );
    assert!(matches!(
        store.apply_replacement(Some(&event(B, 11, Kept))),
        Err(StoreOpError::Fenced { .. })
    ));
    assert!(matches!(
        store.retry_replacement(),
        Err(StoreOpError::Fenced { .. })
    ));
    assert_eq!(store.replacement.queue.lock().unwrap().entries.len(), 1);
    assert!(store.replacement_pending());
    assert!(matches!(
        store.get(ROTATING),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(write_state(&store), before);
}

#[tokio::test]
async fn pending_hold_blocks_claude_probes_and_copilot_quota_even_with_a_sampled_target() {
    use crate::engine::{CopilotUsageError, RefreshEngine};
    use crate::refresh_adapters::{fixture::FixtureTransport, github_copilot::ADAPTER_NAME};

    const COPILOT: &str = "copilot:github";
    let (_root, desc) = tmp_descriptor();
    let store = Arc::new(open_store(&desc, SEED));
    store
        .create(YEAR, &login("anthropic", "year-access", ""))
        .unwrap();
    store
        .create(COPILOT, &login(ADAPTER_NAME, "access", "renewal"))
        .unwrap();
    let target = store.copilot_usage_target(COPILOT).unwrap();
    let http = Arc::new(FixtureTransport::ok(401, Vec::new()));
    let engine = RefreshEngine::new(store.clone(), vec![], http.clone());

    assert!(store.long_lived_plan_probe(YEAR).unwrap().is_some());
    assert!(engine
        .prepare_claude_identity_probe(YEAR)
        .await
        .unwrap()
        .is_some());
    fail_ledger_writes(&store);
    failed_notice(&store, A, 10, Kept);
    assert!(store.long_lived_plan_probe(YEAR).unwrap().is_none());
    assert!(engine
        .prepare_claude_identity_probe(YEAR)
        .await
        .unwrap()
        .is_none());
    assert!(matches!(
        store.copilot_usage_target(COPILOT),
        Err(StoreOpError::NotFound)
    ));
    // The failed write can also leave the ledger unreadable. A known hold must
    // still give the same refusal, even for an already sampled quota target.
    sql(
        &store,
        "ALTER TABLE replacement_ledger RENAME TO inaccessible_ledger;",
    );
    assert!(store.long_lived_plan_probe(YEAR).unwrap().is_none());
    assert!(matches!(
        store.copilot_usage_target(COPILOT),
        Err(StoreOpError::NotFound)
    ));
    assert!(matches!(
        engine.copilot_usage(target.clone()).await,
        Err(CopilotUsageError::Store(StoreOpError::NotFound))
    ));
    sql(
        &store,
        "ALTER TABLE inaccessible_ledger RENAME TO replacement_ledger;",
    );
    assert!(matches!(
        engine.copilot_usage(target).await,
        Err(CopilotUsageError::Store(StoreOpError::NotFound))
    ));
    let attempted = store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT copilot_usage_attempt_ms FROM credentials WHERE credential_id = ?1",
                [COPILOT],
                |row| row.get::<_, Option<i64>>(0),
            )
        })
        .unwrap();
    assert_eq!(attempted, None);
    assert!(http.requests().is_empty());
    for id in [COPILOT, YEAR] {
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
    }

    allow_ledger_writes(&store);
    assert_eq!(store.retry_replacement().unwrap(), Applied);
    let fresh_quota = "copilot:github:fresh";
    store
        .create(
            fresh_quota,
            &login(ADAPTER_NAME, "access-new", "renewal-new"),
        )
        .unwrap();
    let fresh_claude = "oauth:fresh";
    store
        .create(fresh_claude, &login("anthropic", "year-fresh", ""))
        .unwrap();
    assert!(store.long_lived_plan_probe(fresh_claude).unwrap().is_some());
    assert!(engine
        .prepare_claude_identity_probe(fresh_claude)
        .await
        .unwrap()
        .is_some());
    assert!(engine
        .copilot_usage(store.copilot_usage_target(fresh_quota).unwrap())
        .await
        .is_ok());
    assert_eq!(http.requests().len(), 1);
}
