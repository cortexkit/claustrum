use super::*;
use crate::engine_tests::ProviderGate;
use std::sync::Arc;

#[path = "store_replacement_late_result_tests.rs"]
mod late_results;

const ID: &str = "oauth:renewal";

#[tokio::test]
async fn hold_between_locked_snapshot_and_intent_refuses_before_provider() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(ID, &login("stub", "old-access", "old-refresh"))
        .unwrap();
    let (engine, calls) = engine(store, StubAdapter::new("stub"));
    let store = engine.store();
    let after_transition = Arc::new(std::sync::OnceLock::new());
    let checkpoint = Arc::clone(&after_transition);
    engine.set_before_open_intent_hook(move |store| {
        assert_eq!(apply(store, A, 10, Replaced), Applied);
        assert!(checkpoint.set(write_state(store)).is_ok());
    });
    assert!(matches!(
        engine.get(ID, None, true).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(after_transition.get().unwrap(), &write_state(store));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    assert_eq!(apply(store, A, 10, Kept), Applied);
    assert!(matches!(
        engine.get(ID, None, true).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    store
        .overwrite_unconditional_audited(
            ID,
            &login("stub", "new-access", "new-refresh"),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    engine.get(ID, None, true).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(store.read_intent(ID).unwrap().is_none());
}

#[tokio::test]
async fn changed_sign_in_after_locked_snapshot_cannot_admit_or_overwrite_intent() {
    for (before, after, recreate) in [
        ("stub", "stub", false),
        ("stub", APP_ADAPTER, true),
        (APP_ADAPTER, "stub", true),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(ID, &login(before, "old-access", "old-refresh"))
            .unwrap();
        let snapshot = store.get_with_stale_pending_and_digest(ID).unwrap();
        let (engine, calls) = engine(store, StubAdapter::new(before));
        let store = engine.store();
        let after_sign_in = Arc::new(std::sync::OnceLock::new());
        let checkpoint = Arc::clone(&after_sign_in);
        engine.set_before_open_intent_hook(move |store| {
            let next = login(after, "new-access", "new-refresh");
            if recreate {
                store
                    .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
                store.create(ID, &next).unwrap();
            } else {
                store
                    .overwrite_unconditional_audited(ID, &next, AuditCtx::admin(AuditOp::Login))
                    .unwrap();
            }
            let successor = store.get_with_stale_pending_and_digest(ID).unwrap();
            assert_ne!(successor.sign_in_id, snapshot.sign_in_id);
            assert_eq!(successor.incarnation != snapshot.incarnation, recreate);
            assert_eq!(
                successor.record.record_version == snapshot.record.record_version,
                recreate
            );
            store
                .open_intent(ID, successor.record.record_version, "successor-intent")
                .unwrap();
            assert!(checkpoint.set(write_state(store)).is_ok());
        });
        assert!(matches!(
            engine.get(ID, None, true).await,
            Err(EngineError::Store(StoreOpError::CasMismatch))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(after_sign_in.get().unwrap(), &write_state(store));
    }
}

#[test]
fn refresh_checks_each_identity_even_when_the_version_matches() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let original = login("stub", "old-access", "old-refresh");
    store.create(ID, &original).unwrap();
    let hash = refresh_token_hash("old-refresh");

    // Vary one field at a time: an actual new sign-in also changes the version or
    // the incarnation, so those checks alone could hide a missing identity check.
    let stale = |changed_sign_in: bool| {
        let mut read = store.get_with_stale_pending_and_digest(ID).unwrap();
        if changed_sign_in {
            read.sign_in_id.push('x');
        } else {
            read.incarnation.push('x');
        }
        read
    };
    for changed_sign_in in [false, true] {
        let old = stale(changed_sign_in);
        assert!(matches!(
            refusal(&store, || store.open_intent_for_snapshot(ID, &old, &hash)),
            StoreOpError::CasMismatch
        ));
    }
    let current = store.get_with_stale_pending_and_digest(ID).unwrap();
    let intent = store.open_intent_for_snapshot(ID, &current, &hash).unwrap();
    for changed_sign_in in [false, true] {
        let old = stale(changed_sign_in);
        assert!(matches!(
            refusal(&store, || store.commit_refresh_with_previous(
                &old,
                &intent,
                original.clone(),
                None
            )),
            StoreOpError::CasMismatch
        ));
    }
    store
        .commit_refresh_with_previous(&current, &intent, original, None)
        .unwrap();
    assert!(store.read_intent(ID).unwrap().is_none());
}

#[test]
fn refresh_checks_each_identity_before_applying_a_hold() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let original = login("stub", "old-access", "old-refresh");
    store.create(ID, &original).unwrap();
    let hash = refresh_token_hash("old-refresh");
    let current = store.get_with_stale_pending_and_digest(ID).unwrap();
    let mut other_row = store.get_with_stale_pending_and_digest(ID).unwrap();
    other_row.incarnation.push('x');
    let mut other_login = store.get_with_stale_pending_and_digest(ID).unwrap();
    other_login.sign_in_id.push('x');
    let intent = store.open_intent_for_snapshot(ID, &current, &hash).unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);

    // The final UPDATE also checks the incarnation. Before any attempted write,
    // only a snapshot matching both the row and the sign-in should see the hold.
    let commit = |snapshot| {
        refusal(&store, || {
            store.commit_refresh_with_previous(snapshot, &intent, original.clone(), None)
        })
    };
    assert!(matches!(commit(&current), StoreOpError::NeedsReauth));
    for stale in [&other_row, &other_login] {
        assert!(matches!(commit(stale), StoreOpError::CasMismatch));
        assert!(matches!(
            refusal(&store, || store.open_intent_for_snapshot(ID, stale, &hash)),
            StoreOpError::CasMismatch
        ));
    }
    assert!(matches!(
        refusal(&store, || store.commit_refresh(
            ID,
            1,
            &other_row.incarnation,
            &original,
            None
        )),
        StoreOpError::CasMismatch
    ));
}

#[test]
fn refresh_admission_rechecks_activity_version_and_unresolved_intent() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let login = login("stub", "old-access", "old-refresh");
    store.create(ID, &login).unwrap();
    let snapshot = store.get_with_stale_pending_and_digest(ID).unwrap();
    let admit = || store.open_intent_for_snapshot(ID, &snapshot, "new-intent");
    open_fixture_intent(&store, ID, "different-intent");
    assert!(matches!(refusal(&store, admit), StoreOpError::CasMismatch));
    store.invalidate(ID).unwrap();
    assert!(matches!(refusal(&store, admit), StoreOpError::CasMismatch));
    store
        .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
        .unwrap();
    store
        .commit_refresh(ID, 1, &snapshot.incarnation, &login, None)
        .unwrap();
    assert!(matches!(refusal(&store, admit), StoreOpError::CasMismatch));
    store
        .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert!(matches!(refusal(&store, admit), StoreOpError::CasMismatch));
}

#[tokio::test]
async fn rotation_commit_accepts_only_its_intent_or_no_intent() {
    for mode in ["own", "cleared", "different", "held"] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(ID, &login("stub", "old-access", "old-refresh"))
            .unwrap();
        let gate = ProviderGate::default();
        let (engine, calls) = engine(store, StubAdapter::new("stub").with_gate(gate.clone()));
        let mut refreshing = tokio::spawn({
            let engine = engine.clone();
            async move { engine.get(ID, None, true).await }
        });
        tokio::select! {
            _ = gate.entered.notified() => {},
            result = &mut refreshing => panic!("renewal did not reach the provider: {result:?}"),
        }
        let store = engine.store();
        let intent = store.read_intent(ID).unwrap().unwrap();
        assert_eq!(intent.old_refresh_hash, refresh_token_hash("old-refresh"));
        match mode {
            "cleared" => {
                store.invalidate(ID).unwrap();
                store
                    .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
                    .unwrap();
                assert_eq!(store.get(ID).unwrap().record_version, 1);
                assert!(store.read_intent(ID).unwrap().is_none());
            }
            "different" => open_fixture_intent(store, ID, "other-refresh"),
            "held" => {
                // Replacement can park the row and remove the intent during renewal.
                // The caller should still get NeedsReauth, not CasMismatch.
                assert_eq!(apply(store, A, 10, Replaced), Applied);
                open_fixture_intent(store, ID, "other-intent-on-parked-row");
            }
            _ => {}
        }
        let before_result = write_state(store);
        gate.release.notify_one();
        let result = refreshing.await.unwrap();
        match mode {
            "different" => {
                assert!(matches!(
                    result,
                    Err(EngineError::Store(StoreOpError::CasMismatch))
                ));
                assert_eq!(write_state(store), before_result);
            }
            "held" => {
                assert!(matches!(
                    result,
                    Err(EngineError::Store(StoreOpError::NeedsReauth))
                ));
                assert_eq!(write_state(store), before_result);
            }
            _ => {
                assert_eq!(result.unwrap().record_version, 2);
                assert_eq!(store.get(ID).unwrap().payload.expose(), b"refreshed-access");
                assert!(store.read_intent(ID).unwrap().is_none());
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn public_refresh_commit_preserves_refusal_order_and_checks_the_final_record() {
    const APP: &str = "github_app:fixture";
    const UNREADABLE: &str = "oauth:unreadable";
    const FRESH: &str = "oauth:fresh";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let old = login("stub", "old-access", "old-refresh");
    let fresh = login("stub", "fresh-access", "fresh-refresh");
    let app = login(APP_ADAPTER, "app-access", "app-fixture");
    for (id, record) in [(ID, &old), (UNREADABLE, &old), (APP, &app)] {
        store.create(id, record).unwrap();
    }
    let app_bytes = saved_bytes(&store, APP);
    replace_bytes(&store, APP, &[0, 1]);
    replace_bytes(&store, UNREADABLE, &[0, 1]);
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    replace_bytes(&store, APP, &app_bytes);
    let commit = |id, version, record: &VaultRecord| {
        let incarnation = store.credential_incarnation(id).unwrap();
        store.commit_refresh(id, version, &incarnation, record, None)
    };
    for (id, version) in [(ID, 99), (UNREADABLE, 1), (APP, 1)] {
        open_fixture_intent(&store, id, "intent-to-preserve");
        assert!(matches!(
            refusal(&store, || commit(id, version, &fresh)),
            StoreOpError::NeedsReauth
        ));
    }
    assert_eq!(commit(APP, 1, &app).unwrap(), 2);
    assert!(store.read_intent(APP).unwrap().is_none());
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(matches!(
        refusal(&store, || commit(UNREADABLE, 1, &fresh)),
        StoreOpError::NeedsReauth
    ));
    assert_eq!(commit(APP, 2, &app).unwrap(), 3);

    store.create(FRESH, &fresh).unwrap();
    open_fixture_intent(&store, FRESH, "fresh-intent");
    let fenced_token = login("stub", "different-access", "old-refresh");
    assert!(matches!(
        refusal(&store, || commit(FRESH, 1, &fenced_token)),
        StoreOpError::NeedsReauth
    ));
    store.clear_intent(FRESH).unwrap();
    assert_eq!(commit(FRESH, 1, &fresh).unwrap(), 2);
}

#[tokio::test]
async fn repaired_app_mints_through_intent_and_commit_while_held_and_after_keep() {
    const APP: &str = "github_app:repaired";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(APP, &login(APP_ADAPTER, "access", "fixture-app-key"))
        .unwrap();
    let sealed = saved_bytes(&store, APP);
    replace_bytes(&store, APP, &[0, 1]);
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    assert_eq!(fence_rows(&store).len(), 1);
    replace_bytes(&store, APP, &sealed);
    let (engine, calls) = engine(store, StubAdapter::new(APP_ADAPTER));
    assert_eq!(engine.get(APP, None, true).await.unwrap().record_version, 2);
    assert!(engine.store().read_intent(APP).unwrap().is_none());
    assert_eq!(apply(engine.store(), A, 10, Kept), Applied);
    assert_eq!(engine.get(APP, None, true).await.unwrap().record_version, 3);
    assert!(engine.store().read_intent(APP).unwrap().is_none());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn claude_observers_skip_repaired_active_logins_while_held_and_after_keep() {
    const HELD: &str = "claude-held";
    const KEPT: &str = "claude-kept";
    const FRESH: &str = "claude-fresh";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(HELD, &login("anthropic", "access-held", ""))
        .unwrap();
    store
        .create(KEPT, &login("anthropic", "access-kept", ""))
        .unwrap();
    let held = saved_bytes(&store, HELD);
    let kept = saved_bytes(&store, KEPT);
    replace_bytes(&store, HELD, &[0, 1]);
    replace_bytes(&store, KEPT, &[0, 1]);
    let (engine, calls) = engine(store, StubAdapter::new("anthropic"));
    let store = engine.store();
    assert_eq!(apply(store, A, 10, Replaced), Applied);
    for (id, bytes) in [(HELD, held), (KEPT, kept)] {
        if id == KEPT {
            assert_eq!(apply(store, A, 10, Kept), Applied);
        }
        replace_bytes(store, id, &bytes);
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
        assert!(store.long_lived_plan_probe(id).unwrap().is_none());
        assert!(engine
            .prepare_claude_identity_probe(id)
            .await
            .unwrap()
            .is_none());
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
    }
    store
        .create(FRESH, &login("anthropic", "access-fresh", ""))
        .unwrap();
    let plan = store.long_lived_plan_probe(FRESH).unwrap().unwrap();
    let identity = engine
        .prepare_claude_identity_probe(FRESH)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plan.access_token(), "access-fresh");
    assert_eq!(identity.access_token(), "access-fresh");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn late_claude_refresh_cannot_erase_the_new_sign_ins_observation() {
    const CLAUDE: &str = "oauth:anthropic";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(CLAUDE, &login("anthropic", "old-access", "old-refresh"))
        .unwrap();
    let old_incarnation = store.credential_incarnation(CLAUDE).unwrap();
    let gate = ProviderGate::default();
    let (engine, calls) = engine(store, StubAdapter::new("anthropic").with_gate(gate.clone()));
    let mut refreshing = tokio::spawn({
        let engine = engine.clone();
        async move { engine.get(CLAUDE, None, true).await }
    });
    tokio::select! {
        _ = gate.entered.notified() => {},
        result = &mut refreshing => panic!("renewal did not reach the provider: {result:?}"),
    }
    let store = engine.store();
    let old_probe = store.claude_profile_probe(CLAUDE).unwrap().unwrap();
    assert_eq!(apply(store, A, 10, Replaced), Applied);
    assert_eq!(apply(store, A, 10, Kept), Applied);
    store
        .remove_audited(CLAUDE, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    store
        .create(CLAUDE, &login("anthropic", "new-access", "new-refresh"))
        .unwrap();
    let successor = store.get(CLAUDE).unwrap();
    assert_eq!(successor.record_version, 1);
    assert_ne!(
        store.credential_incarnation(CLAUDE).unwrap(),
        old_incarnation
    );
    let observation = crate::plan_detection::DetectedPlan {
        tier: Some("pro".into()),
        raw: None,
        observed_at_ms: now_ms(),
    };
    store
        .hold_detected_plan(
            CLAUDE,
            1,
            &refresh_token_hash("new-access"),
            &successor.identity,
            &observation,
        )
        .unwrap();
    assert!(matches!(
        refusal(store, || store
            .commit_long_lived_plan(old_probe, observation.clone())),
        StoreOpError::CasMismatch
    ));
    open_fixture_intent(store, CLAUDE, "new-refresh");
    let before_result = write_state(store);
    gate.release.notify_one();
    assert!(matches!(
        refreshing.await.unwrap(),
        Err(EngineError::Store(StoreOpError::CasMismatch))
    ));
    assert_eq!(write_state(store), before_result);
    assert_eq!(
        store.held_detected_plan(CLAUDE, &successor).unwrap(),
        Some(observation)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
