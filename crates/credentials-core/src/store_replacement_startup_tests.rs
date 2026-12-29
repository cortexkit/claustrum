use super::*;
use crate::engine::{ReauthReason, Reconciliation, RefreshEngine};
use crate::engine_tests::NoHttp;
use crate::refresh_adapters::{
    HttpTransport, RefreshAdapter, RefreshError, RefreshedTokens, ValidityOutcome,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

const LOGIN: &str = "first-login";
const APP: &str = "github_app:interrupted";

struct StartupProbe {
    name: &'static str,
    calls: AtomicUsize,
    before_reply: Option<Box<dyn Fn() + Send + Sync>>,
    reply: Option<Result<ValidityOutcome, ()>>,
}

impl StartupProbe {
    fn new(name: &'static str) -> Arc<Self> {
        Arc::new(Self {
            name,
            calls: AtomicUsize::new(0),
            before_reply: None,
            reply: Some(Ok(ValidityOutcome::Valid)),
        })
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl RefreshAdapter for StartupProbe {
    fn name(&self) -> &str {
        self.name
    }

    async fn refresh(
        &self,
        _: &OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Result<RefreshedTokens, RefreshError> {
        panic!("startup must not exchange tokens")
    }

    async fn non_mutating_check(
        &self,
        _: &OAuthCredential,
        _: &dyn HttpTransport,
    ) -> Option<Result<ValidityOutcome, RefreshError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(before_reply) = &self.before_reply {
            before_reply();
        }
        self.reply
            .map(|reply| reply.map_err(|()| RefreshError::Transport("probe unavailable".into())))
    }
}

fn assert_replaced(outcome: &Reconciliation, id: &str) {
    assert!(
        matches!(outcome, Reconciliation::NeedsReauth { credential_id, reason: ReauthReason::ComputerReplaced } if credential_id == id),
        "{outcome:?}"
    );
}

#[tokio::test]
async fn startup_never_probes_an_interrupted_replaced_login_but_continues_to_the_app() {
    for (state, first_state) in [
        (Replaced, RecordState::NeedsReauth),
        (Kept, RecordState::Active),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(
                LOGIN,
                &login("stub", "interrupted-access", "interrupted-refresh"),
            )
            .unwrap();
        let blob = saved_bytes(&store, LOGIN);
        if first_state == RecordState::Active {
            // The notice cannot park a row it cannot open, but still records its identity.
            replace_bytes(&store, LOGIN, &[0]);
        }
        assert_eq!(apply(&store, A, 10, state), Applied);
        if first_state == RecordState::Active {
            replace_bytes(&store, LOGIN, &blob);
        }
        store
            .create(APP, &login(APP_ADAPTER, "app-access", "signing-fixture"))
            .unwrap();
        // Simulate a lost reply with the old writer's intent still on disk.
        open_fixture_intent(&store, LOGIN, "interrupted-refresh");
        open_fixture_intent(&store, APP, "signing-fixture");
        let intent = store.read_intent(LOGIN).unwrap().unwrap();
        drop(store);

        let login_probe = StartupProbe::new("stub");
        let app_probe = StartupProbe::new(APP_ADAPTER);
        let store = Arc::new(open_store(&desc, SEED));
        assert!(store.store.epoch() > intent.lease_epoch);
        assert_eq!(store.meta(LOGIN).unwrap().state, first_state);
        assert!(matches!(store.get(LOGIN), Err(StoreOpError::NeedsReauth)));
        let eng = RefreshEngine::new(
            store,
            vec![login_probe.clone(), app_probe.clone()],
            Arc::new(NoHttp),
        );
        let outcomes = eng.reconcile().await.unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_replaced(&outcomes[0], LOGIN);
        assert!(
            matches!(&outcomes[1], Reconciliation::ClearedValid { credential_id } if credential_id == APP)
        );
        assert_eq!(login_probe.calls(), 0);
        assert_eq!(app_probe.calls(), 1);
        assert!(eng.store().list_intents().unwrap().is_empty());
        assert_eq!(
            eng.store().meta(LOGIN).unwrap().state,
            RecordState::NeedsReauth
        );
        assert_eq!(saved_bytes(eng.store(), LOGIN), blob);
        let audits = eng.store().read_audit(None).unwrap();
        assert_eq!(
            audits
                .iter()
                .filter(|row| row.op == "invalidate" && row.credential_id.as_deref() == Some(LOGIN))
                .count(),
            1
        );
        drop(eng);

        let store = open_store(&desc, SEED);
        let (eng, _) = engine(store, StubAdapter::new("stub"));
        assert!(eng.reconcile().await.unwrap().is_empty());
        assert!(matches!(
            eng.get(LOGIN, None, true).await,
            Err(EngineError::Store(StoreOpError::NeedsReauth))
        ));
        assert_eq!(eng.store().meta(APP).unwrap().state, RecordState::Active);
        assert_eq!(eng.store().read_audit(None).unwrap().len(), audits.len());
    }
}

#[test]
fn direct_confirmation_refuses_a_fenced_login_without_clearing_its_intent() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(LOGIN, &login("stub", "access", "refresh"))
        .unwrap();
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(
        !held(&store),
        "the sign-in fence alone must prevent activation"
    );
    open_fixture_intent(&store, LOGIN, "refresh");
    let intent = store.read_intent(LOGIN).unwrap().unwrap();
    let incarnation = store.credential_incarnation(LOGIN).unwrap();
    let before = write_state(&store);
    assert!(matches!(
        store.confirm_refresh_intent_valid(&intent, &incarnation, 1),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(write_state(&store), before);
}

fn rename_table(store: &EncryptedStore, from: &str, to: &str) {
    store
        .with_raw_conn(|conn| conn.execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}")))
        .unwrap();
}

fn credential_row(store: &EncryptedStore, id: &str) -> Vec<rusqlite::types::Value> {
    store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare("SELECT * FROM credentials WHERE credential_id = ?1")?;
            let columns = stmt.column_count();
            stmt.query_row([id], |row| (0..columns).map(|i| row.get(i)).collect())
        })
        .unwrap()
}

#[tokio::test]
async fn startup_retains_a_login_when_replacement_state_is_unreadable() {
    for (table, is_held) in [
        ("replacement_ledger", true),
        ("replacement_sign_in_fence", false),
        ("replacement_token_fence", false),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        store
            .create(LOGIN, &login("stub", "access", "refresh"))
            .unwrap();
        if is_held {
            let blob = saved_bytes(&store, LOGIN);
            replace_bytes(&store, LOGIN, &[0]);
            assert_eq!(apply(&store, A, 10, Replaced), Applied);
            replace_bytes(&store, LOGIN, &blob);
        }
        store
            .create(APP, &login(APP_ADAPTER, "app-access", "app-fixture"))
            .unwrap();
        store
            .create("apikey:static", &static_record(CredentialKind::ApiKey))
            .unwrap();
        open_fixture_intent(&store, LOGIN, "refresh");
        open_fixture_intent(&store, APP, "app-fixture");
        let intent = store.read_intent(LOGIN).unwrap().unwrap();
        let row = credential_row(&store, LOGIN);
        rename_table(&store, table, "unreadable_at_start");
        drop(store);

        let login_probe = StartupProbe::new("stub");
        let app_probe = StartupProbe::new(APP_ADAPTER);
        let eng = RefreshEngine::new(
            Arc::new(open_store(&desc, SEED)),
            vec![login_probe.clone(), app_probe.clone()],
            Arc::new(NoHttp),
        );
        assert!(matches!(eng.reconcile().await.unwrap().as_slice(), [
            Reconciliation::Retained { credential_id: login }, Reconciliation::ClearedValid { credential_id: app },
        ] if login == LOGIN && app == APP));
        assert_eq!(login_probe.calls(), 0);
        assert_eq!(app_probe.calls(), 1);
        let store = eng.store();
        assert_eq!(store.list_intents().unwrap(), vec![intent]);
        assert_eq!(credential_row(store, LOGIN), row);
        assert!(matches!(
            eng.get(LOGIN, None, false).await,
            Err(EngineError::Store(StoreOpError::NeedsReauth))
        ));
        assert_eq!(
            eng.get("apikey:static", None, false)
                .await
                .unwrap()
                .payload
                .expose(),
            b"fixture-key"
        );
        assert!(eng.get(APP, None, false).await.is_ok());
        rename_table(store, "unreadable_at_start", table);
        drop(eng);

        let eng = RefreshEngine::new(
            Arc::new(open_store(&desc, SEED)),
            vec![login_probe.clone()],
            Arc::new(NoHttp),
        );
        let outcomes = eng.reconcile().await.unwrap();
        assert_eq!(outcomes.len(), 1);
        if is_held {
            assert_replaced(&outcomes[0], LOGIN);
            assert_eq!(login_probe.calls(), 0);
            assert_eq!(
                eng.store().meta(LOGIN).unwrap().state,
                RecordState::NeedsReauth
            );
        } else {
            assert!(
                matches!(&outcomes[0], Reconciliation::ClearedValid { credential_id } if credential_id == LOGIN)
            );
            assert_eq!(login_probe.calls(), 1);
            assert_eq!(eng.store().meta(LOGIN).unwrap().state, RecordState::Active);
        }
        assert!(eng.store().list_intents().unwrap().is_empty());
    }
}

#[tokio::test]
async fn startup_preserves_the_hash_mismatch_alarm_even_when_fenced() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(LOGIN, &login("stub", "actual-access", "actual-refresh"))
        .unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    open_fixture_intent(&store, LOGIN, "different-refresh");
    drop(store);
    let probe = StartupProbe::new("stub");
    let eng = RefreshEngine::new(
        Arc::new(open_store(&desc, SEED)),
        vec![probe.clone()],
        Arc::new(NoHttp),
    );
    let outcomes = eng.reconcile().await.unwrap();
    assert!(
        matches!(outcomes.as_slice(), [Reconciliation::NeedsReauth { credential_id, reason: ReauthReason::HashMismatch }] if credential_id == LOGIN)
    );
    assert_eq!(probe.calls(), 0);
    assert!(eng.store().list_intents().unwrap().is_empty());
    assert!(eng
        .store()
        .read_audit(None)
        .unwrap()
        .iter()
        .any(
            |entry| entry.alarm_reason.as_deref() == Some("reconcile_hash_mismatch")
                && entry.credential_id.as_deref() == Some(LOGIN)
        ));
}

#[tokio::test]
async fn startup_with_a_stale_version_only_orphans_it_if_replacement_blocks_the_successor() {
    for blocked in [false, true] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        let record = login("stub", "old-access", "same-refresh");
        store.create(LOGIN, &record).unwrap();
        if blocked {
            let bytes = saved_bytes(&store, LOGIN);
            replace_bytes(&store, LOGIN, &[0]);
            assert_eq!(apply(&store, A, 10, Kept), Applied);
            replace_bytes(&store, LOGIN, &bytes);
        }
        open_fixture_intent(&store, LOGIN, "same-refresh");
        store.replace_envelope_for_test(LOGIN, login("stub", "new-access", "same-refresh"));
        let before = credential_row(&store, LOGIN);
        drop(store);

        let probe = StartupProbe::new("stub");
        let eng = RefreshEngine::new(
            Arc::new(open_store(&desc, SEED)),
            vec![probe.clone()],
            Arc::new(NoHttp),
        );
        let outcomes = eng.reconcile().await.unwrap();
        if blocked {
            assert!(
                matches!(outcomes.as_slice(), [Reconciliation::OrphanCleared { credential_id }] if credential_id == LOGIN)
            );
            assert_eq!(probe.calls(), 0);
        } else {
            assert!(
                matches!(outcomes.as_slice(), [Reconciliation::ClearedValid { credential_id }] if credential_id == LOGIN)
            );
            assert_eq!(probe.calls(), 1);
        }
        assert_eq!(credential_row(eng.store(), LOGIN), before);
        assert!(eng.store().list_intents().unwrap().is_empty());
    }
}

#[tokio::test]
async fn startup_confirmation_orphans_an_old_intent_if_replacement_arrives_during_the_probe() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(LOGIN, &login("stub", "old-access", "same-refresh"))
        .unwrap();
    open_fixture_intent(&store, LOGIN, "same-refresh");
    store.replace_envelope_for_test(LOGIN, login("stub", "new-access", "same-refresh"));
    drop(store);

    let store = Arc::new(open_store(&desc, SEED));
    let before = credential_row(&store, LOGIN);
    let probe_store = store.clone();
    let probe = Arc::new(StartupProbe {
        name: "stub",
        calls: AtomicUsize::new(0),
        reply: Some(Ok(ValidityOutcome::Valid)),
        before_reply: Some(Box::new(move || {
            let bytes = saved_bytes(&probe_store, LOGIN);
            replace_bytes(&probe_store, LOGIN, &[0]);
            assert_eq!(apply(&probe_store, A, 10, Kept), Applied);
            replace_bytes(&probe_store, LOGIN, &bytes);
        })),
    });
    let eng = RefreshEngine::new(store.clone(), vec![probe.clone()], Arc::new(NoHttp));
    let outcomes = eng.reconcile().await.unwrap();
    assert!(
        matches!(outcomes.as_slice(), [Reconciliation::OrphanCleared { credential_id }] if credential_id == LOGIN)
    );
    assert_eq!(probe.calls(), 1);
    assert_eq!(credential_row(&store, LOGIN), before);
    assert!(store.list_intents().unwrap().is_empty());
    assert!(matches!(
        eng.get(LOGIN, None, true).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
}

#[tokio::test]
async fn startup_confirmation_cannot_touch_a_deleted_and_recreated_login_or_its_intent() {
    assert_startup_probe_leaves_recreated_login_unchanged(Some(Ok(ValidityOutcome::Valid))).await;
}

#[tokio::test]
async fn startup_invalid_probe_cannot_touch_a_recreated_login_or_its_intent() {
    assert_startup_probe_leaves_recreated_login_unchanged(Some(Ok(ValidityOutcome::Invalid))).await;
}

#[tokio::test]
async fn startup_transient_probe_cannot_touch_a_recreated_login_or_its_intent() {
    assert_startup_probe_leaves_recreated_login_unchanged(Some(Err(()))).await;
}

#[tokio::test]
async fn startup_missing_validity_check_cannot_touch_a_recreated_login_or_its_intent() {
    assert_startup_probe_leaves_recreated_login_unchanged(None).await;
}

async fn assert_startup_probe_leaves_recreated_login_unchanged(
    reply: Option<Result<ValidityOutcome, ()>>,
) {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(LOGIN, &login("stub", "old-access", "old-refresh"))
        .unwrap();
    open_fixture_intent(&store, LOGIN, "old-refresh");
    let old_incarnation = store.credential_incarnation(LOGIN).unwrap();
    drop(store);

    let store = Arc::new(open_store(&desc, SEED));
    let probe_store = store.clone();
    let successor = Arc::new(OnceLock::new());
    let snapshot = successor.clone();
    let probe = Arc::new(StartupProbe {
        name: "stub",
        calls: AtomicUsize::new(0),
        reply,
        before_reply: Some(Box::new(move || {
            probe_store
                .remove_audited(LOGIN, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
            probe_store
                .create(LOGIN, &login("stub", "new-access", "new-refresh"))
                .unwrap();
            open_fixture_intent(&probe_store, LOGIN, "new-refresh");
            snapshot
                .set((
                    credential_row(&probe_store, LOGIN),
                    probe_store.read_intent(LOGIN).unwrap().unwrap(),
                    probe_store.read_audit(None).unwrap().len(),
                ))
                .unwrap();
        })),
    });
    let eng = RefreshEngine::new(store.clone(), vec![probe.clone()], Arc::new(NoHttp));
    let outcomes = eng.reconcile().await.unwrap();
    assert_eq!(probe.calls(), 1);
    assert_ne!(
        store.credential_incarnation(LOGIN).unwrap(),
        old_incarnation
    );
    assert_eq!(
        store.meta(LOGIN).unwrap().state,
        RecordState::Active,
        "stale probe must not park a recreated login"
    );
    let successor_intent = store.read_intent(LOGIN).unwrap().unwrap();
    let (row, intent, audit_count) = successor.get().unwrap();
    assert_eq!(&credential_row(&store, LOGIN), row);
    assert_eq!(&successor_intent, intent);
    assert_eq!(store.read_audit(None).unwrap().len(), *audit_count);
    assert!(
        matches!(outcomes.as_slice(), [Reconciliation::OrphanCleared { credential_id }] if credential_id == LOGIN),
        "{outcomes:?}"
    );
}

#[tokio::test]
async fn startup_nonvalid_probe_rechecks_replacement_before_writing() {
    for reply in [None, Some(Ok(ValidityOutcome::Invalid)), Some(Err(()))] {
        for ledger_unreadable in [false, true] {
            let (_root, desc) = tmp_descriptor();
            let store = Arc::new(open_store(&desc, SEED));
            store
                .create(LOGIN, &login("stub", "access", "refresh"))
                .unwrap();
            open_fixture_intent(&store, LOGIN, "refresh");
            let row = credential_row(&store, LOGIN);
            let intent = store.read_intent(LOGIN).unwrap();
            let probe_store = store.clone();
            let probe = Arc::new(StartupProbe {
                name: "stub",
                calls: AtomicUsize::new(0),
                reply,
                before_reply: Some(Box::new(move || {
                    if ledger_unreadable {
                        rename_table(&probe_store, "replacement_ledger", "unreadable_at_start");
                    } else {
                        // An unreadable row is fenced by replacement but keeps its state and intent.
                        let bytes = saved_bytes(&probe_store, LOGIN);
                        replace_bytes(&probe_store, LOGIN, &[0]);
                        assert_eq!(apply(&probe_store, A, 10, Replaced), Applied);
                        replace_bytes(&probe_store, LOGIN, &bytes);
                    }
                })),
            });
            let eng = RefreshEngine::new(store.clone(), vec![probe.clone()], Arc::new(NoHttp));
            let outcomes = eng.reconcile().await.unwrap();
            assert_eq!(probe.calls(), 1);
            let invalidations = store
                .read_audit(None)
                .unwrap()
                .iter()
                .filter(|entry| {
                    entry.op == "invalidate" && entry.credential_id.as_deref() == Some(LOGIN)
                })
                .count();
            if ledger_unreadable {
                assert!(
                    matches!(outcomes.as_slice(), [Reconciliation::Retained { credential_id }] if credential_id == LOGIN),
                    "{outcomes:?}"
                );
                assert_eq!(credential_row(&store, LOGIN), row);
                assert_eq!(store.read_intent(LOGIN).unwrap(), intent);
                assert_eq!(invalidations, 0);
            } else {
                assert_eq!(outcomes.len(), 1);
                assert_replaced(&outcomes[0], LOGIN);
                assert_eq!(store.meta(LOGIN).unwrap().state, RecordState::NeedsReauth);
                assert!(store.read_intent(LOGIN).unwrap().is_none());
                assert_eq!(invalidations, 1);
            }
        }
    }
}

#[tokio::test]
async fn startup_nonvalid_app_probe_keeps_ordinary_state_and_audit_rules_without_the_ledger() {
    for (reply, reason) in [
        (None, Some(ReauthReason::NoValidityCheck)),
        (
            Some(Ok(ValidityOutcome::Invalid)),
            Some(ReauthReason::CheckInvalid),
        ),
        (Some(Err(())), None),
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = Arc::new(open_store(&desc, SEED));
        store
            .create(APP, &login(APP_ADAPTER, "access", "signing-fixture"))
            .unwrap();
        open_fixture_intent(&store, APP, "signing-fixture");
        let intent = store.read_intent(APP).unwrap();
        rename_table(&store, "replacement_ledger", "unreadable_at_start");
        let probe = Arc::new(StartupProbe {
            name: APP_ADAPTER,
            calls: AtomicUsize::new(0),
            reply,
            before_reply: None,
        });
        let eng = RefreshEngine::new(store.clone(), vec![probe.clone()], Arc::new(NoHttp));
        let outcomes = eng.reconcile().await.unwrap();
        assert_eq!(probe.calls(), 1);
        assert_eq!(store.meta(APP).unwrap().state, RecordState::NeedsReauth);
        let invalidations: Vec<_> = store
            .read_audit(None)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.op == "invalidate" && entry.credential_id.as_deref() == Some(APP))
            .collect();
        if let Some(reason) = reason {
            assert!(
                matches!(outcomes.as_slice(), [Reconciliation::NeedsReauth { credential_id, reason: actual }] if credential_id == APP && *actual == reason),
                "{outcomes:?}"
            );
            assert!(store.read_intent(APP).unwrap().is_none());
            assert_eq!(invalidations.len(), 1);
            assert_eq!(invalidations[0].actor, "vault");
            assert!(invalidations[0].alarm_reason.is_none());
        } else {
            assert!(
                matches!(outcomes.as_slice(), [Reconciliation::Retained { credential_id }] if credential_id == APP),
                "{outcomes:?}"
            );
            assert_eq!(store.read_intent(APP).unwrap(), intent);
            assert!(invalidations.is_empty());
        }
    }
}

#[tokio::test]
async fn startup_takes_the_ordinary_orphan_path_for_unreadable_retired_and_corrupt_fenced_rows() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    for id in ["corrupt", "retired", "unreadable"] {
        store.create(id, &login("stub", id, id)).unwrap();
    }
    store
        .retire_and_revoke_all_audited("retired", AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    let unreadable = saved_bytes(&store, "unreadable");
    replace_bytes(&store, "unreadable", &[0]);
    replace_bytes(&store, "corrupt", &[0]);
    assert!(matches!(
        store.get("corrupt"),
        Err(StoreOpError::Decrypt(_))
    ));
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert_eq!(fence_rows(&store).len(), 3);
    for id in ["corrupt", "retired", "unreadable"] {
        open_fixture_intent(&store, id, id);
    }
    drop(store);

    let probe = StartupProbe::new("stub");
    let eng = RefreshEngine::new(
        Arc::new(open_store(&desc, SEED)),
        vec![probe.clone()],
        Arc::new(NoHttp),
    );
    let outcomes = eng.reconcile().await.unwrap();
    assert_eq!(outcomes.len(), 3);
    for (outcome, id) in outcomes.iter().zip(["corrupt", "retired", "unreadable"]) {
        assert!(
            matches!(outcome, Reconciliation::OrphanCleared { credential_id } if credential_id == id)
        );
    }
    assert!(eng.store().list_intents().unwrap().is_empty());
    assert_eq!(probe.calls(), 0);
    assert_eq!(
        eng.store().meta("retired").unwrap().state,
        RecordState::Retired
    );
    assert_eq!(
        eng.store().meta("corrupt").unwrap().state,
        RecordState::Corrupt
    );
    assert_eq!(
        eng.store().meta("unreadable").unwrap().state,
        RecordState::Corrupt
    );
    replace_bytes(eng.store(), "unreadable", &unreadable);
    assert!(matches!(
        eng.get("unreadable", None, false).await,
        Err(EngineError::Store(StoreOpError::Quarantined))
    ));
}

#[tokio::test]
async fn startup_without_intents_serves_a_repaired_app_but_not_a_repaired_fenced_login() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create(LOGIN, &login("stub", "access", "refresh"))
        .unwrap();
    store
        .create(APP, &login(APP_ADAPTER, "app-access", "app-fixture"))
        .unwrap();
    let blobs = [LOGIN, APP].map(|id| {
        let bytes = saved_bytes(&store, id);
        replace_bytes(&store, id, &[0]);
        (id, bytes)
    });
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert_eq!(fence_rows(&store).len(), 2);
    for (id, bytes) in blobs {
        replace_bytes(&store, id, &bytes);
    }
    drop(store);

    let (eng, mints) = engine(open_store(&desc, SEED), StubAdapter::new(APP_ADAPTER));
    assert!(eng.reconcile().await.unwrap().is_empty());
    assert!(matches!(
        eng.get(LOGIN, None, true).await,
        Err(EngineError::Store(StoreOpError::NeedsReauth))
    ));
    assert_eq!(eng.store().meta(LOGIN).unwrap().state, RecordState::Active);
    assert_eq!(eng.get(APP, None, true).await.unwrap().record_version, 2);
    assert_eq!(mints.load(Ordering::SeqCst), 1);
}
