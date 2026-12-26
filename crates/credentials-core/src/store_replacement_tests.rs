use super::*;
use crate::engine::EngineError;
use crate::engine_tests::{engine, open_store, tmp_descriptor, StubAdapter};
use crate::oauth::OAuthCredential;
use crate::refresh_adapters::github_app::ADAPTER_NAME as APP_ADAPTER;
use cortexkit_store::{StorageBackend, StorageDescriptor};
use ReplacementOutcome::{Applied, Ignored, Inconsistent};
use ReplacementState::{Kept, Replaced};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SEED: u8 = 91;

fn event(id: &str, at_ms: i64, state: ReplacementState) -> ReplacementEvent {
    ReplacementEvent::new(id.to_owned(), at_ms, state).unwrap()
}

fn login(adapter: &str, access: &str, refresh: &str) -> VaultRecord {
    VaultRecord::new_oauth(
        "replacement-test",
        adapter,
        OAuthCredential {
            access_token: access.to_owned().into(),
            refresh_token: refresh.to_owned().into(),
            expires_at_ms: Some(now_ms() + 365 * 24 * 60 * 60 * 1_000),
            token_url: String::new(),
            client_id: Some("fixture-client".into()),
            client_secret: None,
            service_resource: None,
            scopes: vec![],
        },
        access.as_bytes().to_vec(),
    )
}

fn held(store: &EncryptedStore) -> bool {
    store
        .with_raw_conn(|c| c.query_row(&format!("SELECT {COMMITTED_HOLD}"), [], |r| r.get(0)))
        .unwrap()
}

fn ledger_rows(store: &EncryptedStore) -> Vec<(String, i64, String, String)> {
    store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, at_ms, original_state, state FROM replacement_ledger ORDER BY at_ms",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
            rows.collect()
        })
        .unwrap()
}

fn fence_rows(store: &EncryptedStore) -> Vec<(String, Option<Vec<u8>>)> {
    store
        .with_raw_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT sign_in_id, fingerprint FROM replacement_sign_in_fence \
            LEFT JOIN replacement_token_fence USING (sign_in_id) ORDER BY sign_in_id, fingerprint",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
}

fn apply(
    store: &EncryptedStore,
    id: &str,
    at_ms: i64,
    state: ReplacementState,
) -> ReplacementOutcome {
    store
        .apply_replacement(Some(&event(id, at_ms, state)))
        .unwrap()
}

fn assert_ledger_audit(store: &EncryptedStore, expected: &[(&str, &str, &str)]) {
    let rows = store.read_audit(None).unwrap();
    let rows: Vec<_> = rows
        .iter()
        .filter(|row| row.op.starts_with("computer_"))
        .collect();
    assert_eq!(rows.len(), expected.len());
    for (row, (op, id, state)) in rows.into_iter().zip(expected) {
        assert_eq!(&row.op, op);
        assert_eq!(row.credential_id, None);
        let audit_input = [id.as_bytes(), state.as_bytes()].concat();
        assert_eq!(
            row.payload_hash,
            Some(hex32(&audit::payload_fingerprint(
                &store.audit_key,
                &audit_input
            )))
        );
    }
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn replacement_ledger_order_and_noops_survive_reopen() {
    type Step = (
        &'static str,
        i64,
        ReplacementState,
        ReplacementOutcome,
        bool,
    );
    let scenarios: &[&[Step]] = &[
        &[
            (A, 10, Replaced, Applied, true),
            (A, 10, Replaced, Ignored, true),
            (A, 11, Kept, Inconsistent, true),
            (A, 10, Kept, Applied, false),
            (A, 10, Kept, Ignored, false),
            (A, 10, Replaced, Ignored, false),
        ],
        &[
            (A, 10, Replaced, Applied, true),
            (B, 9, Kept, Inconsistent, true),
            (A, 10, Kept, Applied, false),
        ],
        &[
            (A, 10, Replaced, Applied, true),
            (B, 11, Kept, Applied, false),
            (A, 10, Kept, Inconsistent, false),
            (A, 12, Replaced, Inconsistent, false),
        ],
        &[
            (A, 10, Replaced, Applied, true),
            (B, 10, Replaced, Inconsistent, true),
            (B, 10, Kept, Inconsistent, true),
            (B, 9, Replaced, Inconsistent, true),
            (B, 9, Replaced, Inconsistent, true),
            (B, 11, Replaced, Applied, true),
            (A, 10, Kept, Inconsistent, true),
            (B, 11, Kept, Applied, false),
        ],
        &[
            (A, 10, Kept, Applied, false),
            (A, 10, Replaced, Ignored, false),
        ],
    ];
    for steps in scenarios {
        let (_root, desc) = tmp_descriptor();
        let mut store = open_store(&desc, SEED);
        let mut history = Vec::new();
        let mut expected_rows = BTreeMap::new();
        for &(id, at_ms, state, expected, is_held) in *steps {
            let writes = store.subscribe_writes();
            assert_eq!(apply(&store, id, at_ms, state), expected);
            assert_eq!(writes.has_changed().unwrap(), expected == Applied);
            assert_eq!(store.apply_replacement(None).unwrap(), Ignored);
            if expected == Applied {
                let (op, state) = match state {
                    Replaced => ("computer_replaced", "replaced"),
                    Kept => ("computer_kept", "kept"),
                };
                history.push((op, id, state));
                expected_rows
                    .entry(at_ms)
                    .and_modify(|row: &mut (_, _, _, String)| row.3 = state.into())
                    .or_insert_with(|| (id.to_owned(), at_ms, state.to_owned(), state.to_owned()));
            }
            drop(store);
            store = open_store(&desc, SEED);
            assert_eq!(held(&store), is_held);
            assert_eq!(
                ledger_rows(&store),
                expected_rows.values().cloned().collect::<Vec<_>>()
            );
            assert_ledger_audit(&store, &history);
            assert!(fence_rows(&store).is_empty());
        }
    }
}

#[test]
fn replacement_migrates_schema_97_and_rejects_an_older_binary_and_epoch() {
    let (_root, desc) = tmp_descriptor();
    let sqlite = cortexkit_store::open_sqlite(&desc).unwrap();
    migrations::migrate_through_for_test(&sqlite, 97).unwrap();
    assert_eq!(sqlite.with_conn(read_schema_version).unwrap(), 97);
    let v97 = EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; 32])).unwrap();
    v97.create("apikey:migrated", &static_record(CredentialKind::Opaque))
        .unwrap();
    let before = v97.get("apikey:migrated").unwrap();
    drop(v97);
    let store = open_store(&desc, SEED);
    let recorded = store.with_raw_conn(read_schema_version).unwrap();
    assert_eq!(recorded, 98);
    assert_eq!(store.get("apikey:migrated").unwrap(), before);
    assert!(matches!(
        migrations::refuse_store_ahead_of_binary(recorded, 97),
        Err(StoreError::Backend(_))
    ));
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE cortexkit_fence SET epoch = epoch + 1 WHERE id = 0",
                [],
            )
        })
        .unwrap();
    assert!(matches!(
        store.apply_replacement(Some(&event(A, 10, Replaced))),
        Err(StoreOpError::Fenced { .. })
    ));
    assert!(store.is_fenced_out());
    assert!(ledger_rows(&store).is_empty());
    assert_ledger_audit(&store, &[]);
}

#[test]
fn replacement_event_accepts_only_lowercase_hex_ids_and_positive_times() {
    for invalid_id in [
        "a".repeat(31),
        "a".repeat(33),
        A.to_uppercase(),
        "g".repeat(32),
    ] {
        assert!(ReplacementEvent::new(invalid_id, 10, Replaced).is_none());
    }
    for invalid_time in [0, -1] {
        assert!(ReplacementEvent::new(A.to_owned(), invalid_time, Replaced).is_none());
    }
    assert!(ReplacementEvent::new(A.to_owned(), 1, Replaced).is_some());
    assert!(ReplacementEvent::new(A.to_owned(), i64::MAX, Kept).is_some());
}

fn saved_bytes(store: &EncryptedStore, id: &str) -> Vec<u8> {
    store
        .with_raw_conn(|conn| {
            conn.query_row(
                "SELECT envelope FROM credentials WHERE credential_id = ?1",
                [id],
                |r| r.get(0),
            )
        })
        .unwrap()
}

fn replace_bytes(store: &EncryptedStore, id: &str, bytes: &[u8]) {
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET envelope = ?2 WHERE credential_id = ?1",
                rusqlite::params![id, bytes],
            )
        })
        .unwrap();
}

fn static_record(kind: CredentialKind) -> VaultRecord {
    VaultRecord::new_static(kind, "replacement-test", b"fixture-key".to_vec(), None)
}

fn open_fixture_intent(store: &EncryptedStore, id: &str, token: &str) {
    store
        .open_intent(id, 1, &refresh_token_hash(token))
        .unwrap();
}

#[test]
fn replacement_failure_rolls_back_ledger_fence_parking_intents_and_audit() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let record = login("stub", "access", "refresh");
    for id in ["oauth:first", "oauth:second"] {
        store.create(id, &record).unwrap();
        open_fixture_intent(&store, id, "refresh");
    }
    let before = store.read_audit(None).unwrap();
    let writes = store.subscribe_writes();
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER stop_second_parking BEFORE INSERT ON audit_log \
        WHEN NEW.op = 'invalidate' AND NEW.credential_id = 'oauth:second' \
        BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
            )
        })
        .unwrap();
    let err = store
        .apply_replacement(Some(&event(A, 10, Replaced)))
        .unwrap_err();
    assert!(err.to_string().contains("fixture audit failure"));
    assert!(!writes.has_changed().unwrap());
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert!(ledger_rows(&store).is_empty());
    assert!(fence_rows(&store).is_empty());
    for id in ["oauth:first", "oauth:second"] {
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
        assert!(store.read_intent(id).unwrap().is_some());
    }
    store
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER stop_second_parking"))
        .unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    assert!(writes.has_changed().unwrap());
    assert_eq!(store.read_audit(None).unwrap().len(), before.len() + 3);
    assert_ledger_audit(&store, &[("computer_replaced", A, "replaced")]);
    for id in ["oauth:first", "oauth:second"] {
        assert_eq!(store.meta(id).unwrap().state, RecordState::NeedsReauth);
        assert_eq!(store.meta(id).unwrap().record_version, 1);
        assert!(store.read_intent(id).unwrap().is_none());
    }
}

#[tokio::test]
async fn replacement_parks_only_active_provider_logins_under_any_id() {
    const LONG: &str = "oauth:long";
    const ROTATING: &str = "oauth:rotating";
    const APP: &str = "github_app:real";
    const APP_STYLE: &str = "github_app:actually-a-login";
    const STATIC: &str = "apikey:fixture";
    const MACHINE: &str = "signing:ck-account-machine:1";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store.create(LONG, &login("anthropic", "year", "")).unwrap();
    store
        .create(ROTATING, &login("stub", "access", "rotating-refresh"))
        .unwrap();
    store
        .create(APP, &login(APP_ADAPTER, "app-access", "app-fixture-key"))
        .unwrap();
    let mut moved = login("stub", "moved-access", "moved-refresh");
    moved.record_version = 1;
    // A credential move can store a login under ids that an ordinary operator write reserves.
    for id in [APP_STYLE, crate::federation::VAULT_TRANSFER_ID] {
        store
            .fenced_write(|tx| store.insert_prepared_record_in_tx(tx, id, &moved, now_ms(), None))
            .unwrap()
            .unwrap();
    }
    store
        .create(STATIC, &static_record(CredentialKind::Opaque))
        .unwrap();
    store
        .create(MACHINE, &static_record(CredentialKind::SigningKey))
        .unwrap();
    open_fixture_intent(&store, ROTATING, "rotating-refresh");
    for (id, state) in [
        ("oauth:retired", "retired"),
        ("oauth:blocked", "needs_reauth"),
        ("oauth:corrupt", "corrupt"),
    ] {
        store
            .create(id, &login("stub", id, "non-active-refresh"))
            .unwrap();
        open_fixture_intent(&store, id, "non-active-refresh");
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET state = ?2 WHERE credential_id = ?1",
                    [id, state],
                )
            })
            .unwrap();
    }
    // A later sign-in identity can differ from the incarnation even at a familiar id.
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET sign_in_id = ?2 WHERE credential_id = ?1",
                [LONG, B],
            )
        })
        .unwrap();
    let incarnation = store.credential_incarnation(LONG).unwrap();
    let before = store.read_audit(None).unwrap().len();
    let (eng, calls) = engine(store, StubAdapter::new(APP_ADAPTER));
    let store = eng.store();
    assert_eq!(
        eng.get(LONG, None, false).await.unwrap().payload.expose(),
        b"year"
    );
    assert_eq!(apply(store, A, 10, Replaced), Applied);
    assert_eq!(fence_rows(store).len(), 7);
    assert!(fence_rows(store).iter().any(|(id, _)| id == B));
    assert!(!fence_rows(store).iter().any(|(id, _)| id == &incarnation));
    for id in [
        LONG,
        ROTATING,
        APP_STYLE,
        crate::federation::VAULT_TRANSFER_ID,
    ] {
        let meta = store.meta(id).unwrap();
        assert_eq!(meta.state, RecordState::NeedsReauth, "{id}");
        assert_eq!(meta.record_version, 1, "{id}");
        assert!(store.read_intent(id).unwrap().is_none());
    }
    for (id, state) in [
        ("oauth:retired", RecordState::Retired),
        ("oauth:blocked", RecordState::NeedsReauth),
        ("oauth:corrupt", RecordState::Corrupt),
    ] {
        assert_eq!(store.meta(id).unwrap().state, state);
        assert!(store.read_intent(id).unwrap().is_some());
    }
    assert_eq!(store.read_audit(None).unwrap().len(), before + 5);
    let read_only_fence = fence_rows(store);
    for state in [Replaced, Kept] {
        if state == Kept {
            assert_eq!(apply(store, A, 10, Kept), Applied);
            assert_eq!(fence_rows(store), read_only_fence);
        }
        for id in [LONG, ROTATING] {
            assert!(matches!(
                eng.get(id, None, false).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
        }
        assert_eq!(
            eng.get(STATIC, None, false).await.unwrap().payload.expose(),
            b"fixture-key"
        );
        let key = store.active_account_machine_key().unwrap();
        assert_eq!(
            store.open_account_machine_key(&key).unwrap().kind,
            CredentialKind::SigningKey
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // A second replacement keeps the hold active while the fake App mints.
    assert_eq!(apply(store, B, 11, Replaced), Applied);
    assert_eq!(
        eng.get(APP, None, true).await.unwrap().payload.expose(),
        b"refreshed-access"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let all = store.read_audit(None).unwrap();
    let invalidated: BTreeSet<_> = all[before..]
        .iter()
        .filter(|row| row.op == "invalidate")
        .map(|row| row.credential_id.as_deref().unwrap())
        .collect();
    assert_eq!(
        invalidated,
        BTreeSet::from([
            LONG,
            ROTATING,
            APP_STYLE,
            crate::federation::VAULT_TRANSFER_ID
        ])
    );
    assert_eq!(
        all[before..]
            .iter()
            .filter(|row| row.op == "invalidate")
            .count(),
        4
    );
    assert_ledger_audit(
        store,
        &[
            ("computer_replaced", A, "replaced"),
            ("computer_kept", A, "kept"),
            ("computer_replaced", B, "replaced"),
        ],
    );
}

#[tokio::test]
async fn repaired_active_logins_still_hit_the_replacement_fence_and_reads_still_quarantine() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let mut sealed = BTreeMap::new();
    for (id, adapter, refresh) in [
        ("long-held", "anthropic", ""),
        ("rotating-held", "stub", "held-refresh"),
        ("long-kept", "anthropic", ""),
        ("rotating-kept", "stub", "kept-refresh"),
        ("quarantine", "stub", "quarantine-refresh"),
        ("github_app:repaired", APP_ADAPTER, "app-signing-fixture"),
    ] {
        store.create(id, &login(adapter, id, refresh)).unwrap();
        sealed.insert(id, saved_bytes(&store, id));
        replace_bytes(&store, id, &[0, 1]);
    }
    let (eng, calls) = engine(store, StubAdapter::new(APP_ADAPTER));
    let store = eng.store();
    assert_eq!(apply(store, A, 10, Replaced), Applied);
    let fence = fence_rows(store);
    assert_eq!(fence.len(), 6);
    assert!(fence.iter().all(|(_, fingerprint)| fingerprint.is_none()));
    for id in sealed.keys() {
        assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
    }
    assert!(matches!(
        store.get("quarantine"),
        Err(StoreOpError::Decrypt(_))
    ));
    replace_bytes(store, "quarantine", &sealed["quarantine"]);
    assert!(matches!(
        store.get("quarantine"),
        Err(StoreOpError::Quarantined)
    ));

    for (state, long, rotating) in [
        (Replaced, "long-held", "rotating-held"),
        (Kept, "long-kept", "rotating-kept"),
    ] {
        if state == Kept {
            assert_eq!(apply(store, A, 10, Kept), Applied);
            // The rows that were repaired while held were fenced again and parked on keep.
            for id in ["long-held", "rotating-held"] {
                assert_eq!(store.meta(id).unwrap().state, RecordState::NeedsReauth);
            }
        }
        for id in [long, rotating] {
            replace_bytes(store, id, &sealed[id]);
            assert!(matches!(store.get(id), Err(StoreOpError::NeedsReauth)));
            assert!(matches!(
                eng.get(id, None, true).await,
                Err(EngineError::Store(StoreOpError::NeedsReauth))
            ));
            assert_eq!(store.meta(id).unwrap().state, RecordState::Active);
        }
        replace_bytes(store, "github_app:repaired", &sealed["github_app:repaired"]);
        assert!(store.get("github_app:repaired").is_ok());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        store.meta("quarantine").unwrap().state,
        RecordState::Corrupt
    );
}

#[test]
fn replacement_fingerprint_follows_the_refresh_token_across_access_changes() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let fingerprint = |access: &str| {
        login_fingerprint(&store.audit_key, &login("stub", access, "same-refresh")).unwrap()
    };
    assert_eq!(fingerprint("original"), fingerprint("renewed"));
}

#[tokio::test]
async fn replacement_blocks_copilot_sampling_and_a_previously_authorized_attempt() {
    use crate::engine::{CopilotUsageError, RefreshEngine};
    use crate::refresh_adapters::{fixture::FixtureTransport, github_copilot::ADAPTER_NAME};
    use std::sync::Arc;

    const ID: &str = "copilot:github";
    let (_root, desc) = tmp_descriptor();
    let store = Arc::new(open_store(&desc, SEED));
    store
        .create(ID, &login(ADAPTER_NAME, "fixture", "durable"))
        .unwrap();
    let before = store.copilot_usage_target(ID).unwrap();
    let http = Arc::new(FixtureTransport::ok(401, Vec::new()));
    let engine = RefreshEngine::new(store.clone(), vec![], http.clone());

    // An unreadable login stays active, but repairing it must not grant access
    // to the old sign-in, even through the separate quota reader.
    let original = saved_bytes(&store, ID);
    replace_bytes(&store, ID, &[0]);
    for state in [Replaced, Kept] {
        assert_eq!(apply(&store, A, 10, state), Applied);
        replace_bytes(&store, ID, &original);
        assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
        assert!(matches!(
            store.copilot_usage_target(ID),
            Err(StoreOpError::NotFound)
        ));
        assert!(matches!(
            engine.copilot_usage(before.clone()).await,
            Err(CopilotUsageError::Store(StoreOpError::NotFound))
        ));
        assert!(http.requests().is_empty());
        let attempted = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT copilot_usage_attempt_ms FROM credentials WHERE credential_id=?1",
                    [ID],
                    |r| r.get::<_, Option<i64>>(0),
                )
            })
            .unwrap();
        assert_eq!(attempted, None);
        replace_bytes(&store, ID, &[0]);
    }
    let fresh = "copilot:github:fresh";
    store
        .create(fresh, &login(ADAPTER_NAME, "new", "fresh-durable"))
        .unwrap();
    let target = store.copilot_usage_target(fresh).unwrap();
    assert!(engine.copilot_usage(target).await.is_ok());
    assert_eq!(http.requests().len(), 1);
}

#[test]
fn replacement_fingerprints_are_domain_separated_and_survive_key_rotation() {
    let (_root, desc) = tmp_descriptor();
    let mut store = open_store(&desc, SEED);
    let access_only = login("anthropic", "one-year-access", "");
    let rotating = login("stub", "independent-access", "rotating-refresh");
    store.create("oauth:year", &access_only).unwrap();
    store.create("oauth:rotating", &rotating).unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    let fence = fence_rows(&store);
    assert_eq!(fence.len(), 2);
    let check = |store: &EncryptedStore| {
        for (id, token) in [
            ("oauth:year", b"one-year-access".as_slice()),
            ("oauth:rotating", b"rotating-refresh".as_slice()),
        ] {
            let sign_in = store.credential_incarnation(id).unwrap();
            let fingerprint = fence
                .iter()
                .find(|row| row.0 == sign_in)
                .unwrap()
                .1
                .as_ref()
                .unwrap();
            let label = concat!("cortexkit-credentials/replacement-token-fence", "/v1\0");
            let labeled = [label.as_bytes(), token].concat();
            assert_eq!(
                fingerprint.as_slice(),
                audit::payload_fingerprint(&store.audit_key, &labeled)
            );
            assert_ne!(
                fingerprint.as_slice(),
                audit::payload_fingerprint(&store.audit_key, token)
            );
            let hex = hex32(&fingerprint.as_slice().try_into().unwrap());
            assert!(store
                .read_audit(None)
                .unwrap()
                .iter()
                .all(|row| row.payload_hash.as_deref() != Some(&hex)));
        }
    };
    check(&store);
    store
        .rotate_master_key(MasterKey::from_bytes([93; 32]))
        .unwrap();
    drop(store);
    let store = open_store(&desc, 93);
    check(&store);
    assert_eq!(fence_rows(&store), fence);
    assert_ledger_audit(&store, &[("computer_replaced", A, "replaced")]);
}

#[test]
fn first_sighting_already_kept_parks_old_login_and_later_login_survives_replay() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    store
        .create("oauth:old", &login("stub", "old-access", "old-refresh"))
        .unwrap();
    assert_eq!(apply(&store, B, 11, Kept), Applied);
    assert!(!held(&store));
    assert!(matches!(
        store.get("oauth:old"),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(fence_rows(&store).len(), 1);
    store
        .create("oauth:new", &login("stub", "new-access", "new-refresh"))
        .unwrap();
    assert_eq!(apply(&store, B, 11, Kept), Ignored);
    assert_eq!(apply(&store, A, 10, Kept), Inconsistent);
    drop(store);
    let store = open_store(&desc, SEED);
    assert_eq!(
        store.get("oauth:new").unwrap().payload.expose(),
        b"new-access"
    );
    assert_eq!(fence_rows(&store).len(), 1);
    assert_ledger_audit(&store, &[("computer_kept", B, "kept")]);
}

fn database_path(desc: &StorageDescriptor) -> &std::path::Path {
    let StorageBackend::Sqlite { path } = &desc.backend else {
        panic!("expected a file-backed vault");
    };
    std::path::Path::new(path)
}

#[test]
fn replacement_hold_survives_changed_enrollment_and_a_whole_store_copy() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let old = "fed-computer:0123456789abcdef0123456789abcdef";
    let new = "fed-computer:fedcba9876543210fedcba9876543210";
    let ctx = AuditCtx::vault(AuditOp::FederationSelfSet);
    let machine = static_record(CredentialKind::SigningKey);
    store.set_federation_self_member_audited(old, ctx).unwrap();
    store
        .create("signing:ck-account-machine:1", &machine)
        .unwrap();
    store
        .create("oauth:original", &login("stub", "access", "refresh"))
        .unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    store.set_federation_self_member_audited(new, ctx).unwrap();
    store
        .create("signing:ck-account-machine:2", &machine)
        .unwrap();
    assert_eq!(
        store.active_account_machine_key().unwrap().credential_id,
        "signing:ck-account-machine:2"
    );
    drop(store);
    let (_copied_root, copied_desc) = tmp_descriptor();
    std::fs::copy(database_path(&desc), database_path(&copied_desc)).unwrap();
    let copied = open_store(&copied_desc, SEED);
    assert_eq!(
        copied.federation_self_member().unwrap().as_deref(),
        Some(new)
    );
    assert!(held(&copied));
    assert_eq!(copied.apply_replacement(None).unwrap(), Ignored);
    assert!(held(&copied));
    assert_eq!(apply(&copied, A, 10, Kept), Applied);
    assert!(!held(&copied));
    assert!(matches!(
        copied.get("oauth:original"),
        Err(StoreOpError::NeedsReauth)
    ));
    assert_eq!(fence_rows(&copied).len(), 1);
    assert_ledger_audit(
        &copied,
        &[
            ("computer_replaced", A, "replaced"),
            ("computer_kept", A, "kept"),
        ],
    );
    assert!(held(&open_store(&desc, SEED)));
}
