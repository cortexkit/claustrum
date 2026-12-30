use super::*;
use crate::engine::EngineError;
use crate::engine_tests::{engine, open_store, tmp_descriptor, StubAdapter};
use crate::oauth::OAuthCredential;
use crate::refresh_adapters::github_app::ADAPTER_NAME as APP_ADAPTER;
use cortexkit_store::{StorageBackend, StorageDescriptor};
use ReplacementOutcome::{Applied, Ignored, Inconsistent};
use ReplacementState::{Kept, Replaced};

#[path = "store_replacement_pending_tests.rs"]
mod pending_tests;
#[path = "store_replacement_refresh_tests.rs"]
mod refresh_tests;
#[path = "store_replacement_startup_tests.rs"]
mod startup_tests;
#[path = "store_replacement_unreadable_tests.rs"]
mod unreadable_tests;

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
            mcp_token_auth: None,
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
    assert_eq!(recorded, crate::store::tests::EXPECTED_LATEST_SCHEMA);
    assert!(matches!(
        migrations::refuse_store_ahead_of_binary(recorded, 100),
        Err(StoreError::Backend(_))
    ));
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

fn write_state(store: &EncryptedStore) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
    store
        .with_raw_conn(|conn| {
            [
                "credentials",
                "replacement_ledger",
                "replacement_sign_in_fence",
                "replacement_token_fence",
                "login_moves",
                "refresh_intent",
                "audit_log",
            ]
            .into_iter()
            .map(|table| {
                let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
                let columns = stmt.column_count();
                let rows = stmt.query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?;
                rows.collect()
            })
            .collect()
        })
        .unwrap()
}

fn refusal<T>(
    store: &EncryptedStore,
    write: impl FnOnce() -> Result<T, StoreOpError>,
) -> StoreOpError {
    let before = write_state(store);
    let writes = store.subscribe_writes();
    let error = write().err().expect("the write must be refused");
    assert_eq!(write_state(store), before);
    assert!(!writes.has_changed().unwrap());
    error
}

#[tokio::test]
async fn replacement_write_hold_and_keep_survive_reopen() {
    const ID: &str = "oauth:existing";
    const NEW: &str = "oauth:another";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let old = login("stub", "old-access", "old-refresh");
    let fresh = login("stub", "new-access", "new-refresh");
    let login_ctx = AuditCtx::admin(AuditOp::Login);
    store.create(ID, &old).unwrap();
    let hash = payload_hash(old.payload.expose());
    store
        .overwrite_cas_audited(ID, &old, &hash, login_ctx)
        .unwrap();
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    for keep in [false, true] {
        if keep {
            assert_eq!(apply(&store, A, 10, Kept), Applied);
        }
        assert!(matches!(
            refusal(&store, || store
                .overwrite_cas_audited(ID, &fresh, &hash, login_ctx)),
            StoreOpError::NeedsReauth
        ));
        if !keep {
            assert!(matches!(
                refusal(&store, || store
                    .overwrite_unconditional_audited(ID, &fresh, login_ctx)),
                StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)
            ));
            assert!(matches!(
                refusal(&store, || store.create(NEW, &fresh)),
                StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)
            ));
        }
    }
    store
        .overwrite_unconditional_audited(ID, &fresh, login_ctx)
        .unwrap();
    store
        .create(NEW, &login("stub", "another-access", "another-refresh"))
        .unwrap();
    assert_eq!(apply(&store, A, 10, Kept), Ignored);
    drop(store);
    let (eng, calls) = engine(open_store(&desc, SEED), StubAdapter::new("stub"));
    for id in [ID, NEW] {
        assert_eq!(
            eng.get(id, None, true).await.unwrap().payload.expose(),
            b"refreshed-access"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn replacement_write_preserves_inactive_cas_and_checks_active_edits() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let id = "oauth:edit";
    let original = login("stub", "access", "old-refresh");
    let next = login("stub", "fresh", "new-refresh");
    let hash = payload_hash(original.payload.expose());
    let edit = || {
        store.set_identity_audited(
            id,
            RecordIdentity {
                account_id: Some("fixture-account".into()),
                ..Default::default()
            },
            AuditCtx::admin(AuditOp::SetIdentity),
        )
    };
    store.create(id, &original).unwrap();
    let saved = saved_bytes(&store, id);
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    replace_bytes(&store, id, &[0]);
    assert!(matches!(
        refusal(&store, || store.overwrite_cas(id, &next, &hash)),
        StoreOpError::NeedsReauth
    ));
    replace_bytes(&store, id, &saved);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(matches!(
        refusal(&store, edit),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store
        .overwrite_unconditional_audited(id, &next, AuditCtx::admin(AuditOp::Login))
        .unwrap();
    edit().unwrap();
    let hash = payload_hash(next.payload.expose());
    assert!(matches!(
        refusal(&store, || store.overwrite_cas(id, &original, &hash)),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store.overwrite_cas(id, &next, &hash).unwrap();
}

#[test]
fn replacement_write_fails_closed_on_first_ledger_or_fence_read_after_reopen() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

    for blocked_table in [
        "replacement_ledger",
        "replacement_sign_in_fence",
        "replacement_token_fence",
    ] {
        let (_root, desc) = tmp_descriptor();
        let store = open_store(&desc, SEED);
        assert_eq!(apply(&store, A, 10, Replaced), Applied);
        drop(store);
        let store = open_store(&desc, SEED);
        let record = login("stub", "fresh", "fresh-refresh");
        let before = write_state(&store);
        let writes = store.subscribe_writes();
        store
            .with_raw_writer_mut(|conn| {
                conn.authorizer(Some(move |ctx: AuthContext<'_>| match ctx.action {
                    AuthAction::Read { table_name, .. } if table_name == blocked_table => {
                        Authorization::Deny
                    }
                    _ => Authorization::Allow,
                }))
            })
            .unwrap();
        assert!(matches!(
            store.create("oauth:empty", &record),
            Err(StoreOpError::Store(_))
        ));
        assert!(!writes.has_changed().unwrap());
        store
            .create(
                "apikey:during-fault",
                &static_record(CredentialKind::ApiKey),
            )
            .unwrap();
        store
            .remove_audited("apikey:during-fault", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        store.clear_writer_authorizer().unwrap();
        assert_eq!(&write_state(&store)[..6], &before[..6]);
        assert_eq!(store.read_audit(None).unwrap().len(), before[6].len() + 2);
        assert!(matches!(
            refusal(&store, || store.create("oauth:empty", &record)),
            StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Held)
        ));
        assert_eq!(apply(&store, A, 10, Kept), Applied);
        store.create("oauth:empty", &record).unwrap();
    }
}

#[tokio::test]
async fn replacement_write_refuses_cross_id_import_and_paste_after_keep() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let old = login("stub", "old-access", "old-refresh");
    let same_refresh = login("stub", "different-access", "old-refresh");
    let fresh = login("stub", "new-access", "new-refresh");
    let import = AuditCtx::admin(AuditOp::Import);
    store.create("oauth:original", &old).unwrap();
    let original = store.credential_incarnation("oauth:original").unwrap();
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(matches!(
        refusal(&store, || store.create_audited(
            "oauth:alias",
            &same_refresh,
            import
        )),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store
        .remove_audited("oauth:original", AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert!(matches!(
        refusal(&store, || store.create_audited(
            "oauth:original",
            &old,
            import
        )),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store
        .create_audited("oauth:original", &fresh, import)
        .unwrap();
    assert_ne!(
        store.credential_incarnation("oauth:original").unwrap(),
        original
    );
    store
        .create(
            "oauth:unrelated",
            &login("stub", "unrelated-access", "unrelated-refresh"),
        )
        .unwrap();
    open_fixture_intent(&store, "oauth:unrelated", "unrelated-refresh");
    open_fixture_intent(&store, "oauth:original", "new-refresh");
    assert!(matches!(
        refusal(&store, || store.overwrite_unconditional_audited(
            "oauth:original",
            &same_refresh,
            AuditCtx::admin(AuditOp::Put)
        )),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    assert_eq!(
        store.get("oauth:original").unwrap().payload.expose(),
        b"new-access"
    );
    store.clear_intent("oauth:original").unwrap();
    let (eng, calls) = engine(store, StubAdapter::new("stub"));
    assert_eq!(
        eng.get("oauth:original", None, true)
            .await
            .unwrap()
            .payload
            .expose(),
        b"refreshed-access"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn replacement_write_refuses_reactivation_and_profile_update_by_identity_alone() {
    const ID: &str = "oauth:anthropic";
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let old = login("anthropic", "old-access", "");
    store.create(ID, &old).unwrap();
    let probe = store.long_lived_plan_probe(ID).unwrap().unwrap();
    let sealed_old = saved_bytes(&store, ID);
    // The test stands in for another computer renewing the login without renaming it.
    let mut same_identity = login("anthropic", "new-access", "");
    same_identity.record_version = 1;
    replace_bytes(&store, ID, &store.seal_record(ID, &same_identity).unwrap());
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    let before = fence_rows(&store);
    assert!(before.iter().all(|(_, fp)| fp.as_deref()
        != login_fingerprint(&store.audit_key, &old)
            .as_ref()
            .map(|fp| fp.as_slice())));
    replace_bytes(&store, ID, &sealed_old);
    assert!(matches!(
        refusal(&store, || store
            .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET state = 'active' WHERE credential_id = ?1",
                [ID],
            )
        })
        .unwrap();
    let plan = crate::plan_detection::DetectedPlan {
        tier: Some("pro".into()),
        raw: None,
        observed_at_ms: now_ms(),
    };
    assert!(matches!(
        refusal(&store, || store.commit_long_lived_plan(probe, plan)),
        StoreOpError::NeedsReauth
    ));
    assert!(matches!(store.get(ID), Err(StoreOpError::NeedsReauth)));
    store
        .overwrite_unconditional_audited(
            ID,
            &login("anthropic", "fresh-login", ""),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    assert_eq!(store.get(ID).unwrap().payload.expose(), b"fresh-login");
}

#[tokio::test]
async fn replacement_write_workspace_cannot_take_a_parked_refresh_token() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let id = crate::google_workspace::DEFAULT_ID;
    let ctx = AuditCtx::admin(AuditOp::Login);
    let workspace = |access: &str, refresh: &str| {
        let mut record = login(crate::google_workspace::PROVIDER, access, refresh);
        let oauth = record.oauth.as_mut().unwrap();
        oauth.client_secret = Some("fixture-secret".to_owned().into());
        oauth.scopes = vec!["openid".into(), "email".into()];
        record.with_identity(RecordIdentity {
            account_id: Some("fixture-subject".into()),
            ..Default::default()
        })
    };
    let missing = workspace("updated", "");
    assert!(matches!(
        refusal(&store, || store.create_audited(id, &missing, ctx)),
        StoreOpError::OwnClientRefreshTokenMissing
    ));
    store
        .create_audited(id, &workspace("original", "old-refresh"), ctx)
        .unwrap();
    store
        .overwrite_unconditional_audited(id, &missing, ctx)
        .unwrap();
    assert_eq!(
        store.get(id).unwrap().oauth.unwrap().refresh_token.expose(),
        "old-refresh"
    );
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(matches!(
        refusal(&store, || store
            .overwrite_unconditional_audited(id, &missing, ctx)),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    store
        .overwrite_unconditional_audited(id, &workspace("fresh", "new-refresh"), ctx)
        .unwrap();
    let (eng, calls) = engine(store, StubAdapter::new(crate::google_workspace::PROVIDER));
    assert_eq!(
        eng.get(id, None, true).await.unwrap().payload.expose(),
        b"refreshed-access"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn replacement_write_recovers_fingerprint_before_removal_or_replacement() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let record = login("stub", "access", "previously-unreadable-refresh");
    for id in ["oauth:to-remove", "oauth:to-replace"] {
        store.create(id, &record).unwrap();
    }
    let originals = [
        saved_bytes(&store, "oauth:to-remove"),
        saved_bytes(&store, "oauth:to-replace"),
    ];
    for id in ["oauth:to-remove", "oauth:to-replace"] {
        replace_bytes(&store, id, &[0]);
    }
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    assert_eq!(apply(&store, A, 10, Kept), Applied);
    assert!(fence_rows(&store).iter().all(|(_, fp)| fp.is_none()));
    replace_bytes(&store, "oauth:to-remove", &originals[0]);
    assert!(matches!(
        refusal(&store, || store.create_audited(
            "oauth:alias",
            &record,
            AuditCtx::admin(AuditOp::Import)
        )),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    assert!(fence_rows(&store).iter().all(|(_, fp)| fp.is_none()));
    store
        .remove_audited("oauth:to-remove", AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    assert_eq!(
        fence_rows(&store)
            .iter()
            .filter(|(_, fp)| fp.is_some())
            .count(),
        1
    );
    assert!(matches!(
        refusal(&store, || store.create_audited(
            "oauth:alias",
            &record,
            AuditCtx::admin(AuditOp::Import)
        )),
        StoreOpError::ReplacementLoginBlocked(ReplacementLoginBlock::Fenced)
    ));
    replace_bytes(&store, "oauth:to-replace", &originals[1]);
    store
        .overwrite_unconditional_audited(
            "oauth:to-replace",
            &login("stub", "new-access", "new-refresh"),
            AuditCtx::admin(AuditOp::Login),
        )
        .unwrap();
    assert_eq!(
        fence_rows(&store)
            .iter()
            .filter(|(_, fp)| fp.is_some())
            .count(),
        2
    );
}

#[test]
fn replacement_write_keeps_kind_mismatch_and_allows_static_and_app_repairs() {
    let (_root, desc) = tmp_descriptor();
    let store = open_store(&desc, SEED);
    let key = static_record(CredentialKind::Opaque);
    let app = login(APP_ADAPTER, "app-access", "app-fixture-key");
    for id in ["readable", "unreadable"] {
        store.create(id, &login("stub", id, "old-refresh")).unwrap();
    }
    store.create("github_app:fixture", &app).unwrap();
    let app_blob = saved_bytes(&store, "github_app:fixture");
    for id in ["unreadable", "github_app:fixture"] {
        replace_bytes(&store, id, &[0]);
    }
    assert_eq!(apply(&store, A, 10, Replaced), Applied);
    let put = AuditCtx::admin(AuditOp::Put);
    assert!(matches!(
        refusal(&store, || store
            .overwrite_unconditional_audited("readable", &key, put)),
        StoreOpError::KindMismatch {
            stored_kind: CredentialKind::Oauth,
            ..
        }
    ));
    store
        .remove_audited("readable", AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    store.create("readable", &key).unwrap();
    store
        .overwrite_unconditional_audited("unreadable", &key, put)
        .unwrap();
    store.invalidate("unreadable").unwrap();
    assert!(store
        .reactivate_audited("unreadable", AuditCtx::admin(AuditOp::Reactivate))
        .unwrap());
    replace_bytes(&store, "github_app:fixture", &app_blob);
    store.invalidate("github_app:fixture").unwrap();
    assert!(store
        .reactivate_audited("github_app:fixture", AuditCtx::admin(AuditOp::Reactivate))
        .unwrap());
    assert_eq!(
        store
            .get("github_app:fixture")
            .unwrap()
            .refresh_adapter
            .as_deref(),
        Some(APP_ADAPTER)
    );
    for id in ["readable", "unreadable"] {
        assert_eq!(store.get(id).unwrap().payload.expose(), b"fixture-key");
    }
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
    assert_eq!(store.retry_replacement().unwrap(), Applied);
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
