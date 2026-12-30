use super::*;
use crate::test_support::open_ready_sqlite;
use crate::test_support::TestTempDir;
use crate::{catalog::PROVIDER_CATALOG, store::TokenKeyWriteMode};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use p256::{
    ecdsa::SigningKey,
    pkcs8::{EncodePrivateKey, LineEnding},
};
use serde_json::json;

const ID: &str = "tokenkey:appstoreconnect";
const LABEL: &str = "tokenkey:appstoreconnect:other";
const NOW: i64 = 20_000_000;

fn store_at(path: &std::path::Path) -> EncryptedStore {
    let db = open_ready_sqlite(&StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&db).unwrap();
    EncryptedStore::open(db, MasterKey::from_bytes([32; 32])).unwrap()
}

fn insert(store: &EncryptedStore, id: &str, replace: bool) -> String {
    let key = SigningKey::from_slice(&[42; 32]).unwrap();
    let pem = key.to_pkcs8_pem(LineEnding::LF).unwrap();
    let fields = json!({
        "issuer_id": "00000000-0000-0000-0000-000000000001",
        "key_id": "FIXTURE001",
        "private_key": pem.as_str(),
    });
    store
        .store_token_key_audited(
            id,
            serde_json::to_vec(&fields).unwrap(),
            &[],
            &[],
            if replace {
                TokenKeyWriteMode::Replace
            } else {
                TokenKeyWriteMode::Create { media: None }
            },
            "fixture",
            crate::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap()
        .0
}

fn request<'a>(id: &'a str, incarnation: &'a str) -> TokenKeyReadRequest<'a> {
    TokenKeyReadRequest {
        id,
        incarnation,
        scope: None,
        force_refresh: false,
        settings_only: false,
        min_ttl_ms: None,
        actor: "starter",
    }
}

async fn get(
    store: &EncryptedStore,
    req: TokenKeyReadRequest<'_>,
    now: i64,
) -> Result<TokenKeyReply, TokenKeyReadError> {
    Ok(store
        .read_token_key(PROVIDER_CATALOG, req, || now)
        .await?
        .expect("token-key reply"))
}

fn report(store: &EncryptedStore, incarnation: &str, version: u64, status: u16) {
    assert!(store
        .report_token_key_auth_failure(
            ID,
            incarnation,
            version,
            AuthObservation {
                kind: AuthEventKind::ConsumerReportStale.as_str(),
                provider_status: Some(status),
                detail: None,
                reporter_source: None,
                principal: None,
            },
        )
        .unwrap());
}

/// The diagnostic rows of the key, oldest first: provider status, applied, count.
fn reports(store: &EncryptedStore) -> Vec<(Option<u16>, bool, u64)> {
    let mut rows: Vec<_> = store
        .recent_auth_events(100)
        .unwrap()
        .into_iter()
        .filter(|row| row.credential_id == ID)
        .map(|row| (row.provider_status, row.applied, row.repeat_count))
        .collect();
    rows.reverse();
    rows
}

fn mints(store: &EncryptedStore) -> Vec<AuditEntry> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|row| row.op == "token_key_mint")
        .collect()
}

#[tokio::test]
async fn token_key_reuse_and_ttl_boundaries() {
    let root = TestTempDir::new("token-key-ttl");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    let restricted = TokenKeyReadRequest {
        settings_only: true,
        ..request(ID, &incarnation)
    };
    assert!(matches!(
        get(&store, restricted, NOW).await,
        Err(TokenKeyReadError::NotFound)
    ));
    assert!(mints(&store).is_empty());
    let minted = get(&store, request(ID, &incarnation), NOW).await.unwrap();
    assert_eq!(minted.expires_at_ms, NOW + 1_140_000);
    let at = minted.expires_at_ms - 300_001;
    let kept = get(&store, request(ID, &incarnation), at).await.unwrap();
    assert!(kept.token.as_slice() == minted.token.as_slice());
    assert_eq!(kept.expires_at_ms, minted.expires_at_ms);
    assert_eq!(mints(&store).len(), 1);
    let refreshed = get(&store, request(ID, &incarnation), at + 1)
        .await
        .unwrap();
    assert!(refreshed.token.as_slice() != minted.token.as_slice());
    assert_eq!(refreshed.record_version, minted.record_version);

    let at = refreshed.expires_at_ms - 1_080_000;
    let mut equal = request(ID, &incarnation);
    equal.min_ttl_ms = Some(1_080_000);
    let refreshed_again = get(&store, equal, at).await.unwrap();
    assert!(refreshed_again.token.as_slice() != refreshed.token.as_slice());
    assert_eq!(mints(&store).len(), 3);
    let mut too_high = request(ID, &incarnation);
    too_high.min_ttl_ms = Some(1_080_001);
    assert!(matches!(
        get(&store, too_high, at + 1000).await,
        Err(TokenKeyReadError::TtlUnsatisfiable)
    ));
    assert_eq!(mints(&store).len(), 3);
}

#[tokio::test]
async fn token_key_stored_token_survives_restart_but_refuses_a_moved_or_edited_row() {
    let root = TestTempDir::new("token-key-persistence");
    let path = root.join("store.db");
    let store = store_at(&path);
    let incarnation = insert(&store, ID, false);
    let other = insert(&store, LABEL, false);
    let first = get(&store, request(ID, &incarnation), NOW).await.unwrap();
    store
        .with_raw_conn(|conn| conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)"))
        .unwrap();
    drop(store);
    let restored_path = root.join("restored.db");
    std::fs::copy(&path, &restored_path).unwrap();
    let restored = store_at(&restored_path);
    let copied = get(&restored, request(ID, &incarnation), NOW + 1000)
        .await
        .unwrap();
    assert!(copied.token.as_slice() == first.token.as_slice());
    assert_eq!(mints(&restored).len(), 1);
    drop(restored);
    let mut reopened = store_at(&path);
    let kept = get(&reopened, request(ID, &incarnation), NOW + 1000)
        .await
        .unwrap();
    assert!(kept.token.as_slice() == first.token.as_slice());
    assert_eq!(mints(&reopened).len(), 1);

    reopened.with_raw_conn(|conn| conn.execute(
        "INSERT INTO stored_tokens SELECT ?1, ?2, exp_ms, sealed_token FROM stored_tokens WHERE credential_id = ?3",
        rusqlite::params![LABEL, other, ID],
    )).unwrap();
    let moved = get(&reopened, request(LABEL, &other), NOW + 1000)
        .await
        .unwrap();
    assert!(moved.token.as_slice() != kept.token.as_slice());
    assert_eq!(mints(&reopened).len(), 2);

    reopened
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE stored_tokens SET exp_ms = exp_ms + 1 WHERE credential_id = ?1",
                [ID],
            )
        })
        .unwrap();
    let edited = get(&reopened, request(ID, &incarnation), NOW + 2000)
        .await
        .unwrap();
    assert!(edited.token.as_slice() != kept.token.as_slice());
    assert_eq!(mints(&reopened).len(), 3);
    assert_eq!(reopened.meta(ID).unwrap().state, RecordState::Active);

    reopened
        .rotate_master_key_with_report(MasterKey::from_bytes([33; 32]))
        .unwrap();
    assert!(reopened
        .read_stored_token(ID, &incarnation)
        .unwrap()
        .is_none());
    get(&reopened, request(ID, &incarnation), NOW + 3000)
        .await
        .unwrap();
    assert_eq!(mints(&reopened).len(), 4);
}

fn reject_mint_audit(store: &EncryptedStore) {
    store
        .with_raw_conn(|conn| {
            conn.execute_batch(
        "CREATE TRIGGER reject_test_mint BEFORE INSERT ON audit_log WHEN NEW.op = 'token_key_mint' \
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
    )
        })
        .unwrap();
}

#[tokio::test]
async fn token_key_failed_audit_keeps_no_token_and_leaves_the_key_active() {
    let root = TestTempDir::new("token-key-audit-fault");
    let path = root.join("store.db");
    let store = store_at(&path);
    let incarnation = insert(&store, ID, false);
    report(&store, &incarnation, 1, 401);
    reject_mint_audit(&store);
    assert!(matches!(
        get(&store, request(ID, &incarnation), NOW + 1000).await,
        Err(TokenKeyReadError::Failed)
    ));
    report(&store, &incarnation, 1, 401);
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
    assert!(mints(&store).is_empty());
    drop(store);

    let reopened = store_at(&path);
    assert!(reopened
        .read_stored_token(ID, &incarnation)
        .unwrap()
        .is_none());
    reopened
        .with_raw_conn(|conn| conn.execute_batch("DROP TRIGGER reject_test_mint"))
        .unwrap();
    get(&reopened, request(ID, &incarnation), NOW + 3000)
        .await
        .unwrap();
    assert_eq!(mints(&reopened).len(), 1);
}

#[tokio::test]
async fn token_key_rate_accepts_60_mints_and_reopens_at_60000_ms() {
    let root = TestTempDir::new("token-key-rate");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    for i in 0..60 {
        // Mix unscoped, force refresh and narrowed mints in the same rate bucket.
        let scope = [format!("GET /apps/{i}")];
        let mut read = request(ID, &incarnation);
        if i < 2 {
            read.force_refresh = i == 1
        } else {
            read.scope = Some(&scope)
        }
        get(&store, read, NOW + i).await.unwrap();
    }
    let mut forced = request(ID, &incarnation);
    forced.force_refresh = true;
    assert!(matches!(
        get(&store, forced, NOW + 59_999).await,
        Err(TokenKeyReadError::RateLimited)
    ));
    assert_eq!(mints(&store).len(), 60);
    let mut forced = request(ID, &incarnation);
    forced.force_refresh = true;
    get(&store, forced, NOW + 60_000).await.unwrap();
    assert_eq!(mints(&store).len(), 61);
    // The clock was ahead during those mints and has been set back.
    let mut forced = request(ID, &incarnation);
    forced.force_refresh = true;
    get(&store, forced, NOW - 1).await.unwrap();
}

#[test]
fn token_key_narrowed_lru_evicts_at_65_and_1025() {
    fn key(id: usize, scope: usize) -> Key {
        Key {
            id: id.to_string(),
            incarnation: "one".into(),
            scope: Some(vec![format!("GET /{scope}")]),
        }
    }
    let token = Token {
        jwt: Arc::new(Zeroizing::new(Vec::new())),
        expires_at_ms: NOW + 900_000,
    };
    let mut runtime = TokenRuntime::default();
    for i in 0..64 {
        runtime.keep(key(0, i), token.clone());
    }
    assert_eq!(runtime.narrowed.len(), 64);
    assert!(runtime.lookup(&key(0, 0), NOW, None).is_some());
    runtime.keep(key(0, 64), token.clone());
    assert_eq!(runtime.narrowed.len(), 64);
    assert!(runtime.lookup(&key(0, 1), NOW, None).is_none());
    assert!(runtime.lookup(&key(0, 0), NOW, None).is_some());
    for id in 1..=960 {
        runtime.keep(key(id, 0), token.clone());
    }
    assert_eq!(runtime.narrowed.len(), 1024);
    assert!(runtime.lookup(&key(0, 2), NOW, None).is_some());
    runtime.keep(key(961, 0), token);
    assert_eq!(runtime.narrowed.len(), 1024);
    assert!(runtime.lookup(&key(0, 3), NOW, None).is_none());
    assert!(runtime.lookup(&key(0, 2), NOW, None).is_some());
}

#[tokio::test]
async fn token_key_401_drops_kept_tokens_and_only_leaves_a_diagnostic_row() {
    let root = TestTempDir::new("token-key-refusal");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    let scope = ["GET /private".into()];
    let narrow = || TokenKeyReadRequest {
        scope: Some(&scope),
        ..request(ID, &incarnation)
    };
    let first = get(&store, request(ID, &incarnation), NOW).await.unwrap();
    report(&store, &incarnation, 1, 403);
    report(&store, &incarnation, 2, 401);
    let hit = get(&store, request(ID, &incarnation), NOW + 1000)
        .await
        .unwrap();
    assert!(first.token.as_slice() == hit.token.as_slice());
    get(&store, narrow(), NOW + 1000).await.unwrap();

    let chain = store.read_audit(None).unwrap().len();
    report(&store, &incarnation, 1, 401);
    assert!(store.read_stored_token(ID, &incarnation).unwrap().is_none());
    assert!(store.token_runtime().narrowed.is_empty());
    report(&store, &incarnation, 1, 401);
    assert_eq!(store.read_audit(None).unwrap().len(), chain);
    assert_eq!(
        reports(&store),
        [
            (Some(403), false, 1),
            (Some(401), false, 1),
            (Some(401), true, 1),
            (Some(401), false, 1),
        ]
    );
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
}

#[tokio::test]
async fn token_key_late_report_about_an_old_token_leaves_the_key_active() {
    let root = TestTempDir::new("token-key-late-report");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    let shared = get(&store, request(ID, &incarnation), NOW).await.unwrap();
    // Two programs hold the same token. The first one reports it and gets a new one.
    report(&store, &incarnation, shared.record_version, 401);
    get(&store, request(ID, &incarnation), NOW + 1000)
        .await
        .unwrap();
    report(&store, &incarnation, shared.record_version, 401);
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
    get(&store, request(ID, &incarnation), NOW + 2000)
        .await
        .unwrap();
}

#[tokio::test]
async fn token_key_refusals_far_apart_leave_the_key_active() {
    const DAY_MS: i64 = 86_400_000;
    let root = TestTempDir::new("token-key-distant-refusals");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    get(&store, request(ID, &incarnation), NOW).await.unwrap();
    report(&store, &incarnation, 1, 401);
    for day in 1..=60 {
        get(&store, request(ID, &incarnation), NOW + day * DAY_MS)
            .await
            .unwrap();
    }
    report(&store, &incarnation, 1, 401);
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
}

#[tokio::test]
async fn token_key_reactivates_from_every_state_while_its_fields_open() {
    let reactivate = |store: &EncryptedStore| {
        store
            .reactivate_audited(ID, AuditCtx::admin(AuditOp::Reactivate))
            .unwrap()
    };
    let root = TestTempDir::new("token-key-reactivate");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    let before = store.meta(ID).unwrap();
    let logout = |store: &EncryptedStore| {
        store
            .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
            .unwrap();
    };
    assert!(!reactivate(&store), "an active key has nothing to change");
    for state in [
        RecordState::NeedsReauth,
        RecordState::Retired,
        RecordState::Corrupt,
    ] {
        match state {
            RecordState::NeedsReauth => store.invalidate(ID).unwrap(),
            RecordState::Retired => logout(&store),
            _ => store.quarantine(ID).unwrap(),
        }
        assert_eq!(store.meta(ID).unwrap().state, state);
        assert!(reactivate(&store), "{state:?}");
        let after = store.meta(ID).unwrap();
        assert_eq!(after.state, RecordState::Active);
        assert_eq!(after.record_version, before.record_version);
        assert_eq!(after.incarnation, before.incarnation);
        get(&store, request(ID, &incarnation), NOW).await.unwrap();
    }

    // Fields that don't open keep the key out of service, whatever the state says.
    store
        .with_raw_conn(|conn| {
            conn.execute(
                "UPDATE credentials SET envelope = x'00' WHERE credential_id = ?1",
                [ID],
            )
        })
        .unwrap();
    for state in ["needs_reauth", "retired", "corrupt"] {
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "UPDATE credentials SET state = ?2 WHERE credential_id = ?1",
                    [ID, state],
                )
            })
            .unwrap();
        assert!(!reactivate(&store), "{state}");
        assert_eq!(store.meta(ID).unwrap().state.as_str(), state);
    }
}

#[tokio::test]
async fn every_kind_that_logout_accepts_can_be_reactivated_and_read() {
    let root = TestTempDir::new("logout-reactivate-read");
    let store = store_at(&root.join("store.db"));
    let incarnation = insert(&store, ID, false);
    for (id, kind) in [
        ("apikey:example", CredentialKind::ApiKey),
        ("cookie:example", CredentialKind::Cookie),
        ("dsn:example", CredentialKind::Dsn),
        ("opaque:example", CredentialKind::Opaque),
    ] {
        let record = VaultRecord::new_static(kind, "fixture", b"value".to_vec(), None);
        store.create(id, &record).unwrap();
    }
    let login = VaultRecord::new_oauth(
        "fixture",
        "anthropic",
        crate::oauth::OAuthCredential {
            access_token: "access".to_string().into(),
            refresh_token: "refresh".to_string().into(),
            expires_at_ms: None,
            token_url: "https://api.anthropic.com/v1/oauth/token".into(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: Vec::new(),
        },
        b"token".to_vec(),
    );
    store.create("oauth:example", &login).unwrap();
    for id in [
        "apikey:example",
        "cookie:example",
        "dsn:example",
        "opaque:example",
        "oauth:example",
        ID,
    ] {
        let outcome = store
            .retire_and_revoke_all_audited(id, AuditCtx::admin(AuditOp::Invalidate))
            .unwrap();
        assert!(outcome.state_changed, "{id}");
        assert!(
            store
                .reactivate_audited(id, AuditCtx::admin(AuditOp::Reactivate))
                .unwrap(),
            "{id}"
        );
        if id == ID {
            get(&store, request(ID, &incarnation), NOW).await.unwrap();
        } else {
            store.get(id).unwrap();
        }
    }
}

#[tokio::test]
async fn token_key_cache_drops_a_replaced_deleted_or_inactive_lifetime() {
    for operation in ["replace", "delete", "retire", "quarantine", "invalidate"] {
        let root = TestTempDir::new(format!("token-key-drop-{operation}"));
        let store = store_at(&root.join("store.db"));
        let incarnation = insert(&store, ID, false);
        let scope = ["GET /private".into()];
        let narrow = || TokenKeyReadRequest {
            scope: Some(&scope),
            ..request(ID, &incarnation)
        };
        get(&store, narrow(), NOW).await.unwrap();
        get(&store, request(ID, &incarnation), NOW).await.unwrap();
        assert_eq!(store.token_runtime().narrowed.len(), 1);
        let expected = match operation {
            "replace" => {
                insert(&store, ID, true);
                TokenKeyReadError::NotFound
            }
            "delete" => {
                store
                    .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
                    .unwrap();
                TokenKeyReadError::NotFound
            }
            "retire" => {
                store
                    .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                    .unwrap();
                TokenKeyReadError::NeedsReauth
            }
            "quarantine" => {
                store.quarantine(ID).unwrap();
                TokenKeyReadError::Corrupt
            }
            _ => {
                store.invalidate(ID).unwrap();
                TokenKeyReadError::NeedsReauth
            }
        };
        assert!(store.token_runtime().narrowed.is_empty(), "{operation}");
        assert!(store.read_stored_token(ID, &incarnation).unwrap().is_none());
        assert_eq!(
            get(&store, narrow(), NOW + 1000).await.err(),
            Some(expected),
            "{operation}"
        );
        assert_eq!(mints(&store).len(), 2);
    }
}

#[tokio::test]
async fn token_key_single_flight_and_reports_order_on_commit() {
    use std::{
        future::{poll_fn, Future as _},
        task::Poll,
        time::Duration,
    };
    let root = TestTempDir::new("token-key-flight");
    let store = Arc::new(store_at(&root.join("store.db")));
    let incarnation = insert(&store, ID, false);
    let (arrived, wait_for_start) = tokio::sync::oneshot::channel();
    let (resume, wait_for_resume) = std::sync::mpsc::channel();
    store.token_runtime().before_commit = Some(Box::new(move || {
        arrived.send(()).unwrap();
        wait_for_resume
            .recv_timeout(Duration::from_secs(5))
            .expect("resume mint");
    }));
    // The JWT's scope includes the request query; the audit row's credential_id omits it.
    let scope = ["GET /apps?fixture=query".into()];
    let leader = {
        let scope = scope.clone();
        let incarnation = incarnation.clone();
        let store = store.clone();
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            runtime.block_on(get(
                &store,
                TokenKeyReadRequest {
                    scope: Some(&scope),
                    ..request(ID, &incarnation)
                },
                NOW,
            ))
        })
    };
    tokio::time::timeout(Duration::from_secs(5), wait_for_start)
        .await
        .unwrap()
        .unwrap();
    let mut follower = std::pin::pin!(get(
        &store,
        TokenKeyReadRequest {
            scope: Some(&scope),
            actor: "follower",
            ..request(ID, &incarnation)
        },
        NOW
    ));
    poll_fn(|cx| {
        assert!(follower.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    // A report waits for no signer, and a different scope doesn't either.
    report(&store, &incarnation, 1, 401);
    assert!(mints(&store).is_empty());
    let other_scope = ["GET /other".into()];
    let other = tokio::time::timeout(
        Duration::from_secs(5),
        get(
            &store,
            TokenKeyReadRequest {
                scope: Some(&other_scope),
                actor: "other",
                ..request(ID, &incarnation)
            },
            NOW,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    resume.send(()).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), leader)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let shared = tokio::time::timeout(Duration::from_secs(5), follower)
        .await
        .unwrap()
        .unwrap();
    assert!(first.token.as_slice() == shared.token.as_slice());
    assert!(first.token.as_slice() != other.token.as_slice());
    let rows = mints(&store);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].actor, "other");
    assert_eq!(rows[1].actor, "starter");
    assert_eq!(
        rows[1].credential_id.as_deref(),
        Some("tokenkey:appstoreconnect|scope:[\"GET /apps\"]")
    );
    let claims = URL_SAFE_NO_PAD
        .decode(first.token.split(|&byte| byte == b'.').nth(1).unwrap())
        .unwrap();
    let expected_hash = hex32(&audit::payload_fingerprint(&store.audit_key, &claims));
    assert_eq!(
        rows[1].payload_hash.as_deref(),
        Some(expected_hash.as_str())
    );
    report(&store, &incarnation, 1, 401);
    assert_eq!(store.meta(ID).unwrap().state, RecordState::Active);
    assert!(store.token_runtime().narrowed.is_empty());
}
