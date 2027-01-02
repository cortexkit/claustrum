use super::*;
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    record::{CredentialKind, VaultRecord},
    refresh_adapters::{HttpResponse, RefreshError},
    store::{EncryptedStore, SelectorKind},
    test_support::TestTempDir,
};
use std::sync::Mutex as StdMutex;

#[path = "account_token_confirmed_tests.rs"]
mod backup;

const AUD: &str = "cortexkit-runners";
const ACCOUNT: &str = "01K00000000000000000000080";
const KEY: &str = "01MCC5RM006NDK01XD1WTB7Z1P";
const VAULT_KEY: &str = "signing:ck-account-machine:1";
fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/account-machine/vectors.json"
    ))
    .unwrap()
}
fn observation(name: &str, part: &str) -> Value {
    let v = vectors();
    let row = v["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap();
    serde_json::from_str(row[part]["body"].as_str().unwrap()).unwrap()
}
fn challenge() -> Value {
    observation("worker:cortexkit-runners:challenge", "reply")
}
fn success() -> Value {
    observation("worker:cortexkit-runners:accepted", "reply")
}
fn reply(status: u16, body: Value) -> Result<HttpResponse, RefreshError> {
    Ok(HttpResponse {
        status,
        body: serde_json::to_vec(&body).unwrap(),
    })
}
fn account_deletion_samples() -> Value {
    serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/account-deletion-v1/account.json"
    ))
    .unwrap()
}
// A recorded account-deletion reply, fed to the decoder byte for byte.
fn recorded_refusal(name: &str) -> Result<HttpResponse, RefreshError> {
    let case = account_deletion_samples()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
        .clone();
    Ok(HttpResponse {
        status: u16::try_from(case["reply"]["status"].as_u64().unwrap()).unwrap(),
        body: case["reply"]["body"].as_str().unwrap().as_bytes().to_vec(),
    })
}
fn exchange() -> Vec<Result<HttpResponse, RefreshError>> {
    vec![reply(200, challenge()), reply(200, success())]
}

// The same queued-response boundary used by refresh-adapter tests, with a yield
// so simultaneous requests overlap even on a single-threaded test runtime.
type HeldChallenge = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

struct Server {
    replies: StdMutex<std::collections::VecDeque<Result<HttpResponse, RefreshError>>>,
    requests: StdMutex<Vec<(String, Value)>>,
    held_challenge: StdMutex<Option<HeldChallenge>>,
}
impl Server {
    fn new(replies: Vec<Result<HttpResponse, RefreshError>>) -> Arc<Self> {
        Arc::new(Self {
            replies: StdMutex::new(replies.into()),
            requests: StdMutex::new(Vec::new()),
            held_challenge: StdMutex::new(None),
        })
    }
    fn requests(&self) -> Vec<(String, Value)> {
        self.requests.lock().unwrap().clone()
    }
}
#[async_trait::async_trait]
impl HttpTransport for Server {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        body: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        assert!(headers.is_empty(), "exchange sends no bearer");
        assert_eq!(content_type, "application/json");
        self.requests
            .lock()
            .unwrap()
            .push((url.into(), serde_json::from_slice(&body).unwrap()));
        let held = { self.held_challenge.lock().unwrap().take() };
        if let Some((started, release)) = held {
            started.send(()).unwrap();
            release.await.unwrap();
        }
        tokio::task::yield_now().await;
        self.replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(RefreshError::Transport("stand-in exhausted".into())))
    }
    async fn get(&self, _: &str, _: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        panic!("exchange is POST only")
    }
}
fn principal() -> Principal {
    Principal::Reserved {
        module_id: "ck-motor".into(),
    }
}
fn params() -> AccountTokenParams {
    AccountTokenParams {
        audience: AUD.into(),
        enrollment_token: None,
        asked_over: None,
        min_ttl_ms: None,
    }
}
struct Rig {
    surface: Arc<ReadSurface>,
    admin: Arc<crate::admin_surface::AdminSurface>,
    store: Arc<EncryptedStore>,
    root: TestTempDir,
    http: Arc<Server>,
    db: std::path::PathBuf,
}
impl Rig {
    fn new(replies: Vec<Result<HttpResponse, RefreshError>>) -> Self {
        let (old, admin, store, db, root) = crate::tests::scoped_rig_with_db(171);
        let http = Server::new(replies);
        let mut surface = ReadSurface::new(
            Arc::clone(&old.engine),
            crate::limiter::FetchLimiter::new(crate::limiter::Caps::default()),
        );
        surface.account_tokens.machine_path = Some(root.join("machine.json"));
        surface.account_tokens.transport = Some(http.clone());
        surface.account_tokens.clock = Some(1_800_000_000_000);
        let seed = unhex(vectors()["machine_private_seed_hex"].as_str().unwrap());
        let public = unhex(vectors()["machine_public_key_hex"].as_str().unwrap());
        // RFC 8410 PKCS#8 v1 for the corpus's public RFC 8032 seed.
        let mut der = unhex("302e020100300506032b657004220420");
        der.extend_from_slice(&seed);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        );
        assert_eq!(
            credentials_core::signing::public_key_ed25519(&pem)
                .unwrap()
                .public_key_hex,
            hex(&public)
        );
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "public-vector",
            pem.into_bytes(),
            None,
        );
        record.audit_each_signature = true;
        store.create(VAULT_KEY, &record).unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "ck-motor",
                SelectorKind::Audience,
                AUD,
                GrantOperation::AccountToken,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        let rig = Self {
            surface: Arc::new(surface),
            admin,
            store,
            root,
            http,
            db,
        };
        rig.write_machine(json!({"account":ACCOUNT,"key_id":KEY,"public_key_hex":vectors()["machine_public_key_hex"],"label":"Test Mac","vault_key_id":VAULT_KEY,"enrollment_jti":null}));
        rig
    }
    fn write_machine(&self, value: Value) {
        let path = self.root.join("machine.json");
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    async fn call(&self) -> Mint {
        self.surface
            .account_token(
                &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal())).cloned()),
                &params(),
            )
            .await
    }
}

#[test]
fn recovery_lock_sync_uses_paired_computers_halves_and_completeness() {
    use crate::{
        federation::hub_recovery_key::FleetRecovery, recovery_lock_route::tests::sync_for_test,
    };
    use credentials_core::recovery::{
        lock_entry::{LockEntry, LockPublicHalves},
        RecoveryKey,
    };

    let rig = Rig::new(vec![]);
    let key = RecoveryKey::new([41; 32]);
    let entry = LockEntry::build(ACCOUNT, &key, None, None).unwrap();
    let verified = entry.validate(ACCOUNT).unwrap();
    let id = verified.recovery_key_id();
    let other_digest = LockPublicHalves::derive(&RecoveryKey::new([42; 32]))
        .unwrap()
        .halves_sha256();
    let sync = |digest| {
        FleetRecovery::with_lock_peer_for_test(id, digest, |fleet| {
            sync_for_test(&rig.surface, &rig.root, fleet, &entry)
        })
    };
    for (digest, state) in [
        (None, "waiting"),
        (Some(other_digest.as_str()), "needs_person"),
    ] {
        assert_eq!(sync(digest), json!({"state": state, "opens_with": []}));
        assert!(rig
            .store
            .read_recovery_lock()
            .unwrap()
            .and_then(|row| row.accepted)
            .is_none());
    }
    let digest = verified.halves().halves_sha256();
    assert_eq!(
        sync(Some(&digest)),
        json!({"state": "covered", "opens_with": [id]})
    );
}

#[test]
fn a_waiting_recovery_lock_cannot_be_confirmed_once_a_paired_computer_contradicts_it() {
    use crate::{
        federation::hub_recovery_key::FleetRecovery,
        recovery_lock_route::tests::{confirmable_for_test, sync_for_test},
    };
    use credentials_core::recovery::{
        lock_entry::{LockEntry, LockPublicHalves},
        RecoveryKey,
    };

    let rig = Rig::new(vec![]);
    let [accepted, waiting] = [43, 44]
        .map(|seed| LockEntry::build(ACCOUNT, &RecoveryKey::new([seed; 32]), None, None).unwrap());
    let [first, second] = [&accepted, &waiting].map(|entry| entry.validate(ACCOUNT).unwrap());
    let digest = first.halves().halves_sha256();
    FleetRecovery::with_lock_peer_for_test(first.recovery_key_id(), Some(&digest), |fleet| {
        for (entry, state) in [(&accepted, "covered"), (&waiting, "needs_person")] {
            assert_eq!(
                sync_for_test(&rig.surface, &rig.root, fleet, entry)["state"],
                state
            );
        }
        assert!(confirmable_for_test(
            &rig.surface,
            &rig.root,
            fleet,
            &second
        ));
    });

    let other_digest = LockPublicHalves::derive(&RecoveryKey::new([45; 32]))
        .unwrap()
        .halves_sha256();
    FleetRecovery::with_lock_peer_for_test(
        second.recovery_key_id(),
        Some(&other_digest),
        |fleet| {
            assert!(!confirmable_for_test(
                &rig.surface,
                &rig.root,
                fleet,
                &second
            ))
        },
    );
}

const IDENTITY_MODULE: &str = "wernicke";
const IDENTITY_CHANNEL: u16 = 171;

impl Rig {
    fn identity_bind(&self, principal: Principal) {
        self.admin.record_bind(IDENTITY_CHANNEL, principal);
    }

    fn identity_grant(&self, operation: GrantOperation) {
        self.store
            .create_read_grant_audited(
                "reserved",
                IDENTITY_MODULE,
                SelectorKind::Audience,
                ACCOUNT_IDENTITY_AUDIENCE,
                operation,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    async fn identity_route(&self, method: &str, params: Value) -> String {
        crate::tests::scoped_route_reply_utf8(
            &self.surface,
            &self.admin,
            IDENTITY_CHANNEL,
            method,
            params,
        )
        .await
    }

    async fn identity_reply(&self) -> String {
        self.identity_route(crate::OP_ACCOUNT_IDENTITY, json!({}))
            .await
    }
}

fn identity_principal() -> Principal {
    Principal::Reserved {
        module_id: IDENTITY_MODULE.into(),
    }
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_checks_matching_account_audiences_and_does_not_release_cached_tokens()
{
    let rig = Rig::new(exchange());
    rig.identity_bind(identity_principal());
    rig.identity_grant(GrantOperation::AccountIdentity);
    let conn = rusqlite::Connection::open(&rig.db).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE read_grants SET provenance='card' WHERE selector_kind='audience'",
            []
        )
        .unwrap(),
        2
    );
    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    let binding = barrier.bind("box_account").unwrap();
    let pending =
        json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}});
    let read_identity =
        || async { serde_json::from_str::<Value>(&rig.identity_reply().await).unwrap() };
    let account_request = |audience: &str| {
        let params = json!({"audience":audience});
        async {
            let body = rig.identity_route(crate::OP_ACCOUNT_TOKEN, params).await;
            serde_json::from_str::<Value>(&body).unwrap()
        }
    };
    let token_bind = || rig.identity_bind(principal());
    let identity_bind = || rig.identity_bind(identity_principal());
    let audit = rig.store.audit_tip().unwrap();
    let events = rig.store.recent_auth_events(64).unwrap().len();
    assert_eq!(read_identity().await, pending);
    token_bind();
    assert_eq!(account_request(AUD).await, pending);
    assert_eq!(rig.store.recent_auth_events(64).unwrap().len(), events);
    let start = tokio::time::Instant::now();
    assert_eq!(
        account_request("cortexkit-hub").await,
        json!({"result":{"error":{"code":"not_found","class":"permanent"}}})
    );
    assert_eq!(tokio::time::Instant::now(), start);
    assert!(rig.http.requests().is_empty());
    assert_eq!(rig.store.audit_tip().unwrap(), audit);

    barrier.drained(&binding);
    let token = account_request(AUD).await;
    assert!(token["result"]["jwt"].is_string());
    identity_bind();
    let identity = json!({"result":{"account":ACCOUNT}});
    assert_eq!(read_identity().await, identity);
    barrier.bind("box_account_new").unwrap();
    token_bind();
    assert_eq!(account_request(AUD).await, pending);
    assert_eq!(rig.http.requests().len(), 2);

    conn.execute(
        "UPDATE read_grants SET provenance='operator' WHERE selector_kind='audience'",
        [],
    )
    .unwrap();
    let start = tokio::time::Instant::now();
    assert_eq!(account_request(AUD).await, token);
    identity_bind();
    assert_eq!(read_identity().await, identity);
    assert_eq!(tokio::time::Instant::now(), start);
    assert_eq!(rig.http.requests().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn grant_revoke_barrier_rechecks_both_waiters_after_a_shared_account_mint() {
    let rig = Rig::new(exchange());
    rig.identity_bind(principal());
    let conn = rusqlite::Connection::open(&rig.db).unwrap();
    conn.execute(
        "UPDATE read_grants SET provenance='card' WHERE operation='account_token'",
        [],
    )
    .unwrap();
    let barrier = rig.store.grant_revoke_barrier();
    barrier.arm();
    barrier.drained(&barrier.bind("box_account_open").unwrap());
    let (started, arrived) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    *rig.http.held_challenge.lock().unwrap() = Some((started, held));

    let request = || rig.identity_route(crate::OP_ACCOUNT_TOKEN, json!({"audience":AUD}));
    let (first, (second, binding)) = tokio::join!(request(), async {
        arrived.await.unwrap();
        tokio::join!(request(), async {
            rig.surface.account_tokens.flight_joined.notified().await;
            let binding = barrier.bind("box_account_reclosed").unwrap();
            release.send(()).unwrap();
            binding
        })
    });
    let pending =
        json!({"result":{"error":{"code":"grant_revocations_pending","class":"transient"}}});
    for reply in [first, second] {
        assert_eq!(serde_json::from_str::<Value>(&reply).unwrap(), pending);
    }
    assert_eq!(rig.http.requests().len(), 2);
    assert!(!rig
        .store
        .recent_auth_events(64)
        .unwrap()
        .iter()
        .any(|event| event.kind == "scoped_first_use" && event.credential_id == AUD));
    barrier.drained(&binding);
    let reply: Value = serde_json::from_str(&request().await).unwrap();
    assert!(reply["result"]["jwt"].is_string());
    assert_eq!(rig.http.requests().len(), 2);
}

#[tokio::test]
async fn account_identity_wire_samples() {
    use sha2::{Digest, Sha256};

    let no_grant = Rig::new(Vec::new());
    no_grant.identity_bind(identity_principal());
    let ungranted = no_grant.identity_reply().await;
    no_grant.identity_grant(GrantOperation::AccountToken);
    let token_only = no_grant.identity_reply().await;
    assert_eq!(token_only, ungranted);
    assert_eq!(
        serde_json::from_str::<Value>(&ungranted).unwrap(),
        json!({"result":{"error":{"class":"permanent","code":"not_found"}}})
    );

    let rig = Rig::new(Vec::new());
    rig.identity_bind(identity_principal());
    rig.identity_grant(GrantOperation::AccountIdentity);
    let success = rig.identity_reply().await;
    assert_eq!(
        serde_json::from_str::<Value>(&success).unwrap(),
        json!({"result":{"account":ACCOUNT}})
    );
    let token = rig
        .identity_route(
            crate::OP_ACCOUNT_TOKEN,
            json!({"audience":ACCOUNT_IDENTITY_AUDIENCE}),
        )
        .await;
    assert_eq!(
        token, ungranted,
        "an identity grant must not authorize minting for the same audience"
    );
    std::fs::remove_file(rig.root.join("machine.json")).unwrap();
    let login_required = rig.identity_reply().await;
    assert_eq!(
        serde_json::from_str::<Value>(&login_required).unwrap(),
        json!({"result":{"error":{"class":"auth_required","code":"account_login_required"}}})
    );
    assert!(rig.http.requests().is_empty());
    assert!(no_grant.http.requests().is_empty());

    let cases: Vec<_> = [
        ("success", success),
        ("account_login_required", login_required),
        ("ungranted", ungranted),
        ("account_token_only", token_only),
    ]
    .into_iter()
    .map(|(name, reply)| {
        json!({
            "name": name,
            "request": {"method": crate::OP_ACCOUNT_IDENTITY, "params": {}},
            "reply": reply,
        })
    })
    .collect();
    let mut bytes = serde_json::to_vec_pretty(&json!({"cases": cases})).unwrap();
    bytes.push(b'\n');

    let dir = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/account-identity-v1");
    let samples_path = dir.join("samples.json");
    let sums_path = dir.join("SHA256SUMS");
    let checksum = |samples: &[u8]| format!("{:x}  samples.json\n", Sha256::digest(samples));
    if std::env::var_os("CK_EMIT_ACCOUNT_IDENTITY_SAMPLES").is_some() {
        std::fs::write(samples_path, &bytes).unwrap();
        std::fs::write(sums_path, checksum(&bytes)).unwrap();
    } else {
        let pinned = std::fs::read(samples_path).unwrap();
        assert_eq!(
            std::fs::read_to_string(sums_path).unwrap(),
            checksum(&pinned)
        );
        assert_eq!(bytes, pinned, "account.identity reply bytes changed");
    }
}

#[tokio::test]
async fn account_identity_checks_the_live_machine_pointer_after_authorization() {
    let rig = Rig::new(Vec::new());
    rig.identity_bind(identity_principal());
    rig.identity_grant(GrantOperation::AccountIdentity);
    let path = rig.root.join("machine.json");
    let machine: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let login =
        json!({"result":{"error":{"class":"auth_required","code":"account_login_required"}}});
    for (field, value) in [
        ("account", json!("0IK00000000000000000000080")),
        ("vault_key_id", json!("signing:ck-account-machine:42")),
        ("public_key_hex", json!("00".repeat(32))),
    ] {
        let mut bad = machine.clone();
        bad[field] = value;
        rig.write_machine(bad);
        assert_eq!(
            serde_json::from_str::<Value>(&rig.identity_reply().await).unwrap(),
            login,
            "{field}"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        rig.write_machine(machine.clone());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&rig.identity_reply().await).unwrap(),
            login
        );
    }
    rig.write_machine(machine);
    for params in [
        json!([]),
        json!({"enrollment_token":"not-admitted"}),
        json!({"account":"other"}),
    ] {
        let reply = rig.identity_route(crate::OP_ACCOUNT_IDENTITY, params).await;
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap()["code"],
            "invalid_params"
        );
    }
    // Break the key lookup while leaving grant lookup intact.
    rusqlite::Connection::open(rig.root.join("store.db"))
        .unwrap()
        .execute_batch("ALTER TABLE credentials RENAME COLUMN envelope TO unavailable_envelope;")
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&rig.identity_reply().await).unwrap(),
        json!({"result":{"error":{"class":"transient","code":"store_error"}}})
    );

    rig.identity_bind(Principal::Direct);
    assert_eq!(
        serde_json::from_str::<Value>(&rig.identity_reply().await).unwrap(),
        json!({"result":{"error":{"class":"permanent","code":"not_found"}}})
    );
    assert!(rig.http.requests().is_empty());
}

#[tokio::test]
async fn account_token_store_fault_does_not_ask_for_a_sign_in() {
    let rig = Rig::new(Vec::new());
    // Break the key lookup while leaving grant lookup intact.
    rusqlite::Connection::open(&rig.db)
        .unwrap()
        .execute_batch("ALTER TABLE credentials RENAME COLUMN envelope TO unavailable_envelope;")
        .unwrap();
    let refused = error(rig.call().await);
    assert_eq!(refused.code, "store_error");
    assert_eq!(refused.class, ErrorClass::Transient);
    assert!(rig.http.requests().is_empty());
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|n| u8::from_str_radix(&s[n..n + 2], 16).unwrap())
        .collect()
}
fn error(outcome: Mint) -> AccountTokenError {
    match outcome {
        Err(e) => e,
        Ok(_) => panic!("expected refusal"),
    }
}

#[tokio::test]
async fn hub_audience_planted_grant_is_not_found_without_exchange_or_cache_access() {
    for module in ["motor", "ck-motor", "CKBUS"] {
        let rig = Rig::new(exchange());
        // Model a grant left by a build that did not reserve the hub audience.
        rusqlite::Connection::open(rig.root.join("store.db")).unwrap().execute(
            "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) \
             VALUES ('reserved', ?1, 'audience', 'cortexkit-hub', 'account_token', 0)",
            [module],
        ).unwrap();
        assert!(rig
            .store
            .list_read_grants()
            .unwrap()
            .iter()
            .any(|grant| grant.principal_id == module && grant.selector == "cortexkit-hub"));
        let p = AccountTokenParams {
            audience: "cortexkit-hub".into(),
            ..params()
        };
        let caller =
            crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
                module_id: module.into(),
            }));
        let tip = rig.store.audit_tip().unwrap();
        let outcome = rig.surface.account_token(&caller, &p).await;
        assert!(
            rig.http.requests().is_empty(),
            "a refused hub caller reached the account service"
        );
        let refusal = error(outcome);
        assert_eq!(refusal.code, "not_found");
        assert_eq!(refusal.class, ErrorClass::Permanent);
        assert!(rig
            .surface
            .account_tokens
            .cache
            .lock()
            .await
            .entries
            .is_empty());
        assert_eq!(rig.store.audit_tip().unwrap(), tip);

        {
            let mut cache = rig.surface.account_tokens.cache.lock().await;
            cache.identity = "untouched".into();
            cache.entries.insert(
                "cortexkit-hub".into(),
                Entry {
                    cached: Some(AccountTokenResult {
                        jwt: credentials_core::secret::Secret::new("test-cached-token".into()),
                        expires_at_ms: 1_800_000_900_000,
                        audience: "cortexkit-hub".into(),
                        account: ACCOUNT.into(),
                    }),
                    flight: None,
                },
            );
        }
        assert_eq!(
            error(rig.surface.account_token(&caller, &p).await).code,
            "not_found"
        );
        let cache = rig.surface.account_tokens.cache.lock().await;
        let cached = cache.entries.get("cortexkit-hub").unwrap();
        assert_eq!(cache.identity, "untouched");
        assert_eq!(
            cached.cached.as_ref().unwrap().jwt.expose(),
            "test-cached-token"
        );
        assert!(cached.flight.is_none());
        assert!(rig.http.requests().is_empty());
    }
}

#[tokio::test]
async fn hub_audience_enrolled_token_cannot_borrow_ckbus_identity() {
    let rig = Rig::new(exchange());
    let secret = "a".repeat(64);
    let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
    let request = rig.store.propose_enrollment("hub-test", &hash).unwrap();
    rig.store
        .approve_enrollment(&request.request_id, "hub-test", "operator")
        .unwrap();
    let token = match rig
        .store
        .poll_enrollment(&request.request_id, &secret)
        .unwrap()
    {
        credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
        other => panic!("expected enrollment token, got {other:?}"),
    };
    rusqlite::Connection::open(rig.root.join("store.db")).unwrap().execute(
        "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) \
         VALUES ('enrolled', 'hub-test', 'audience', 'cortexkit-hub', 'account_token', 0)",
        [],
    ).unwrap();
    let p = AccountTokenParams {
        audience: "cortexkit-hub".into(),
        enrollment_token: Some(token),
        ..params()
    };
    for principal in [
        Principal::Direct,
        Principal::Reserved {
            module_id: "ckbus".into(),
        },
    ] {
        let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(principal));
        let outcome = rig.surface.account_token(&caller, &p).await;
        assert!(
            rig.http.requests().is_empty(),
            "enrolled hub caller reached the account service"
        );
        let refusal = error(outcome);
        assert_eq!(refusal.code, "not_found");
        assert_eq!(refusal.class, ErrorClass::Permanent);
        assert!(rig
            .surface
            .account_tokens
            .cache
            .lock()
            .await
            .entries
            .is_empty());
    }
}

/// The recorded accepted token, with one claim replaced.
fn success_claiming(claim: &str, value: &str) -> Value {
    let mut token = success();
    let parts: Vec<_> = token["jwt"].as_str().unwrap().split('.').collect();
    let mut claims: Value = serde_json::from_slice(&decode(parts[1]).unwrap()).unwrap();
    claims[claim] = json!(value);
    token["jwt"] = json!(format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap()),
        parts[2]
    ));
    token
}

fn exchange_for_audience(audience: &str) -> Vec<Result<HttpResponse, RefreshError>> {
    let mut challenge = challenge();
    let (payload, mac) = challenge["challenge"]
        .as_str()
        .unwrap()
        .split_once('.')
        .unwrap();
    let mut payload: Value = serde_json::from_slice(&decode(payload).unwrap()).unwrap();
    payload["aud"] = json!(audience);
    challenge["challenge"] = json!(format!(
        "{}.{mac}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
    ));
    vec![
        reply(200, challenge),
        reply(200, success_claiming("aud", audience)),
    ]
}

/// A token for another account, computer or service is never handed on or kept, even though
/// the account service sent it in answer to this computer's own proof.
#[tokio::test]
async fn account_token_for_another_account_device_or_audience_is_refused_and_not_kept() {
    for (claim, other) in [
        ("account", "01K00000000000000000000081"),
        ("device", "01MCC5RM006NDK01XD1WTB7Z1Q"),
        ("aud", "cortexkit-account"),
    ] {
        let mut replies = vec![
            reply(200, challenge()),
            reply(200, success_claiming(claim, other)),
        ];
        replies.extend(exchange());
        let rig = Rig::new(replies);
        let refusal = error(rig.call().await);
        assert_eq!(
            (refusal.code, refusal.class),
            ("account_exchange_invalid", ErrorClass::Permanent),
            "{claim}"
        );
        assert_eq!(
            rig.http.requests().len(),
            2,
            "{claim}: the token was refused, not the challenge"
        );

        // The next caller asks the service again and gets this computer's token.
        let token = rig.call().await.unwrap();
        assert_eq!(
            token.jwt.expose(),
            success()["jwt"].as_str().unwrap(),
            "{claim}"
        );
        assert_eq!(rig.http.requests().len(), 4, "{claim}");
    }
}

#[tokio::test]
async fn hub_audience_ckbus_can_exchange_and_cache_worker_tokens() {
    let audience = "cortexkit-hub";
    let rig = Rig::new(exchange_for_audience(audience));
    rig.store
        .create_read_grant_audited(
            "reserved",
            "ckbus",
            SelectorKind::Audience,
            audience,
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
        module_id: "ckbus".into(),
    }));
    let p = AccountTokenParams {
        audience: audience.into(),
        ..params()
    };
    for _ in 0..2 {
        let result = rig.surface.account_token(&caller, &p).await.unwrap();
        assert_eq!(result.audience, audience);
        assert_eq!(result.account, ACCOUNT);
    }
    let requests = rig.http.requests();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|(_, body)| body["aud"] == audience));
}

#[tokio::test]
async fn github_app_relay_audience_still_requires_a_scoped_grant_on_cache_hit_and_miss() {
    let rig = Rig::new(exchange_for_audience(RELAY_TOKEN_AUDIENCE));
    let params = AccountTokenParams {
        audience: RELAY_TOKEN_AUDIENCE.into(),
        ..params()
    };
    let denied = crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
        module_id: "other-module".into(),
    }));
    let scoped = crate::federation::ingress::ScopedCaller::hand_only(Some(principal()));
    let refusal = error(rig.surface.account_token(&denied, &params).await);
    assert_eq!(
        (refusal.code, refusal.class),
        ("not_found", ErrorClass::Permanent)
    );
    assert!(rig.http.requests().is_empty());

    rig.store
        .create_read_grant_audited(
            "reserved",
            "ck-motor",
            SelectorKind::Audience,
            RELAY_TOKEN_AUDIENCE,
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let token = rig.surface.account_token(&scoped, &params).await.unwrap();
    assert_eq!(token.audience, RELAY_TOKEN_AUDIENCE);
    assert_eq!(rig.http.requests().len(), 2);

    let refusal = error(rig.surface.account_token(&denied, &params).await);
    assert_eq!(
        (refusal.code, refusal.class),
        ("not_found", ErrorClass::Permanent)
    );
    assert_eq!(rig.http.requests().len(), 2);
    let cached = rig.surface.account_token(&scoped, &params).await.unwrap();
    assert!(
        cached.jwt.expose() == token.jwt.expose(),
        "authorized caller should still hit the cache"
    );
    assert_eq!(rig.http.requests().len(), 2);
}

#[tokio::test]
async fn account_token_granted_vector_signature_and_audit() {
    let rig = Rig::new(exchange());
    let before = rig.store.audit_tip().unwrap();
    let token = rig.call().await.unwrap();
    assert_eq!(token.jwt.expose(), success()["jwt"].as_str().unwrap());
    assert_eq!(token.expires_at_ms, 1_800_000_900_000);
    let requests = rig.http.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0],
        (
            "https://account.cortexkit.io/v1/machine/token/challenge".into(),
            json!({"key_id":KEY,"aud":AUD})
        )
    );
    assert_eq!(
        requests[1].0,
        "https://account.cortexkit.io/v1/machine/token"
    );
    assert_eq!(
        requests[1].1,
        observation("worker:cortexkit-runners:accepted", "request")
    );
    let proof = vectors()["proofs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "worker:cortexkit-runners")
        .unwrap()
        .clone();
    let transcript = worker_transcript(
        ACCOUNT,
        KEY,
        requests[1].1["challenge"].as_str().unwrap(),
        AUD,
    )
    .unwrap();
    assert_eq!(
        transcript.as_bytes(),
        unhex(proof["transcript_utf8_hex"].as_str().unwrap())
    );
    assert_eq!(transcript, proof["transcript"]);
    ring::signature::UnparsedPublicKey::new(
        &ring::signature::ED25519,
        unhex(vectors()["machine_public_key_hex"].as_str().unwrap()),
    )
    .verify(
        transcript.as_bytes(),
        &unhex(requests[1].1["sig_hex"].as_str().unwrap()),
    )
    .unwrap();
    rig.call().await.unwrap();
    assert_eq!(
        rig.store.audit_tip().unwrap(),
        before,
        "mints never append the HMAC chain, even for audit-each-signature keys"
    );
    let events = rig.store.recent_auth_events(64).unwrap();
    let first: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "scoped_first_use" && e.credential_id == AUD)
        .collect();
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].detail.as_deref(), Some("account_token"));
    assert_eq!(first[0].principal_id.as_deref(), Some("ck-motor"));
}

#[tokio::test]
async fn account_token_challenge_binding_before_signing() {
    for (field, value) in [
        ("account", "01K00000000000000000000081"),
        ("key_id", "01MCC5RM006NDK01XD1WTB7Z1Q"),
        ("purpose", "machine_complete"),
        ("aud", "cortexkit-account"),
    ] {
        let raw = challenge()["challenge"].as_str().unwrap().to_owned();
        let (payload, mac) = raw.split_once('.').unwrap();
        let mut p: Value = serde_json::from_slice(&decode(payload).unwrap()).unwrap();
        p[field] = json!(value);
        let wrong = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&p).unwrap()),
            mac
        );
        let rig = Rig::new(vec![reply(
            200,
            json!({"challenge":wrong,"expires_at_ms":1800000300000_i64}),
        )]);
        assert_eq!(
            error(rig.call().await).class,
            ErrorClass::Permanent,
            "{field}"
        );
        assert_eq!(
            rig.http.requests().len(),
            1,
            "{field}: no proof leaves the vault"
        );
    }
}

#[tokio::test]
async fn account_token_audience_grant_is_not_signing_or_other_audience_authority() {
    let rig = Rig::new(vec![]);
    for audience in ["cortexkit-account", "unrecognized"] {
        let mut p = params();
        p.audience = audience.into();
        assert_eq!(
            error(
                rig.surface
                    .account_token(
                        &crate::federation::ingress::ScopedCaller::hand_only(
                            (Some(&principal())).cloned()
                        ),
                        &p
                    )
                    .await
            )
            .code,
            "not_found"
        );
    }
    for p in [
        None,
        Some(Principal::Direct),
        Some(Principal::Reserved {
            module_id: "other".into(),
        }),
    ] {
        assert_eq!(
            error(
                rig.surface
                    .account_token(
                        &crate::federation::ingress::ScopedCaller::hand_only((p.as_ref()).cloned()),
                        &params()
                    )
                    .await
            )
            .code,
            "not_found"
        );
    }
    assert!(!rig
        .store
        .read_grant_covers(
            "reserved",
            "ck-motor",
            VAULT_KEY,
            GrantOperation::Sign,
            &credentials_core::store::DeclaredGrantSet::empty()
        )
        .unwrap());
    assert!(rig.http.requests().is_empty());
}

#[tokio::test]
async fn account_token_cache_window_and_minimum_ttl() {
    let mut rig = Rig::new(
        [exchange(), exchange(), exchange()]
            .into_iter()
            .flatten()
            .collect(),
    );
    rig.store
        .create_read_grant_audited(
            "reserved",
            "other-consumer",
            SelectorKind::Audience,
            AUD,
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    rig.call().await.unwrap();
    rig.surface
        .account_token(
            &crate::federation::ingress::ScopedCaller::hand_only(
                (Some(&Principal::Reserved {
                    module_id: "other-consumer".into(),
                }))
                .cloned(),
            ),
            &params(),
        )
        .await
        .unwrap();
    assert_eq!(rig.http.requests().len(), 2);
    let mut p = params();
    p.min_ttl_ms = Some(901_000);
    rig.surface
        .account_token(
            &crate::federation::ingress::ScopedCaller::hand_only((Some(&principal())).cloned()),
            &p,
        )
        .await
        .unwrap();
    assert_eq!(rig.http.requests().len(), 4);
    Arc::get_mut(&mut rig.surface).unwrap().account_tokens.clock = Some(1_800_000_840_000);
    rig.call().await.unwrap();
    assert_eq!(
        rig.http.requests().len(),
        6,
        "exactly sixty seconds is not a cache hit"
    );
}

#[tokio::test]
async fn account_token_cache_hit_does_not_open_the_signer_and_tracks_key_lifetimes() {
    let rig = Rig::new(
        [exchange(), exchange(), exchange()]
            .into_iter()
            .flatten()
            .collect(),
    );
    let record = rig.store.get(VAULT_KEY).unwrap();
    let meta = rig.store.meta(VAULT_KEY).unwrap();
    rig.call().await.unwrap();
    let opens = || {
        rig.surface
            .account_tokens
            .signer_opens
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    assert_eq!(opens(), 1);

    for n in 0..24 {
        rig.store
            .create(
                &format!("operator:unrelated-{n}"),
                &VaultRecord::new_static(
                    CredentialKind::Opaque,
                    "test",
                    b"unrelated".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }
    // An unrelated row need not even be readable as inventory metadata.
    rusqlite::Connection::open(rig.root.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE credentials SET incarnation=X'00' WHERE credential_id='operator:unrelated-0'",
            [],
        )
        .unwrap();
    rig.call().await.unwrap();
    assert_eq!(rig.http.requests().len(), 2);
    assert_eq!(opens(), 1);

    rig.store
        .remove_audited(VAULT_KEY, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    rig.store.create(VAULT_KEY, &record).unwrap();
    let recreated = rig.store.meta(VAULT_KEY).unwrap();
    assert_eq!(recreated.record_version, meta.record_version);
    assert_ne!(recreated.incarnation, meta.incarnation);
    rig.call().await.unwrap();
    assert_eq!(rig.http.requests().len(), 4);
    assert_eq!(opens(), 2);

    rig.store
        .overwrite_unconditional_audited(VAULT_KEY, &record, AuditCtx::admin(AuditOp::Overwrite))
        .unwrap();
    rig.call().await.unwrap();
    assert_eq!(rig.http.requests().len(), 6);
    assert_eq!(opens(), 3);

    rig.store
        .invalidate_audited(VAULT_KEY, AuditCtx::admin(AuditOp::Invalidate))
        .unwrap();
    assert_eq!(error(rig.call().await).code, "account_login_required");
    assert_eq!(rig.http.requests().len(), 6);
    assert_eq!(opens(), 3);
}

#[tokio::test]
async fn account_token_single_flight() {
    let rig = Arc::new(Rig::new(exchange()));
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let rig = rig.clone();
        tasks.push(tokio::spawn(async move { rig.call().await }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(rig.http.requests().len(), 2);
}

#[tokio::test]
async fn account_token_failed_flight_is_shared_and_audited_once() {
    let rig = Arc::new(Rig::new(vec![reply(
        503,
        json!({"error":"exchange_disabled","retry_after_s":5}),
    )]));
    let mut tasks = Vec::new();
    for _ in 0..24 {
        let rig = rig.clone();
        tasks.push(tokio::spawn(async move { rig.call().await }));
    }
    for task in tasks {
        assert_eq!(error(task.await.unwrap()).code, "exchange_disabled");
    }
    assert_eq!(rig.http.requests().len(), 1);
    assert_eq!(
        rig.store
            .recent_auth_events(64)
            .unwrap()
            .iter()
            .filter(|e| e.detail.as_deref() == Some("exchange_disabled"))
            .count(),
        1
    );
}

#[tokio::test]
async fn account_token_deleted_stops_dialing_all_audiences_until_identity_changes() {
    let other_audience = "cortexkit-account";
    // The challenge refusal is the recorded `machine-token-challenge-account-deleted`
    // reply, byte for byte; the deleted-account shape used to be written by hand here.
    let rig = Rig::new(
        exchange_for_audience(other_audience)
            .into_iter()
            .chain([recorded_refusal("machine-token-challenge-account-deleted")])
            .chain(exchange())
            .collect(),
    );
    rig.store
        .create_read_grant_audited(
            "reserved",
            "ck-motor",
            SelectorKind::Audience,
            other_audience,
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(principal()));
    let other = AccountTokenParams {
        audience: other_audience.into(),
        ..params()
    };
    rig.surface.account_token(&caller, &other).await.unwrap();

    let assert_deleted = |outcome| {
        let refusal = error(outcome);
        assert_eq!(refusal.code, "account_deleted");
        assert_eq!(refusal.class, ErrorClass::AuthRequired);
        assert_eq!(refusal.retry_after_ms, None);
    };
    assert_deleted(rig.call().await);
    assert_eq!(rig.http.requests().len(), 3, "no retry after the 403");
    for params in [params(), other] {
        let outcome = rig.surface.account_token(&caller, &params).await;
        assert_eq!(
            rig.http.requests().len(),
            3,
            "{} dialed again",
            params.audience
        );
        assert_deleted(outcome);
    }
    let events = rig.store.recent_auth_events(64).unwrap();
    let observations: Vec<_> = events
        .iter()
        .filter(|event| {
            event.kind == "scoped_read_refusal"
                && event.detail.as_deref() == Some("account_deleted")
        })
        .collect();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].provider_status, Some(403));
    assert_eq!(observations[0].repeat_count, 1);

    // Recreating the signer row gives it a new incarnation, even with the same key bytes.
    let key = rig.store.get(VAULT_KEY).unwrap();
    rig.store
        .remove_audited(VAULT_KEY, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    rig.store.create(VAULT_KEY, &key).unwrap();
    rig.call().await.unwrap();
    assert_eq!(rig.http.requests().len(), 5);
}

#[tokio::test]
async fn account_token_deleted_recorded_replies_are_flat_forbidden() {
    // Both recorded refusals have a flat error body, and both refuse with 403.
    for name in [
        "machine-token-challenge-account-deleted",
        "machine-token-account-deleted",
    ] {
        let case = account_deletion_samples()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()
            .clone();
        assert_eq!(case["reply"]["status"], 403, "{name}");
        assert_eq!(
            case["reply"]["body"].as_str().unwrap(),
            r#"{"error":"account_deleted"}"#,
            "{name}"
        );
    }
}

#[tokio::test]
async fn account_token_deleted_token_stage_replay_remembers_deletion() {
    // The token refusal is the recorded `machine-token-account-deleted` reply,
    // byte for byte, decoded by the same refusal mapping as the challenge stage.
    let rig = Rig::new(vec![
        reply(200, challenge()),
        recorded_refusal("machine-token-account-deleted"),
    ]);
    let refusal = error(rig.call().await);
    assert_eq!(refusal.code, "account_deleted");
    assert_eq!(refusal.class, ErrorClass::AuthRequired);
    assert_eq!(refusal.retry_after_ms, None);
    assert_eq!(rig.http.requests().len(), 2, "no retry after the 403");
    let again = error(rig.call().await);
    assert_eq!(
        (again.code, again.class),
        ("account_deleted", ErrorClass::AuthRequired)
    );
    assert_eq!(
        rig.http.requests().len(),
        2,
        "a remembered deletion never dials again"
    );
    let events = rig.store.recent_auth_events(64).unwrap();
    let observations: Vec<_> = events
        .iter()
        .filter(|event| {
            event.kind == "scoped_read_refusal"
                && event.detail.as_deref() == Some("account_deleted")
        })
        .collect();
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].provider_status, Some(403));
}

#[tokio::test]
async fn account_token_refusal_classes_retry_and_diagnostics() {
    let catalogue: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/account-machine/refusals.json"
    ))
    .unwrap();
    for (code, status, class) in [
        ("invalid_request", 400, ErrorClass::Permanent),
        ("auth_failed", 401, ErrorClass::Permanent),
        ("signature_invalid", 401, ErrorClass::Permanent),
        ("machine_revoked", 401, ErrorClass::AuthRequired),
        ("machine_not_found", 401, ErrorClass::AuthRequired),
        ("account_not_active", 403, ErrorClass::AuthRequired),
        ("rate_limited", 429, ErrorClass::Transient),
        ("exchange_disabled", 503, ErrorClass::Transient),
        ("account_check_unavailable", 503, ErrorClass::Transient),
    ] {
        assert_eq!(catalogue[code], status);
        for on_token in [false, true] {
            let mut responses = Vec::new();
            if on_token {
                responses.push(reply(200, challenge()));
            }
            responses.push(reply(status, json!({"error":code,"retry_after_s":7})));
            let rig = Rig::new(responses);
            let e = error(rig.call().await);
            assert_eq!(e.code, code);
            assert_eq!(e.class, class, "{code}");
            assert_eq!(
                e.retry_after_ms,
                if matches!(status, 429 | 503) {
                    Some(7000)
                } else {
                    None
                }
            );
            assert_eq!(rig.http.requests().len(), if on_token { 2 } else { 1 });
            let events = rig.store.recent_auth_events(64).unwrap();
            assert_eq!(events.iter().filter(|e| e.kind=="scoped_read_refusal" && e.detail.as_deref()==Some(code)).count(),1);
        }
    }
    let rig = Rig::new(vec![Err(RefreshError::Transport("offline".into()))]);
    assert_eq!(error(rig.call().await).class, ErrorClass::Transient);
    for code in ["challenge_expired", "challenge_spent", "issuance_expired"] {
        assert_eq!(catalogue[code], 409);
        let rig = Rig::new(
            [
                vec![reply(200, challenge()), reply(409, json!({"error":code}))],
                exchange(),
            ]
            .into_iter()
            .flatten()
            .collect(),
        );
        rig.call().await.unwrap();
        assert_eq!(rig.http.requests().len(), 4);
        let rig = Rig::new(vec![
            reply(409, json!({"error":code})),
            reply(409, json!({"error":code})),
        ]);
        let e = error(rig.call().await);
        assert_eq!(e.code, code);
        assert_eq!(e.class, ErrorClass::Transient);
        assert_eq!(rig.http.requests().len(), 2, "exactly one retry");
    }
}

#[tokio::test]
async fn account_token_unusable_refusal_bodies_are_transient_at_both_stages() {
    for status in [400, 403] {
        for body in [
            b"<html>upstream failure</html>".to_vec(),
            serde_json::to_vec(&json!({"error":"unrecognized_service_code","retry_after_s":7}))
                .unwrap(),
            b"{}".to_vec(),
            b"{\"error\":42}".to_vec(),
        ] {
            for on_token in [false, true] {
                let mut responses = Vec::new();
                if on_token {
                    responses.push(reply(200, challenge()));
                }
                responses.push(Ok(HttpResponse {
                    status,
                    body: body.clone(),
                }));
                let rig = Rig::new(responses);
                let error = error(rig.call().await);
                assert_eq!(error.code, "account_exchange_unavailable");
                assert_eq!(
                    error.class,
                    ErrorClass::Transient,
                    "status={status}, on_token={on_token}"
                );
                assert_eq!(error.retry_after_ms, None);
                assert_eq!(rig.http.requests().len(), if on_token { 2 } else { 1 });
                let events = rig.store.recent_auth_events(64).unwrap();
                assert_eq!(
                    events
                        .iter()
                        .filter(|event| event.kind == "scoped_read_refusal"
                            && event.provider_status == Some(status)
                            && event.detail.as_deref() == Some("account_exchange_unavailable"))
                        .count(),
                    1
                );
            }
        }
    }
}

#[tokio::test]
async fn account_token_non_json_success_is_transient_at_both_stages() {
    for on_token in [false, true] {
        let mut responses = Vec::new();
        if on_token {
            responses.push(reply(200, challenge()));
        }
        responses.push(Ok(HttpResponse {
            status: 200,
            body: b"{\"truncated\":".to_vec(),
        }));
        let rig = Rig::new(responses);
        let error = error(rig.call().await);
        assert_eq!(
            error.code, "account_exchange_unavailable",
            "on_token={on_token}"
        );
        assert_eq!(error.class, ErrorClass::Transient);
        assert_eq!(error.retry_after_ms, None);
        assert_eq!(rig.http.requests().len(), if on_token { 2 } else { 1 });
        assert!(rig
            .store
            .recent_auth_events(64)
            .unwrap()
            .iter()
            .any(|event| event.kind == "scoped_read_refusal"
                && event.provider_status == Some(200)
                && event.detail.as_deref() == Some("account_exchange_unavailable")));
    }
}

#[tokio::test]
async fn account_token_wrong_success_shape_is_transient_at_both_stages() {
    for redemption in [false, true] {
        let field = if redemption { "jwt" } else { "challenge" };
        for body in [json!({}), json!(["invalid"]), json!({field: "invalid"})] {
            let mut responses = Vec::new();
            if redemption {
                responses.push(reply(200, challenge()));
            }
            responses.push(reply(200, body));
            let rig = Rig::new(responses);
            let refusal = error(rig.call().await);
            assert_eq!(
                (refusal.code, refusal.class),
                ("account_exchange_unavailable", ErrorClass::Transient),
                "redemption={redemption}"
            );
            assert!(rig
                .store
                .recent_auth_events(64)
                .unwrap()
                .iter()
                .any(|event| {
                    event.kind == "scoped_read_refusal"
                        && event.provider_status == Some(200)
                        && event.detail.as_deref() == Some("account_exchange_unavailable")
                }));
        }
    }
}

#[tokio::test]
async fn account_token_refused_audiences_record_refusals_not_first_use() {
    for audience in ["cortexkit-hub", "legacy-audience"] {
        let rig = Rig::new(vec![]);
        rusqlite::Connection::open(rig.root.join("store.db")).unwrap().execute(
            "INSERT INTO read_grants (principal_kind, principal_id, selector_kind, selector, operation, created_at_ms) \
             VALUES ('reserved', 'ck-motor', 'audience', ?1, 'account_token', 0)",
            [audience],
        ).unwrap();
        let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(principal()));
        let p = AccountTokenParams {
            audience: audience.into(),
            ..params()
        };
        assert_eq!(
            error(rig.surface.account_token(&caller, &p).await).code,
            "not_found"
        );
        let events = rig.store.recent_auth_events(64).unwrap();
        assert!(!events.iter().any(|event| event.kind == "scoped_first_use"));
        assert!(events
            .iter()
            .any(|event| event.kind == "scoped_read_refusal"));
    }
}

#[tokio::test]
async fn account_token_machine_json_cannot_select_a_bus_signing_key() {
    for id in credentials_core::signing::BUS_SIGNING_KEY_IDS {
        let rig = Rig::new(vec![]);
        let mut machine: Value = serde_json::from_str(include_str!(
            "../../credentials-module/tests/fixtures/account-machine/machine.json"
        ))
        .unwrap();
        machine["vault_key_id"] = json!(id);
        rig.write_machine(machine);
        let e = error(rig.call().await);
        assert_eq!(e.code, "account_login_required");
        assert!(
            rig.http.requests().is_empty(),
            "a bus key must not sign an account-token challenge"
        );
    }
}

#[tokio::test]
async fn account_token_machine_file_shape_and_custody() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/account-machine/machine.json"
    ))
    .unwrap();
    assert!(serde_json::from_value::<Machine>(fixture.clone()).is_ok());
    for change in ["missing", "null", "public", "vault", "symlink", "mode"] {
        let rig = Rig::new(vec![]);
        let mut machine = fixture.clone();
        match change {
            "missing" => std::fs::remove_file(rig.root.join("machine.json")).unwrap(),
            "null" => {
                machine["key_id"] = Value::Null;
                rig.write_machine(machine);
            }
            "public" => {
                machine["public_key_hex"] = json!("00".repeat(32));
                rig.write_machine(machine);
            }
            "vault" => {
                machine["vault_key_id"] = json!("signing:ck-account-machine:2");
                rig.write_machine(machine);
            }
            #[cfg(unix)]
            "symlink" => {
                let path = rig.root.join("machine.json");
                std::fs::rename(&path, rig.root.join("real.json")).unwrap();
                std::os::unix::fs::symlink(rig.root.join("real.json"), path).unwrap();
            }
            #[cfg(unix)]
            "mode" => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(
                    rig.root.join("machine.json"),
                    std::fs::Permissions::from_mode(0o644),
                )
                .unwrap();
            }
            _ => continue,
        }
        let e = error(rig.call().await);
        assert_eq!(e.code, "account_login_required", "{change}");
        assert_eq!(e.class, ErrorClass::AuthRequired, "{change}");
        assert!(rig.http.requests().is_empty(), "{change}");
    }
}

/// `ck account` owns this file. It records the sign-in method since 0.1.0 and may add
/// more members.
#[tokio::test]
async fn account_token_accepts_members_a_newer_ck_account_writes() {
    for (member, value) in [
        ("signin_method", json!("passkey")),
        ("a_later_member", json!({"nested": true})),
    ] {
        let rig = Rig::new(exchange());
        let path = rig.root.join("machine.json");
        let mut machine: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        machine[member] = value;
        rig.write_machine(machine);
        let token = rig.call().await;
        assert!(token.is_ok(), "{member}: {:?}", token.err().map(|e| e.code));
    }
}

#[tokio::test]
async fn account_token_enrolled_token_uses_same_scoped_path() {
    let rig = Rig::new(exchange());
    let secret = "a".repeat(64);
    let hash = credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap();
    let request = rig.store.propose_enrollment("motor-test", &hash).unwrap();
    rig.store
        .approve_enrollment(&request.request_id, "motor-test", "operator")
        .unwrap();
    let token = match rig
        .store
        .poll_enrollment(&request.request_id, &secret)
        .unwrap()
    {
        credentials_core::enrollment::EnrollmentPoll::Approved { token, .. } => token,
        other => panic!("expected enrollment token, got {other:?}"),
    };
    rig.store
        .create_read_grant_audited(
            "enrolled",
            "motor-test",
            SelectorKind::Audience,
            AUD,
            GrantOperation::AccountToken,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let mut p = params();
    p.enrollment_token = Some(token);
    rig.surface
        .account_token(
            &crate::federation::ingress::ScopedCaller::hand_only(
                (Some(&Principal::Direct)).cloned(),
            ),
            &p,
        )
        .await
        .unwrap();
    p.enrollment_token = Some("bad-token".into());
    assert_eq!(
        error(
            rig.surface
                .account_token(
                    &crate::federation::ingress::ScopedCaller::hand_only(
                        (Some(&principal())).cloned()
                    ),
                    &p
                )
                .await
        )
        .code,
        "not_found"
    );
}

#[tokio::test]
async fn account_token_wire_fixture_is_producer_generated() {
    let mut token = success();
    let claims: Value = serde_json::from_slice(
        &decode(token["jwt"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    token["jwt"] = json!(format!(
        "e30.{}.fake-signature",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    ));
    let rig = Rig::new(vec![reply(200, challenge()), reply(200, token)]);
    let key = credentials_core::MasterKey::from_bytes([171; 32]);
    let admin = Arc::new(crate::admin_surface::AdminSurface::new(
        Arc::clone(&rig.surface.engine),
        credentials_core::admin_auth::AdminMacKey::derive(&key),
        [0; 32],
        key.key_id(),
    ));
    let surface = Arc::new(rig.surface);
    let p = params();
    let request = serde_json::to_value(&p).unwrap();
    let success = crate::tests::deposit_cookie_frame(
        &surface,
        &admin,
        Some(principal()),
        crate::OP_ACCOUNT_TOKEN,
        request.clone(),
    )
    .await;
    let refused = crate::tests::deposit_cookie_frame(
        &surface,
        &admin,
        Some(Principal::Direct),
        crate::OP_ACCOUNT_TOKEN,
        request,
    )
    .await;
    assert_eq!(success.header.ty, subc_protocol::FrameType::Response);
    let success_body: Value = serde_json::from_slice(&success.body).unwrap();
    assert!(success_body["result"]["jwt"]
        .as_str()
        .unwrap()
        .ends_with("fake-signature"));
    let refusal_body: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(
        refusal_body,
        crate::wrap_result(json!({"error":{"code":"not_found","class":"permanent"}}))
    );
    let row = json!({"op":crate::OP_ACCOUNT_TOKEN,"request":serde_json::to_string(&p).unwrap(),"success":[String::from_utf8(success.body).unwrap()],"refusals":[String::from_utf8(refused.body).unwrap()]});
    let path = std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/enrollment_wire_contract.json");
    let mut fixture: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let operations = fixture["operations"].as_array_mut().unwrap();
    if std::env::var_os("UPDATE_ENROLLMENT_WIRE_FIXTURE").is_some() {
        println!(
            "ACCOUNT_TOKEN_FIXTURE:{}",
            serde_json::to_string(&row).unwrap()
        );
        if let Some(old) = operations
            .iter_mut()
            .find(|r| r["op"] == crate::OP_ACCOUNT_TOKEN)
        {
            *old = row;
        } else {
            operations.push(row);
        }
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&fixture).unwrap()),
        )
        .unwrap();
    } else {
        assert_eq!(
            operations
                .iter()
                .find(|r| r["op"] == crate::OP_ACCOUNT_TOKEN),
            Some(&row),
            "regenerate with UPDATE_ENROLLMENT_WIRE_FIXTURE=1 and review producer samples"
        );
    }
}

#[test]
fn account_token_vendored_fixture_checksums() {
    for (bytes, expected) in [
        (
            include_bytes!("../../credentials-module/tests/fixtures/account-machine/vectors.json")
                .as_slice(),
            "1018385d6b632d74fe6c6d63ed1ec07554889483bbe628da6e7a1cf27b5380f1",
        ),
        (
            include_bytes!("../../credentials-module/tests/fixtures/account-machine/refusals.json")
                .as_slice(),
            "98041300fda819e6ffd526460ada9731140541b5c33780538a9e42dd4543c4ce",
        ),
        (
            include_bytes!(
                "../../credentials-module/tests/fixtures/account-machine/machine-key-contract.md"
            )
            .as_slice(),
            "1e7fc59c7546db464dc4b60d042f42d4ed129b37a30003377860c8e8fe3e4de8",
        ),
        (
            include_bytes!(
                "../../credentials-module/tests/fixtures/account-deletion-v1/account.json"
            )
            .as_slice(),
            "30fdb48bbcb91f52439990e7788865392b69bc58f11d2d3a1617a02ea3639d08",
        ),
    ] {
        assert_eq!(
            hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref()),
            expected
        );
    }
}

/// The vault must find the enrollment where `ck account` wrote it. Off Windows a
/// non-empty `XDG_STATE_HOME` wins over `HOME`, and an empty one is ignored, as in the
/// CLI. On Windows only `LOCALAPPDATA` counts, so a stray XDG or HOME variable can't
/// send the vault to a folder the CLI never writes.
#[test]
fn machine_state_path_resolves_like_the_account_cli() {
    let p = |windows: bool, vars: &[(&str, &str)]| {
        machine_state_path(windows, |name| {
            vars.iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).into())
        })
    };
    let account = |base: &str| {
        Some(
            PathBuf::from(base)
                .join("cortexkit")
                .join("account")
                .join("machine.json"),
        )
    };
    assert_eq!(
        p(false, &[("XDG_STATE_HOME", "/state"), ("HOME", "/home/u")]),
        account("/state")
    );
    assert_eq!(
        p(false, &[("XDG_STATE_HOME", ""), ("HOME", "/home/u")]),
        account("/home/u/.local/state")
    );
    assert_eq!(
        p(false, &[("HOME", "/home/u")]),
        account("/home/u/.local/state")
    );
    assert_eq!(
        p(false, &[("LOCALAPPDATA", "C:/Users/u/AppData/Local")]),
        None
    );
    assert_eq!(p(false, &[]), None);

    let local = "C:/Users/u/AppData/Local";
    assert_eq!(
        p(
            true,
            &[
                ("LOCALAPPDATA", local),
                ("XDG_STATE_HOME", "/state"),
                ("HOME", "/home/u")
            ]
        ),
        account(local)
    );
    assert_eq!(p(true, &[("LOCALAPPDATA", ""), ("HOME", "/home/u")]), None);
    assert_eq!(p(true, &[("XDG_STATE_HOME", "/state")]), None);
}
