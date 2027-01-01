use super::*;
use crate::{
    federation::ingress::ScopedCaller,
    limiter::{Caps, FetchLimiter},
    read_surface::{GetOutcome, ReadError},
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    record::{CredentialKind, VaultRecord},
    refresh_adapters::{BoundedHttpResponse, HttpResponse, RefreshError},
    store::{account_token_lifetime_s, parse_declared_grants},
    test_support::TestTempDir,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use subc_protocol::Principal;

const SOURCE: RelaySource = RelaySource::Github;
const ACCOUNT: &str = "01J00000000000000000000001";
const KEY: &str = "01J00000000000000000000002";
const PEER: &str = "01J00000000000000000000003";
const SHARED: &str = "01J00000000000000000000004";
const FIRST: &str = "01J00000000000000000000005";
const NEXT: &str = "01J00000000000000000000006";
const OTHER_ACCOUNT: &str = "01J00000000000000000000007";
const VAULT_KEY: &str = "signing:ck-account-machine:1";
const NOW: i64 = 1_800_000_000_000;
const PART: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn payload_for(account: &str, id: &str) -> String {
    format!("ckwr_{account}.{id}.fixture.{PART}.{PART}")
}
fn credential(id: &str, parent: Option<&str>, request: Option<&str>) -> Value {
    json!({"id":id,"parent_key_id":parent,"request_id":request,"created_at":"2026-01-01T00:00:00.000Z"})
}

type Hook = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct State {
    connected: bool,
    off: bool,
    lose_mint_reply: bool,
    removed: bool,
    status_error: Option<u16>,
    status_hook: Option<Hook>,
    minted: usize,
    rows: Vec<Value>,
    keys: Vec<Value>,
    deleted: Vec<String>,
    operations: Vec<&'static str>,
}

struct Relay {
    store: Arc<EncryptedStore>,
    state: Mutex<State>,
}

fn good(status: u16, value: Value) -> HttpResponse {
    HttpResponse {
        status,
        body: serde_json::to_vec(&value).unwrap(),
    }
}

#[async_trait::async_trait]
impl HttpTransport for Relay {
    async fn post(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<HttpResponse, RefreshError> {
        assert_eq!(content_type, "application/json");
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        let mut state = self.state.lock().unwrap();
        if url.ends_with("/machine/token/challenge") {
            assert!(headers.is_empty());
            if state.removed {
                return Ok(good(401, json!({"error":"machine_revoked"})));
            }
            let payload =
                json!({"purpose":"worker_token","account":ACCOUNT,"key_id":KEY,"aud":body["aud"]});
            let sealed = format!("{}.{}", URL_SAFE_NO_PAD.encode(payload.to_string()), PART);
            return Ok(good(200, json!({"challenge":sealed})));
        }
        if url.ends_with("/machine/token") {
            assert!(headers.is_empty());
            let audience = body["aud"].as_str().unwrap();
            let iat = NOW / 1000;
            let claims = json!({"iat":iat,"exp":iat+account_token_lifetime_s(audience),"account":ACCOUNT,"device":KEY,"aud":audience});
            let jwt = format!(
                "fixture.{}.signature",
                URL_SAFE_NO_PAD.encode(claims.to_string())
            );
            return Ok(good(200, json!({"jwt":jwt})));
        }
        assert_eq!(headers[0].0, "Authorization");
        if url.ends_with("/relay-credential/challenge") {
            state.operations.push("challenge");
            assert_eq!(body.as_object().unwrap().len(), 3);
            return Ok(good(
                200,
                json!({"challenge":"payload.mac","expires_at_ms":NOW+60_000}),
            ));
        }
        if url.ends_with("/relay-credential/authorize") {
            state.operations.push("authorize");
            assert_eq!(body.as_object().unwrap().len(), 5);
            assert_eq!(body["sig_hex"].as_str().unwrap().len(), 128);
            return Ok(good(200, json!({"permit":"fixture-permit"})));
        }
        assert!(url.ends_with("/relay/github/credentials"));
        state.operations.push("post");
        assert_eq!(body.as_object().unwrap().len(), 2);
        assert_eq!(body["permit"], "fixture-permit");
        let request = body["request_id"].as_str().unwrap();
        assert_eq!(
            self.store.relay_journal(SOURCE).unwrap().as_deref(),
            Some(request),
            "journal must commit before POST"
        );
        let id = if state.minted == 0 { FIRST } else { NEXT };
        state.minted += 1;
        state.rows.push(credential(id, Some(KEY), Some(request)));
        if std::mem::take(&mut state.lose_mint_reply) {
            return Err(RefreshError::Transport("lost fixture reply".into()));
        }
        Ok(good(
            201,
            json!({"id":id,"credential":payload_for(ACCOUNT,id),"created_at":"2026-01-01T00:00:00.000Z"}),
        ))
    }

    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, RefreshError> {
        assert_eq!(headers[0].0, "Authorization");
        let mut state = self.state.lock().unwrap();
        if url.ends_with("/v1/machine/keys") {
            state.operations.push("keys");
            return Ok(good(200, json!({"keys":state.keys})));
        }
        assert!(url.ends_with("/relay/github/status"));
        state.operations.push("status");
        if let Some(hook) = state.status_hook.take() {
            hook();
        }
        if let Some(status) = state.status_error {
            return Ok(good(status, json!({"error":"unauthorized"})));
        }
        let mut reply = json!({"source":"github","credentials":state.rows,"installations":if state.connected { vec![json!({"installation_id":1,"account_login":"fixture","repository_count":1,"binding_gen":1})] } else { Vec::new() },"consumer":{"connected":false,"connected_at":null,"last_close":null}});
        if state.off {
            reply["disconnected"] = json!(true);
        }
        Ok(good(200, reply))
    }

    async fn delete_bounded(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max: usize,
    ) -> Result<BoundedHttpResponse, RefreshError> {
        assert_eq!(headers[0].0, "Authorization");
        let id = url.rsplit('/').next().unwrap();
        let mut state = self.state.lock().unwrap();
        state.operations.push("delete");
        state.deleted.push(id.into());
        state.rows.retain(|row| row["id"] != id);
        Ok(BoundedHttpResponse::from_response(
            good(200, json!({"revoked":true})),
            max,
        ))
    }
}

struct Rig {
    surface: Arc<ReadSurface>,
    worker: Worker,
    store: Arc<EncryptedStore>,
    relay: Arc<Relay>,
    path: PathBuf,
    db: PathBuf,
    _root: TestTempDir,
    caller: ScopedCaller,
}

impl Rig {
    fn new(declare: bool) -> Self {
        let (_, admin, store, db, root) = crate::tests::scoped_rig_with_db(0x71);
        let path = root.join("machine.json");
        let mut surface = ReadSurface::new(
            Arc::clone(admin.github_relay().0),
            FetchLimiter::new(Caps::default()),
        );
        surface.set_relay_machine_path_for_test(path.clone());
        let surface = Arc::new(surface);
        let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der.as_ref())
        );
        let public = credentials_core::signing::public_key_ed25519(&pem)
            .unwrap()
            .public_key_hex;
        let mut record = VaultRecord::new_static(
            CredentialKind::SigningKey,
            "relay-fixture",
            pem.into_bytes(),
            None,
        );
        record.audit_each_signature = true;
        store.create(VAULT_KEY, &record).unwrap();
        std::fs::write(&path, serde_json::to_vec(&json!({"account":ACCOUNT,"key_id":KEY,"public_key_hex":public,"label":"Fixture computer","vault_key_id":VAULT_KEY})).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let relay = Arc::new(Relay {
            store: Arc::clone(&store),
            state: Mutex::new(State {
                connected: true,
                ..State::default()
            }),
        });
        let worker = Worker::new(
            Arc::clone(&surface),
            relay.clone(),
            Some(path.clone()),
            Some(NOW),
        );
        let mut caller = ScopedCaller::hand_only(Some(Principal::Reserved {
            module_id: "plexus".into(),
        }));
        let declaration = json!({"v":1,"grants":[{"exact":SOURCE.own_id(),"operation":"read"},{"exact":SOURCE.shared_id(),"operation":"read"}]});
        let (grants, diagnostics) = parse_declared_grants("plexus", &declaration);
        assert_eq!(diagnostics.skipped_count, 0);
        assert_eq!(grants.grants().len(), 2);
        if declare {
            store
                .record_declared_grants_seen("plexus", Some("fixture"), None, None, &grants, 0)
                .unwrap();
        }
        caller.declared = Arc::new(grants);
        Self {
            surface,
            worker,
            store,
            relay,
            path,
            db,
            _root: root,
            caller,
        }
    }

    fn own(&self, account: &str, id: &str, parent: &str) -> u64 {
        self.relay
            .state
            .lock()
            .unwrap()
            .rows
            .push(credential(id, Some(parent), None));
        self.store
            .relay_write_own(SOURCE, None, payload_for(account, id).into_bytes())
            .unwrap()
    }

    fn shared(&self, account: &str, parent: Option<&str>) {
        self.relay
            .state
            .lock()
            .unwrap()
            .rows
            .push(credential(SHARED, parent, None));
        self.store
            .create(
                SOURCE.shared_id(),
                &VaultRecord::new_static(
                    CredentialKind::Opaque,
                    "fixture",
                    payload_for(account, SHARED).into_bytes(),
                    None,
                ),
            )
            .unwrap();
    }

    async fn read(&self, id: &str) -> GetOutcome {
        self.surface
            .get_scoped(
                &self.caller,
                &serde_json::from_value(json!({"credential_id":id})).unwrap(),
            )
            .await
    }

    async fn report(&self, version: u64) -> Value {
        self.surface.report_auth_failure_reply(1, &self.caller, &serde_json::from_value(json!({"credential_id":SOURCE.own_id(),"record_version":version,"provider_status":401})).unwrap()).await
    }

    fn list(&self) -> crate::read_surface::ListScopedResult {
        self.surface
            .list_scoped(&self.caller, &serde_json::from_value(json!({})).unwrap())
            .unwrap()
    }
}

#[tokio::test]
async fn relay_own_worker_obeys_declaration_first_connect_and_source_switch() {
    let rig = Rig::new(false);
    rig.shared(ACCOUNT, Some(PEER));
    let result = rig.worker.look(SOURCE, Intent::Ensure, true).await;
    assert_eq!(result.status.reason, Some(Reason::NotDeclared));
    assert!(rig.relay.state.lock().unwrap().operations.is_empty());

    let rig = Rig::new(true);
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .reason,
        Some(Reason::Waiting)
    );
    assert_eq!(rig.relay.state.lock().unwrap().operations, ["status"]);
    rig.relay.state.lock().unwrap().off = true;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Ensure, true)
            .await
            .status
            .state,
        "off"
    );
    assert_eq!(
        rig.relay.state.lock().unwrap().operations,
        ["status", "status"]
    );
    rig.relay.state.lock().unwrap().off = false;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Ensure, true)
            .await
            .status
            .credential_id
            .as_deref(),
        Some(FIRST)
    );
}

#[tokio::test]
async fn relay_own_scope_hides_both_keys_off_and_watches_the_new_version_after_on() {
    let rig = Rig::new(true);
    rig.shared(ACCOUNT, Some(PEER));
    let old = rig.own(ACCOUNT, FIRST, KEY);
    assert!(
        matches!(rig.read(SOURCE.own_id()).await, GetOutcome::Err { error } if error.code == ReadError::NotFound)
    );
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .state,
        "own"
    );
    let before = rig.list();
    assert_eq!(before.credentials.len(), 2);
    let watched = |surface: &ReadSurface| {
        surface
            .watch_scoped(&rig.caller, &serde_json::from_value(json!({})).unwrap())
            .unwrap()
    };
    let on_view = watched(&rig.surface);
    assert!(matches!(
        rig.read(SOURCE.shared_id()).await,
        GetOutcome::Ok(_)
    ));
    assert!(
        matches!(rig.read(SOURCE.own_id()).await, GetOutcome::Ok(key) if key.record_version == old)
    );
    rig.relay.state.lock().unwrap().off = true;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Ensure, true)
            .await
            .status
            .state,
        "off"
    );
    let off_view = watched(&rig.surface);
    assert_ne!(on_view, off_view);
    assert!(rig.list().credentials.is_empty());
    for id in [SOURCE.own_id(), SOURCE.shared_id()] {
        assert!(
            matches!(rig.read(id).await, GetOutcome::Err { error } if error.code == ReadError::NotFound)
        );
        assert!(
            rig.store.get(id).is_ok(),
            "the operator still has the entry"
        );
    }
    rig.relay.state.lock().unwrap().off = false;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .state,
        "own"
    );
    assert_eq!(rig.list().credentials.len(), 2);
    let new_view = watched(&rig.surface);
    assert_ne!(on_view, new_view);
    assert_ne!(off_view, new_view);
    assert!(
        matches!(rig.read(SOURCE.own_id()).await, GetOutcome::Ok(key) if key.record_version > old && key.payload == payload_for(ACCOUNT, FIRST).as_bytes())
    );
}

#[tokio::test]
async fn relay_own_report_is_version_fenced_and_never_latches_needs_reauth() {
    let rig = Rig::new(true);
    rig.shared(ACCOUNT, Some(PEER));
    rig.own(ACCOUNT, FIRST, KEY);
    rig.worker.look(SOURCE, Intent::Background, true).await;
    let current = rig.store.get(SOURCE.own_id()).unwrap().record_version;
    let before_health = rig.store.health_snapshot().needs_reauth;
    assert_eq!(rig.report(current + 1).await, json!({"accepted":true}));
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .credential_id
            .as_deref(),
        Some(FIRST)
    );
    assert!(rig.relay.state.lock().unwrap().deleted.is_empty());
    assert_eq!(rig.report(current).await, json!({"accepted":true}));
    assert!(rig.store.get(SOURCE.own_id()).is_ok());
    assert_eq!(rig.store.health_snapshot().needs_reauth, before_health);
    assert_eq!(
        rig.store.relay_knowledge(SOURCE).unwrap().reported_version,
        Some(current)
    );
    // The stand-in will next mint a different id, even though the fixture row was seeded.
    rig.relay.state.lock().unwrap().minted = 1;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .credential_id
            .as_deref(),
        Some(NEXT)
    );
    assert_eq!(rig.relay.state.lock().unwrap().deleted, [FIRST]);
    assert_eq!(rig.report(current).await, json!({"accepted":true}));
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .credential_id
            .as_deref(),
        Some(NEXT)
    );
}

#[tokio::test]
async fn relay_own_worker_journals_before_post_and_revokes_a_lost_reply_before_minting_again() {
    let rig = Rig::new(true);
    rig.shared(ACCOUNT, Some(PEER));
    rig.relay.state.lock().unwrap().lose_mint_reply = true;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .reason,
        Some(Reason::Unreachable)
    );
    assert!(rig.store.relay_journal(SOURCE).unwrap().is_some());
    assert!(rig.store.get(SOURCE.own_id()).is_err());
    let result = rig
        .worker
        .look(SOURCE, Intent::Background, true)
        .await
        .status;
    assert_eq!(result.credential_id.as_deref(), Some(NEXT));
    assert_eq!(rig.store.relay_journal(SOURCE).unwrap(), None);
    let state = rig.relay.state.lock().unwrap();
    assert_eq!(state.deleted, [FIRST]);
    assert_eq!(
        state.operations,
        [
            "status",
            "challenge",
            "authorize",
            "post",
            "status",
            "delete",
            "challenge",
            "authorize",
            "post"
        ]
    );
    let diagnostic = format!(
        "{result:?} {} {:?}",
        serde_json::to_string(&result).unwrap(),
        rig.store.relay_entries(SOURCE).unwrap()
    );
    for secret in [PART, "ckwr_", "fixture-permit", ACCOUNT] {
        assert!(!diagnostic.contains(secret));
    }
}

#[tokio::test]
async fn relay_own_restored_foreign_parent_is_never_served_or_revoked_and_good_survives_restart() {
    let rig = Rig::new(true);
    rig.own(ACCOUNT, FIRST, PEER);
    assert!(rig.list().credentials.is_empty());
    assert!(
        matches!(rig.read(SOURCE.own_id()).await, GetOutcome::Err { error } if error.code == ReadError::NotFound)
    );
    rig.relay.state.lock().unwrap().minted = 1;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .credential_id
            .as_deref(),
        Some(NEXT)
    );
    assert!(rig.relay.state.lock().unwrap().deleted.is_empty());
    let mut restarted = ReadSurface::new(
        Arc::new(credentials_core::engine::RefreshEngine::new(
            Arc::clone(&rig.store),
            Vec::new(),
            Arc::new(crate::test_support::NoHttp),
        )),
        FetchLimiter::new(Caps::default()),
    );
    restarted.set_relay_machine_path_for_test(rig.path.clone());
    let params = serde_json::from_value(json!({"credential_id":SOURCE.own_id()})).unwrap();
    assert!(
        matches!(restarted.get_scoped(&rig.caller, &params).await, GetOutcome::Ok(key) if key.payload == payload_for(ACCOUNT, NEXT).as_bytes())
    );
}

#[tokio::test]
async fn relay_own_worker_does_not_remove_a_shared_entry_replaced_while_reading_status() {
    let rig = Rig::new(true);
    rig.own(ACCOUNT, FIRST, KEY);
    rig.shared(ACCOUNT, None);
    let store = Arc::clone(&rig.store);
    {
        let mut state = rig.relay.state.lock().unwrap();
        state.rows.retain(|row| row["id"] != SHARED);
        state.status_hook = Some(Box::new(move || {
            store
                .overwrite_unconditional_audited(
                    SOURCE.shared_id(),
                    &VaultRecord::new_static(
                        CredentialKind::Opaque,
                        "fixture",
                        payload_for(ACCOUNT, NEXT).into_bytes(),
                        None,
                    ),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        }));
    }
    rig.worker.look(SOURCE, Intent::Background, true).await;
    assert_eq!(
        rig.store.get(SOURCE.shared_id()).unwrap().payload.expose(),
        payload_for(ACCOUNT, NEXT).as_bytes()
    );
    assert!(rig.relay.state.lock().unwrap().deleted.is_empty());
}

#[tokio::test]
async fn relay_own_worker_keeps_foreign_shared_even_when_status_does_not_have_it() {
    let rig = Rig::new(true);
    rig.own(ACCOUNT, FIRST, KEY);
    rig.shared(OTHER_ACCOUNT, None);
    rig.relay
        .state
        .lock()
        .unwrap()
        .rows
        .retain(|row| row["id"] != SHARED);
    let result = rig.worker.look(SOURCE, Intent::Background, true).await;
    assert_eq!(result.status.state, "own");
    assert!(!result.status.shared && !result.unfinished);
    assert!(rig.store.get(SOURCE.shared_id()).is_ok());
    assert!(rig.relay.state.lock().unwrap().deleted.is_empty());
}

#[tokio::test]
async fn relay_own_worker_does_not_delete_on_unreadable_files_or_ambiguous_refusals() {
    let rig = Rig::new(true);
    rig.own(ACCOUNT, FIRST, KEY);
    let bytes = std::fs::read(&rig.path).unwrap();
    std::fs::write(&rig.path, &bytes[..bytes.len() / 2]).unwrap();
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .reason,
        Some(Reason::Unreachable)
    );
    assert!(rig.store.get(SOURCE.own_id()).is_ok());
    std::fs::write(&rig.path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&rig.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            rig.worker
                .look(SOURCE, Intent::Background, true)
                .await
                .status
                .reason,
            Some(Reason::Unreachable)
        );
        assert!(rig.store.get(SOURCE.own_id()).is_ok());
        std::fs::set_permissions(&rig.path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    for status in [401, 503] {
        rig.relay.state.lock().unwrap().status_error = Some(status);
        rig.worker.look(SOURCE, Intent::Replace, true).await;
        assert!(rig.store.get(SOURCE.own_id()).is_ok());
        let state = rig.relay.state.lock().unwrap();
        assert!(state.deleted.is_empty() && state.minted == 0);
    }
    std::fs::remove_file(&rig.path).unwrap();
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .reason,
        Some(Reason::NoAccount)
    );
    assert!(matches!(
        rig.store.get(SOURCE.own_id()),
        Err(StoreOpError::NotFound)
    ));

    let rig = Rig::new(true);
    rig.own(ACCOUNT, FIRST, KEY);
    rig.relay.state.lock().unwrap().removed = true;
    assert_eq!(
        rig.worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status
            .reason,
        Some(Reason::NoAccount)
    );
    assert!(matches!(
        rig.store.get(SOURCE.own_id()),
        Err(StoreOpError::NotFound)
    ));
    assert!(rig.relay.state.lock().unwrap().deleted.is_empty());
}

#[tokio::test]
async fn relay_own_scoped_wire_recording() {
    let rig = Rig::new(true);
    rig.shared(ACCOUNT, Some(PEER));
    rig.own(ACCOUNT, FIRST, KEY);
    let sql = rusqlite::Connection::open(&rig.db).unwrap();
    for (id, incarnation) in [
        (SOURCE.shared_id(), "11".repeat(16)),
        (SOURCE.own_id(), "22".repeat(16)),
    ] {
        sql.execute(
            "UPDATE credentials SET incarnation = ?2 WHERE credential_id = ?1",
            (id, incarnation),
        )
        .unwrap();
    }
    drop(sql);
    let mut recording = String::new();
    for (label, off) in [("on", false), ("off", true), ("on-again", false)] {
        rig.relay.state.lock().unwrap().off = off;
        let status = rig
            .worker
            .look(SOURCE, Intent::Background, true)
            .await
            .status;
        assert_eq!(status.state, if off { "off" } else { "own" });
        let list = serde_json::to_string(&rig.list()).unwrap();
        let own = serde_json::to_string(&rig.read(SOURCE.own_id()).await).unwrap();
        let shared = serde_json::to_string(&rig.read(SOURCE.shared_id()).await).unwrap();
        recording.push_str(&format!(
            "{}\n",
            json!({"name": label, "list": list, "own_read": own, "shared_read": shared})
        ));
    }
    let current = rig.store.get(SOURCE.own_id()).unwrap().record_version;
    assert_eq!(current, 2);
    recording.push_str(&format!(
        "{}\n",
        json!({"name":"report","reply":rig.report(current).await.to_string()})
    ));
    const RELATIVE: &str = "../credentials-module/tests/fixtures/relay-own-key-v1/scoped.jsonl";
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::write(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(RELATIVE),
            &recording,
        )
        .unwrap();
    } else {
        assert_eq!(
            recording,
            include_str!("../../credentials-module/tests/fixtures/relay-own-key-v1/scoped.jsonl")
        );
    }
}

#[tokio::test]
async fn relay_own_background_looks_make_at_most_two_keys_an_hour_and_a_person_can_always() {
    let rig = Rig::new(true);
    rig.shared(ACCOUNT, Some(PEER));
    let result = rig.worker.look(SOURCE, Intent::Background, false).await;
    assert_eq!(result.status.reason, Some(Reason::Waiting));
    assert!(result.unfinished && !result.made);
    assert_eq!(rig.relay.state.lock().unwrap().operations, ["status"]);
    let result = rig.worker.look(SOURCE, Intent::Background, true).await;
    assert_eq!(result.status.credential_id.as_deref(), Some(FIRST));
    assert!(result.made);
}

#[tokio::test(start_paused = true)]
async fn relay_own_schedule_counts_only_keys_of_the_last_hour() {
    let own = || Outcome::done(Status::own(SOURCE, false, FIRST), false);
    let mut schedule = Schedule::new();
    for _ in 0..2 {
        assert!(schedule.may_make(Intent::Background));
        schedule.finish(&Outcome {
            made: true,
            ..own()
        });
        schedule.finish(&own());
        tokio::time::advance(Duration::from_secs(60)).await;
    }
    assert!(!schedule.may_make(Intent::Background));
    assert!(schedule.may_make(Intent::Ensure) && schedule.may_make(Intent::Replace));
    tokio::time::advance(HOUR - Duration::from_secs(120)).await;
    assert!(schedule.may_make(Intent::Background));
}

#[tokio::test(start_paused = true)]
async fn relay_own_schedule_lets_a_person_ask_after_a_failure_but_not_before_the_service_allows() {
    let wait = |schedule: &Schedule| schedule.due.duration_since(Instant::now());
    let failed = |ms| Outcome::failed(SOURCE, false, Failure::Retry(ms));
    let mut schedule = Schedule::new();
    for _ in 0..12 {
        schedule.finish(&failed(None));
        assert!(!schedule.person_waits());
    }
    assert!(wait(&schedule) <= HOUR && wait(&schedule) >= HOUR / 2);
    // A reason to look sooner doesn't end the pause after failures.
    schedule.wake();
    assert!(wait(&schedule) >= HOUR / 2);

    schedule.finish(&failed(Some(120_000)));
    assert!(schedule.person_waits());
    tokio::time::advance(Duration::from_secs(121)).await;
    assert!(!schedule.person_waits());
    schedule.finish(&failed(Some(u64::MAX)));
    assert!(wait(&schedule) <= DAY);
}

#[tokio::test(start_paused = true)]
async fn relay_own_schedule_looks_daily_and_hourly_only_for_a_day_after_a_removal() {
    let wait = |schedule: &Schedule| schedule.due.duration_since(Instant::now());
    let done = |unfinished| Outcome::done(Status::own(SOURCE, true, FIRST), unfinished);
    let mut schedule = Schedule::new();
    schedule.finish(&done(false));
    assert!(wait(&schedule) >= DAY);
    schedule.finish(&done(true));
    assert!(wait(&schedule) >= HOUR && wait(&schedule) < DAY / 2);
    schedule.computer_removed();
    assert!(wait(&schedule).is_zero());
    schedule.finish(&done(false));
    assert!(wait(&schedule) < DAY / 2);
    tokio::time::advance(DAY).await;
    schedule.finish(&done(false));
    assert!(wait(&schedule) >= DAY);
}

#[tokio::test]
async fn relay_own_status_follows_the_declaration_of_this_moment() {
    for declared in [false, true] {
        let rig = Rig::new(declared);
        rig.own(ACCOUNT, FIRST, KEY);
        rig.store
            .relay_observe_switch(
                SOURCE,
                rig.store.relay_entries(SOURCE).unwrap()[0].as_ref(),
                true,
                false,
                NOW,
            )
            .unwrap();
        let status = local_status(
            Arc::clone(&rig.store),
            rig.worker.local().await,
            SOURCE,
            Some(Reason::NotDeclared),
        )
        .await;
        assert_eq!(status.state, if declared { "off" } else { "none" });
    }
    let rig = Rig::new(true);
    let last = Some(Reason::NotDeclared);
    let local = rig.worker.local().await;
    let status = local_status(Arc::clone(&rig.store), local, SOURCE, last).await;
    assert_eq!(status.reason, Some(Reason::Waiting));
}
