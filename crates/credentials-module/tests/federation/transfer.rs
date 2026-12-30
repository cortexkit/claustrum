//! Sealed static-key transfers between two (sometimes three) real vaults.
//!
//! A is the sender and B the receiver unless a test says otherwise. Each is a real
//! store with its own transfer key and self id. A's `Transfers` sends through A's
//! outbound client to the callosum stand-in, and a handler on the stand-in hands each
//! `federation.transfer_deliver` to B's real `HomeVault` as the attested member A, so a
//! send crosses a real route, is sealed by one vault and opened by the other. B's own
//! callosum lookups (A's pairing, A's announced key) go through B's outbound client to
//! the same stand-in.
//!
//! Tests that need an envelope no honest sender would make (an ineligible body, a
//! reused transfer id, a body for a third vault) seal it by hand with the sender's real
//! transfer key and hand it to the receiver's `HomeVault::serve` directly, which is the
//! same entry point the route reaches.
//!
//! Setup uses the store APIs directly: the admin verbs (`transfer init`, `member
//! grant`, `transfer send|accept|reject`) that will call into these paths are not in
//! this crate's CLI yet.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use claustrum_daemon::test_access::federation::ingress::OP_TRANSFER_DELIVER;
use claustrum_daemon::test_access::federation::transfer::{
    AcceptReport, DeliveryReply, TransferAad, Transfers, TRANSFER_INFO,
};
use claustrum_daemon::test_access::federation::{HomeAnswer, HomeVault};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::federation::{
    IncomingTransferState, MemberGrantOperation, MemberGrantSelector, OutgoingTransferState,
    VAULT_TRANSFER_ID,
};
use credentials_core::record::{CredentialKind, RecordState, VaultRecord};
use credentials_core::store::{EncryptedStore, SetCategoryMode, SetProvidersMode};
use serde_json::{json, Value};

use crate::support::{
    answer_on_test_runtime, poll_once, resolved_after_advance, wait_for_signal, wall_ms, Held,
    HomeStore, Ledger, Reply, Responder, TwoVaults, VaultFixture,
};

const API_ID: &str = "apikey:openai";
const PAIR_A: &str = "pair-a";
const PAIR_C: &str = "pair-c";
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const C_FINGERPRINT: &str = "cc00cc00cc00cc00cc00cc00cc00cc00";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn audit_count(store: &EncryptedStore, op: AuditOp) -> usize {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == op.as_str())
        .count()
}

fn refused_code(reply: &DeliveryReply) -> &str {
    reply.code()
}

/// The `error.code` of a reply body, or its `state`.
fn answer(home_answer: HomeAnswer) -> String {
    match home_answer {
        HomeAnswer::Reply(body) => body
            .get("state")
            .and_then(Value::as_str)
            .or_else(|| body["error"]["code"].as_str())
            .unwrap_or("?")
            .to_string(),
        HomeAnswer::InvalidParams(detail) => format!("invalid_params:{detail}"),
    }
}

// ---------------------------------------------------------------------------------
// One vault
// ---------------------------------------------------------------------------------

/// One member's vault: its store, its transfer key, its home side (which receives
/// deliveries) and its transfer admin ops, on a clock offset from real time.
struct Vault {
    member: String,
    home_store: HomeStore,
    pem: String,
    public: Vec<u8>,
    home: Arc<HomeVault>,
    transfers: Transfers,
    clock_offset: Arc<AtomicI64>,
    store_path: std::path::PathBuf,
}

impl Vault {
    /// Open the vault over `fixture`'s data directory. On first open the transfer key
    /// is created and the self id set, as `transfer init --self` does.
    fn open(fixture: &VaultFixture, first: bool, budget: Duration) -> Self {
        let home_store = HomeStore::open(&fixture.data_dir);
        let store = Arc::clone(&home_store.store);
        if first {
            let pem = credentials_core::kem::generate_key().expect("transfer key");
            store
                .create_audited(
                    VAULT_TRANSFER_ID,
                    &VaultRecord::new_static(
                        CredentialKind::KemKey,
                        "operator",
                        pem.into_bytes(),
                        None,
                    ),
                    AuditCtx::admin(AuditOp::Put),
                )
                .expect("transfer init");
            store
                .set_federation_self_member_audited(
                    &fixture.member.member_id,
                    AuditCtx::admin(AuditOp::FederationSelfSet),
                )
                .expect("self id");
        }
        let pem = String::from_utf8(
            store
                .get(VAULT_TRANSFER_ID)
                .unwrap()
                .payload
                .expose()
                .to_vec(),
        )
        .unwrap();
        let (public, _) = credentials_core::kem::public_half(&pem).unwrap();
        let home = HomeVault::new(Arc::clone(&home_store.engine));
        assert!(home.attach_outbound(fixture.outbound.clone()));
        let clock_offset = Arc::new(AtomicI64::new(0));
        let offset = Arc::clone(&clock_offset);
        let transfers = Transfers::new(Arc::clone(&store))
            .with_clock(Arc::new(move || wall_ms() + offset.load(Ordering::SeqCst)))
            .with_budget(budget);
        assert!(transfers.attach_outbound(fixture.outbound.clone()));
        Self {
            member: fixture.member.member_id.clone(),
            home_store,
            pem,
            public,
            home: Arc::new(home),
            transfers,
            clock_offset,
            store_path: fixture.store_path(),
        }
    }

    fn store(&self) -> &EncryptedStore {
        &self.home_store.store
    }

    fn key_id(&self) -> String {
        credentials_core::kem::public_half(&self.pem).unwrap().1
    }

    fn advance(&self, ms: i64) {
        self.clock_offset.fetch_add(ms, Ordering::SeqCst);
    }

    fn incoming(&self) -> Vec<credentials_core::federation::IncomingTransfer> {
        self.store().list_incoming_transfers().unwrap()
    }

    fn pending(&self) -> usize {
        self.incoming()
            .iter()
            .filter(|row| row.state == IncomingTransferState::Pending)
            .count()
    }

    /// Re-read the transfer key after a recovery replaced it.
    fn reload_key(&mut self) {
        self.pem = String::from_utf8(
            self.store()
                .get(VAULT_TRANSFER_ID)
                .unwrap()
                .payload
                .expose()
                .to_vec(),
        )
        .unwrap();
        self.public = credentials_core::kem::public_half(&self.pem).unwrap().0;
    }

    /// `transfer init --replace` after the key is found off `Active` (forced through
    /// the test-only store hook), then re-read the new key.
    fn recover_key(&mut self) -> credentials_core::federation::TransferKeyRecovery {
        assert!(self
            .store()
            .force_vault_transfer_key_state_for_test(RecordState::NeedsReauth)
            .unwrap());
        let recovery = self
            .transfers
            .replace_transfer_key("route-admin")
            .expect("recovery off Active");
        self.reload_key();
        recovery
    }

    /// Hand-seal `body` from this vault to `to` under `transfer_id`, as delivery params.
    fn hand_seal(&self, to: &Vault, transfer_id: &str, credential_id: &str, body: &Value) -> Value {
        self.hand_seal_with(to, transfer_id, credential_id, body, TRANSFER_INFO)
    }

    fn hand_seal_with(
        &self,
        to: &Vault,
        transfer_id: &str,
        credential_id: &str,
        body: &Value,
        info: &[u8],
    ) -> Value {
        let aad = TransferAad {
            transfer_id: transfer_id.to_string(),
            credential_id: credential_id.to_string(),
            sender: self.member.clone(),
            receiver: to.member.clone(),
            recipient_key_id: to.key_id(),
        };
        self.hand_seal_aad(to, &aad, body, info)
    }

    fn hand_seal_aad(&self, to: &Vault, aad: &TransferAad, body: &Value, info: &[u8]) -> Value {
        let aad = serde_json::to_string(aad).unwrap();
        let (enc, ciphertext) = credentials_core::kem::seal_auth(
            &self.pem,
            &to.public,
            &serde_json::to_vec(body).unwrap(),
            info,
            aad.as_bytes(),
        )
        .expect("hand seal");
        let b64 = base64::engine::general_purpose::STANDARD;
        json!({ "enc": b64.encode(enc), "ciphertext": b64.encode(ciphertext), "aad": aad })
    }
}

/// A transfer body exactly as an honest sender builds one, which a test then bends.
fn body(credential_id: &str, kind: &str, payload: &[u8]) -> Value {
    json!({
        "version": 1,
        "credential_id": credential_id,
        "kind": kind,
        "payload": base64::engine::general_purpose::STANDARD.encode(payload),
        "categories": ["ops-secrets"],
        "identity": {},
        "provider_ids": ["openai"],
        "detected_plan": null,
        "expires_at_ms": null,
    })
}

/// A distinct transfer id per index.
fn tid(index: u32) -> String {
    format!("{:032x}", 0xabc000 + index)
}

// ---------------------------------------------------------------------------------
// Scripted deliveries
// ---------------------------------------------------------------------------------

/// What the stand-in does with one delivery, when a test does not want B's answer.
#[derive(Clone, Debug)]
enum Step {
    /// B's real answer.
    Forward,
    /// B processes the delivery, then the reply is lost: the lost acknowledgement.
    ForwardThenDrop(Held),
    /// The receiver is never reached: callosum refuses with this class.
    Unreachable(&'static str),
}

type Script = Arc<Mutex<VecDeque<Step>>>;

/// B's handler for `federation.transfer_deliver`: the next scripted step, or B's answer
/// as the attested `sender`, computed on `test_runtime` (see [`answer_on_test_runtime`]).
fn deliver_responder(
    home: Arc<HomeVault>,
    sender: String,
    script: Script,
    test_runtime: tokio::runtime::Handle,
) -> Responder {
    Responder(Arc::new(move |params: Value| {
        let step = script.lock().unwrap().pop_front().unwrap_or(Step::Forward);
        let home = Arc::clone(&home);
        let sender = sender.clone();
        let test_runtime = test_runtime.clone();
        Box::pin(async move {
            match step {
                Step::Unreachable(code) => Reply::RouteRefusal(code.into()),
                Step::Forward | Step::ForwardThenDrop(_) => {
                    let reply = answer_on_test_runtime(&test_runtime, async move {
                        match home.serve(&sender, OP_TRANSFER_DELIVER, &params).await {
                            HomeAnswer::Reply(body) => Reply::Ok(body),
                            HomeAnswer::InvalidParams(_) => {
                                Reply::RouteRefusal("invalid_params".into())
                            }
                        }
                    })
                    .await;
                    match step {
                        Step::ForwardThenDrop(held) => Reply::Hold(held),
                        _ => reply,
                    }
                }
            }
        })
    }))
}

// ---------------------------------------------------------------------------------
// The rig
// ---------------------------------------------------------------------------------

// These tests exercise transfer outcomes over real sockets on another runtime.
// Leave ample time for scheduling and SQLite; deadline tests choose their own budget.
const RIG_TRANSFER_BUDGET: Duration = Duration::from_secs(10 * 60);

struct Rig {
    root: credentials_core::test_support::TestTempDir,
    vaults: TwoVaults,
    a: Vault,
    b: Vault,
    script: Script,
}

impl Rig {
    async fn new(tag: &str) -> Self {
        let root = crate::support::temp_root(tag);
        let vaults = TwoVaults::new(&root).await;
        let a = Vault::open(&vaults.a, true, RIG_TRANSFER_BUDGET);
        let b = Vault::open(&vaults.b, true, RIG_TRANSFER_BUDGET);
        vaults
            .callosum
            .announce_peer_key(&a.member, &hex(&a.public));
        vaults
            .callosum
            .announce_peer_key(&b.member, &hex(&b.public));
        vaults.callosum.set_pairing(&a.member, Some(PAIR_A));
        b.store()
            .create_member_grant_audited(
                &a.member,
                MemberGrantOperation::TransferDeliver,
                &MemberGrantSelector::None,
                PAIR_A,
            )
            .expect("transfer_deliver grant");
        let script: Script = Arc::default();
        let rig = Self {
            root,
            vaults,
            a,
            b,
            script,
        };
        rig.route_deliveries();
        rig
    }

    fn sender_with_budget(&self, budget: Duration) -> Transfers {
        let sender = Transfers::new(Arc::clone(&self.a.home_store.store)).with_budget(budget);
        assert!(sender.attach_outbound(self.vaults.a.outbound.clone()));
        sender
    }

    /// Point the stand-in's `federation.transfer_deliver` at B's home, as member A.
    fn route_deliveries(&self) {
        self.vaults.callosum.answer(
            crate::support::TARGET_MODULE,
            OP_TRANSFER_DELIVER,
            Reply::Handler(deliver_responder(
                Arc::clone(&self.b.home),
                self.a.member.clone(),
                Arc::clone(&self.script),
                tokio::runtime::Handle::current(),
            )),
        );
    }

    /// Script one callosum lookup to fail as callosum says "not ready".
    fn stall_lookup(&self, method: &str) {
        self.vaults.callosum.answer(
            crate::support::TARGET_MODULE,
            method,
            Reply::RouteRefusal("fed_not_ready".into()),
        );
    }

    /// Undo [`Self::stall_lookup`]: forget every scripted answer, then route deliveries
    /// again (the lookups fall back to the recorded pairings and keys).
    fn heal_lookups(&self) {
        self.vaults.callosum.forget_answers();
        self.route_deliveries();
    }

    fn then(&self, step: Step) {
        self.script.lock().unwrap().push_back(step);
    }

    /// A static API key on A, with categories and provider ids that differ from the
    /// catalog defaults, so a test can tell the body's apart from a fresh record's.
    fn api_key_on_a(&self, id: &str, secret: &[u8]) {
        let store = self.a.store();
        store
            .create(
                id,
                &VaultRecord::new_static(CredentialKind::ApiKey, "operator", secret.to_vec(), None),
            )
            .expect("create api key");
        store
            .set_categories_audited(
                id,
                SetCategoryMode::Set,
                &["ops-secrets".to_string()],
                AuditCtx::admin(AuditOp::SetCategory),
            )
            .unwrap();
        store
            .set_providers_audited(
                id,
                SetProvidersMode::Set,
                &["openai".to_string(), "azure".to_string()],
                AuditCtx::admin(AuditOp::SetProviders),
            )
            .unwrap();
    }

    /// Every `federation.transfer_deliver` params the stand-in received, in order.
    fn deliveries(&self) -> Vec<Value> {
        self.vaults
            .callosum
            .ledger()
            .into_iter()
            .filter_map(|row| match row {
                Ledger::Request { method, params, .. } if method == OP_TRANSFER_DELIVER => {
                    Some(params)
                }
                _ => None,
            })
            .collect()
    }

    async fn serve_b(&self, from: &str, params: &Value) -> String {
        answer(self.b.home.serve(from, OP_TRANSFER_DELIVER, params).await)
    }

    /// Restart A: everything in memory is dropped and A's store is opened again.
    fn restart_a(self) -> Self {
        let Rig {
            root,
            vaults,
            a,
            b,
            script,
        } = self;
        drop(a);
        let a = Vault::open(&vaults.a, false, RIG_TRANSFER_BUDGET);
        Rig {
            root,
            vaults,
            a,
            b,
            script,
        }
    }

    /// A third vault, C, paired and granted `transfer_deliver` on B, with its key
    /// announced.
    fn vault_c(&self) -> (VaultFixture, Vault) {
        let fixture =
            VaultFixture::new(&self.root, "vault-c", C_FINGERPRINT, &self.vaults.callosum);
        let c = Vault::open(&fixture, true, RIG_TRANSFER_BUDGET);
        self.vaults
            .callosum
            .announce_peer_key(&c.member, &hex(&c.public));
        self.vaults.callosum.set_pairing(&c.member, Some(PAIR_C));
        self.b
            .store()
            .create_member_grant_audited(
                &c.member,
                MemberGrantOperation::TransferDeliver,
                &MemberGrantSelector::None,
                PAIR_C,
            )
            .unwrap();
        (fixture, c)
    }
}

// ---------------------------------------------------------------------------------
// Send, deliver, accept
// ---------------------------------------------------------------------------------

#[tokio::test]
async fn sync_change_sets_transfer_replace_refuses_only_a_synced_target() {
    use credentials_core::store::{SyncApplyOutcome, SyncReadContext};
    for synced in [false, true] {
        let rig = Rig::new(if synced {
            "transfer-replace-synced"
        } else {
            "transfer-replace-local"
        })
        .await;
        rig.api_key_on_a(API_ID, b"fixture-incoming-value");
        let store = rig.b.store();
        store
            .create(
                API_ID,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"fixture-existing-value".to_vec(),
                    None,
                ),
            )
            .unwrap();
        if synced {
            let owner = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            let list = json!({"kind":"list","generation":"1","items":[],"notes":[],
                "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});
            assert_eq!(
                store
                    .apply_verified_sync_list(
                        &SyncReadContext {
                            fingerprint: owner,
                            stream_key: "fixture",
                            writer_box: owner,
                            own_box: "cccccccccccccccccccccccccccccccc",
                            generation: 1,
                        },
                        &serde_json::to_vec(&list).unwrap()
                    )
                    .unwrap(),
                SyncApplyOutcome::Applied
            );
        }
        let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
        let audit = store.audit_tip().unwrap();
        let accepted = rig
            .b
            .transfers
            .accept(&sent.transfer_id, &rig.a.member, true)
            .await;
        if synced {
            let refusal = accepted.unwrap_err();
            assert_eq!((refusal.code, refusal.class), ("not_found", "permanent"));
            assert_eq!(rig.b.transfers.receive().unwrap().len(), 1);
            assert_eq!(store.audit_tip().unwrap(), audit);
            assert_eq!(
                store.get(API_ID).unwrap().payload.expose(),
                b"fixture-existing-value"
            );
        } else {
            assert!(matches!(
                accepted.unwrap(),
                AcceptReport::Accepted {
                    record_version: 2,
                    ..
                }
            ));
            assert_eq!(
                store.get(API_ID).unwrap().payload.expose(),
                b"fixture-incoming-value"
            );
        }
    }
}

/// An API key sent A to B exists on B only after accept, with its id, the body's
/// categories (not the catalog defaults) and its provider ids; each side audits once.
#[tokio::test]
async fn an_api_key_sent_a_to_b_exists_on_b_only_after_accept() {
    let rig = Rig::new("transfer-happy").await;
    rig.api_key_on_a(API_ID, b"sk-transfer-secret");

    let sent = rig
        .a
        .transfers
        .send(API_ID, &rig.b.member)
        .await
        .expect("send");
    assert_eq!(
        sent.reply,
        DeliveryReply::State(IncomingTransferState::Pending)
    );
    assert!(sent.row_kept, "a pending reply keeps the outgoing row");
    assert_eq!(sent.credential_id, API_ID);
    assert_eq!(sent.receiver, rig.b.member);
    assert!(
        rig.b.store().get(API_ID).is_err(),
        "nothing exists before accept"
    );

    let waiting = rig.b.transfers.receive().unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].sender_member, rig.a.member);
    assert_eq!(waiting[0].transfer_id, sent.transfer_id);
    assert_eq!(waiting[0].credential_id, API_ID);
    assert_eq!(waiting[0].kind, "api_key");
    assert_eq!(waiting[0].categories, vec!["ops-secrets".to_string()]);

    let accepted = rig
        .b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .expect("accept");
    assert_eq!(
        accepted,
        AcceptReport::Accepted {
            credential_id: API_ID.to_string(),
            record_version: 1,
            pins: Default::default(),
        }
    );
    let record = rig.b.store().get(API_ID).unwrap();
    assert_eq!(record.payload.expose(), b"sk-transfer-secret");
    assert_eq!(record.kind, CredentialKind::ApiKey);
    assert_eq!(record.source, "transfer");
    assert_eq!(
        rig.b.store().categories(API_ID).unwrap(),
        vec!["ops-secrets".to_string()],
        "the body's categories, not the catalog's llm-provider default"
    );
    assert_eq!(
        rig.b.store().provider_ids(API_ID).unwrap(),
        vec!["azure".to_string(), "openai".to_string()]
    );
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 1);

    // The sender learns the outcome on its next resume and drops its row.
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Accepted)
    );
    assert!(!resumed.row_kept);
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .is_none());
    assert!(rig.a.store().verify_audit_chain().is_ok());
    assert!(rig.b.store().verify_audit_chain().is_ok());
}

/// A Cloudflare key is useless without its account id, so a transfer has to carry it.
#[tokio::test]
async fn a_transferred_cloudflare_key_keeps_its_account_id() {
    const ID: &str = "apikey:cloudflare-workers-ai";
    const ACCOUNT: &str = "0123456789abcdef0123456789abcdef";
    let rig = Rig::new("transfer-account-id").await;
    let record = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "operator",
        b"cf-transfer-secret".to_vec(),
        None,
    )
    .with_identity(credentials_core::record::RecordIdentity {
        account_id: Some(ACCOUNT.into()),
        ..Default::default()
    });
    rig.a.store().create(ID, &record).unwrap();
    let sent = rig.a.transfers.send(ID, &rig.b.member).await.expect("send");
    rig.b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .expect("accept");
    let received = rig.b.store().get(ID).unwrap();
    assert_eq!(received.identity.account_id.as_deref(), Some(ACCOUNT));
}

/// A terminal reply whose row the sender cannot delete is reported as still kept:
/// the row is there, and resume can deliver it again.
#[tokio::test]
async fn a_failed_cleanup_after_a_terminal_reply_reports_the_row_as_kept() {
    let rig = Rig::new("transfer-cleanup-failure").await;
    rig.api_key_on_a(API_ID, b"sk-transfer-secret");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap();
    let conn = rusqlite::Connection::open(&rig.a.store_path).unwrap();
    conn.execute_batch("CREATE TRIGGER fail_cleanup BEFORE DELETE ON outgoing_transfers BEGIN SELECT RAISE(ABORT, 'cleanup failed'); END;").unwrap();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Accepted)
    );
    assert!(resumed.row_kept, "the row could not be deleted");
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .is_some());
    conn.execute_batch("DROP TRIGGER fail_cleanup").unwrap();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert!(!resumed.row_kept);
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .is_none());
}

/// Dedup runs before open: an accepted envelope delivered again as a new delivery is
/// answered from the dedup on (sender, body hash) before anything is opened:
/// `accepted`, with no pending row, no record change and no second `transfer_in`.
#[tokio::test]
async fn replaying_an_accepted_envelope_as_a_new_delivery_answers_accepted_and_writes_nothing() {
    let rig = Rig::new("transfer-replay").await;
    rig.api_key_on_a(API_ID, b"sk-replay");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap();
    let envelope = rig.deliveries().pop().expect("the delivered envelope");
    let version = rig.b.store().get(API_ID).unwrap().record_version;

    assert_eq!(rig.serve_b(&rig.a.member, &envelope).await, "accepted");
    assert_eq!(rig.b.pending(), 0, "no pending row");
    assert_eq!(rig.b.incoming().len(), 1, "no second entry of any kind");
    assert_eq!(rig.b.store().get(API_ID).unwrap().record_version, version);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
}

/// A same-hash resend after the sender's grant is revoked answers the uniform
/// `not_found`, and the sender drops its row.
#[tokio::test]
async fn identical_delivery_waiting_for_a_key_answers_the_concurrent_rejection() {
    let rig = Rig::new("transfer-decided-during-key-lookup").await;
    let transfer_id = tid(1);
    let payload = body(API_ID, "api_key", b"test-record");
    let envelope = rig.a.hand_seal(&rig.b, &transfer_id, API_ID, &payload);
    let key_lookup = Held::new();
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Hold(key_lookup.clone()),
    );
    let mut delayed = Box::pin(rig.serve_b(&rig.a.member, &envelope));
    key_lookup.arrived_before(&mut delayed).await;
    rig.heal_lookups();
    assert_eq!(rig.serve_b(&rig.a.member, &envelope).await, "pending");
    assert_eq!(
        rig.b.transfers.reject(&transfer_id, &rig.a.member).unwrap(),
        IncomingTransferState::Rejected,
    );
    key_lookup.release(Reply::Ok(json!({"peers": [{
        "fingerprint": rig.a.member.split_once(':').unwrap().1,
        "key_record": {"keys": {"vault_transfer_x25519": {"pub": hex(&rig.a.public), "version": "1"}}},
    }]})));
    assert_eq!(delayed.await, "rejected");
    assert_eq!(rig.serve_b(&rig.a.member, &envelope).await, "rejected");
    let different = rig.a.hand_seal(
        &rig.b,
        &transfer_id,
        API_ID,
        &body(API_ID, "api_key", b"different"),
    );
    assert_eq!(
        rig.serve_b(&rig.a.member, &different).await,
        "transfer_conflict"
    );
}

#[tokio::test]
async fn a_same_hash_resend_after_the_grant_is_revoked_answers_not_found() {
    let rig = Rig::new("transfer-revoked").await;
    rig.api_key_on_a(API_ID, b"sk-revoked");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.b
        .store()
        .revoke_member_grant_audited(
            &rig.a.member,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
        )
        .unwrap();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(refused_code(&resumed.reply), "not_found");
    assert!(!resumed.row_kept);
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .is_none());
}

/// Send commits before delivery: a fault between the outgoing insert and the
/// `transfer_out` write leaves neither, and nothing is delivered.
#[tokio::test]
async fn a_fault_between_the_outgoing_insert_and_transfer_out_sends_nothing() {
    let rig = Rig::new("transfer-commit-fault").await;
    rig.api_key_on_a(API_ID, b"sk-fault");
    let faulty = rig
        .sender_with_budget(RIG_TRANSFER_BUDGET)
        .with_commit_fault(Arc::new(|| true));
    let refused = faulty.send(API_ID, &rig.b.member).await.unwrap_err();
    assert_eq!(refused.code, "store_error");
    assert!(rig.a.store().list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 0);
    assert!(rig.deliveries().is_empty(), "nothing was sent");
    assert!(rig.b.incoming().is_empty());
}

/// Send commits before delivery: a crash after the commit and before delivery, then
/// `--resume`: exactly one `transfer_out`, one pending row on the receiver, and the
/// bytes delivered are the ones committed.
#[tokio::test]
async fn a_crash_after_the_commit_then_resume_yields_one_transfer_out_and_one_pending_row() {
    let rig = Rig::new("transfer-crash").await;
    rig.api_key_on_a(API_ID, b"sk-crash");
    // The delivery never reaches B: the shape of a crash between commit and delivery,
    // as far as anything outside A can tell.
    rig.then(Step::Unreachable("fed_target_unavailable"));
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    assert!(sent.row_kept);
    assert_eq!(refused_code(&sent.reply), "home_unreachable");
    assert!(rig.b.incoming().is_empty());
    let committed = rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .unwrap();

    let rig = rig.restart_a();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Pending)
    );
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 1);
    assert_eq!(rig.b.pending(), 1);
    let b64 = base64::engine::general_purpose::STANDARD;
    for delivered in rig.deliveries() {
        assert_eq!(delivered["enc"], b64.encode(&committed.sealed.enc));
        assert_eq!(
            delivered["ciphertext"],
            b64.encode(&committed.sealed.ciphertext)
        );
        assert_eq!(
            delivered["aad"],
            String::from_utf8(committed.sealed.aad.clone()).unwrap()
        );
    }
    assert_eq!(
        rig.deliveries().len(),
        2,
        "the refused attempt and the resume"
    );
}

/// The lost acknowledgement, step by step.
#[tokio::test]
async fn a_lost_acknowledgement_resolves_stepwise_through_resume_and_accept() {
    let rig = Rig::new("transfer-lost-ack").await;
    rig.api_key_on_a(API_ID, b"sk-lost-ack");

    // Deliver with the reply dropped: one pending row, one transfer_out, no transfer_in.
    let lost_ack = Held::new();
    rig.then(Step::ForwardThenDrop(lost_ack.clone()));
    let budget = Duration::from_secs(3);
    let sender = rig.sender_with_budget(budget);
    let to = rig.b.member.clone();
    tokio::time::pause();
    let mut send = tokio::spawn(async move { sender.send(API_ID, &to).await });
    lost_ack.arrived_before(&mut send).await;
    let sent = resolved_after_advance(send, budget + Duration::from_millis(1))
        .await
        .unwrap();
    tokio::time::resume();
    assert_eq!(refused_code(&sent.reply), "home_unreachable");
    assert!(sent.row_kept);
    assert_eq!(rig.b.pending(), 1);
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 0);

    // --resume: pending, counts unchanged.
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Pending)
    );
    assert!(resumed.row_kept);
    assert_eq!(rig.b.pending(), 1);
    assert_eq!(rig.b.incoming().len(), 1);
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 0);

    // accept: the entry is accepted, one transfer_in.
    rig.b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap();
    let entry = rig
        .b
        .store()
        .incoming_transfer(&rig.a.member, &sent.transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(entry.state, IncomingTransferState::Accepted);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);

    // --resume: accepted, A's outgoing row deleted, counts unchanged.
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Accepted)
    );
    assert!(!resumed.row_kept);
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .is_none());
    assert_eq!(rig.b.incoming().len(), 1);
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
    // A resume of the deleted row says so.
    let gone = rig.a.transfers.resume(&sent.transfer_id).await.unwrap_err();
    assert_eq!(gone.code, "transfer_gone");
}

/// Same transfer id with a different hash is `transfer_conflict`, with no row.
#[tokio::test]
async fn the_same_transfer_id_with_a_different_hash_is_a_conflict() {
    let rig = Rig::new("transfer-conflict").await;
    let first = rig
        .a
        .hand_seal(&rig.b, &tid(1), API_ID, &body(API_ID, "api_key", b"one"));
    let second = rig
        .a
        .hand_seal(&rig.b, &tid(1), API_ID, &body(API_ID, "api_key", b"two"));
    assert_eq!(rig.serve_b(&rig.a.member, &first).await, "pending");
    assert_eq!(
        rig.serve_b(&rig.a.member, &second).await,
        "transfer_conflict"
    );
    assert_eq!(rig.b.incoming().len(), 1);
}

/// Expiry: a same-hash resend of an expired transfer answers `transfer_expired` (the
/// sender drops its row), and a resend of an accepted transfer after the expiry sweep
/// still answers `accepted`.
#[tokio::test]
async fn expiry_answers_transfer_expired_but_an_accepted_resend_stays_accepted() {
    let rig = Rig::new("transfer-expiry").await;
    rig.api_key_on_a(API_ID, b"sk-expiry");
    rig.api_key_on_a("apikey:anthropic", b"sk-accepted");
    let expiring = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    let accepted = rig
        .a
        .transfers
        .send("apikey:anthropic", &rig.b.member)
        .await
        .unwrap();
    rig.b
        .transfers
        .accept(&accepted.transfer_id, &rig.a.member, false)
        .await
        .unwrap();

    rig.b.advance(8 * DAY_MS);
    assert_eq!(rig.b.transfers.expire().unwrap().0, 1);
    let row = rig
        .b
        .store()
        .incoming_transfer(&rig.a.member, &expiring.transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(row.state, IncomingTransferState::Expired);
    assert!(row.sealed.is_none(), "expiry purges the sealed bytes");
    assert!(rig.b.transfers.receive().unwrap().is_empty());

    let resent = rig.a.transfers.resume(&expiring.transfer_id).await.unwrap();
    assert_eq!(refused_code(&resent.reply), "transfer_expired");
    assert!(!resent.row_kept);
    let resent = rig.a.transfers.resume(&accepted.transfer_id).await.unwrap();
    assert_eq!(
        resent.reply,
        DeliveryReply::State(IncomingTransferState::Accepted)
    );
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
}

/// Two senders using one transfer id are accepted or rejected independently, chosen
/// by `--from`.
#[tokio::test]
async fn two_senders_using_one_transfer_id_are_decided_independently() {
    let rig = Rig::new("transfer-two-senders").await;
    let (_c_fixture, c) = rig.vault_c();
    let from_a = rig
        .a
        .hand_seal(&rig.b, &tid(7), API_ID, &body(API_ID, "api_key", b"from-a"));
    let from_c = rig.c_seal(&c, &tid(7), "apikey:groq", b"from-c");
    assert_eq!(rig.serve_b(&rig.a.member, &from_a).await, "pending");
    assert_eq!(rig.serve_b(&c.member, &from_c).await, "pending");

    let accepted = rig
        .b
        .transfers
        .accept(&tid(7), &rig.a.member, false)
        .await
        .unwrap();
    assert!(
        matches!(accepted, AcceptReport::Accepted { .. }),
        "{accepted:?}"
    );
    assert_eq!(
        rig.b.transfers.reject(&tid(7), &c.member).unwrap(),
        IncomingTransferState::Rejected
    );
    assert_eq!(
        rig.b.store().get(API_ID).unwrap().payload.expose(),
        b"from-a"
    );
    assert!(rig.b.store().get("apikey:groq").is_err());
    let from_c_row = rig
        .b
        .store()
        .incoming_transfer(&c.member, &tid(7))
        .unwrap()
        .unwrap();
    assert_eq!(from_c_row.state, IncomingTransferState::Rejected);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferReject), 1);
}

impl Rig {
    fn c_seal(&self, c: &Vault, transfer_id: &str, id: &str, secret: &[u8]) -> Value {
        c.hand_seal(&self.b, transfer_id, id, &body(id, "api_key", secret))
    }
}

/// A key goes only where its header says: a paired computer that seals to B's real key,
/// but names another sender, receiver, receiver's key or credential in the header, gets
/// nothing into B.
#[tokio::test]
async fn an_envelope_whose_header_names_something_else_is_refused_without_a_row() {
    let rig = Rig::new("transfer-other-header").await;
    let (_c_fixture, c) = rig.vault_c();
    let honest = |index| TransferAad {
        transfer_id: tid(index),
        credential_id: API_ID.into(),
        sender: rig.a.member.clone(),
        receiver: rig.b.member.clone(),
        recipient_key_id: rig.b.key_id(),
    };
    let sealed_body = body(API_ID, "api_key", b"sk-for-b");
    for (case, aad) in [
        (
            "sender",
            TransferAad {
                sender: c.member.clone(),
                ..honest(1)
            },
        ),
        (
            "receiver",
            TransferAad {
                receiver: c.member.clone(),
                ..honest(2)
            },
        ),
        (
            "receiver's key",
            TransferAad {
                recipient_key_id: c.key_id(),
                ..honest(3)
            },
        ),
        (
            "credential",
            TransferAad {
                credential_id: "apikey:anthropic".into(),
                ..honest(4)
            },
        ),
    ] {
        let params = rig
            .a
            .hand_seal_aad(&rig.b, &aad, &sealed_body, TRANSFER_INFO);
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "remote_seal_invalid",
            "{case}"
        );
        assert!(rig.b.incoming().is_empty(), "{case}");
    }
    let params = rig
        .a
        .hand_seal_aad(&rig.b, &honest(5), &sealed_body, TRANSFER_INFO);
    assert_eq!(rig.serve_b(&rig.a.member, &params).await, "pending");
}

/// The envelope A sealed for B, replayed to a third vault, does not open there.
#[tokio::test]
async fn an_envelope_replayed_to_a_third_vault_does_not_open() {
    let rig = Rig::new("transfer-third-vault").await;
    let (_c_fixture, c) = rig.vault_c();
    c.store()
        .create_member_grant_audited(
            &rig.a.member,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
            PAIR_A,
        )
        .unwrap();
    rig.api_key_on_a(API_ID, b"sk-for-b-only");
    rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    let envelope = rig.deliveries().pop().unwrap();
    let answer = answer(
        c.home
            .serve(&rig.a.member, OP_TRANSFER_DELIVER, &envelope)
            .await,
    );
    assert_eq!(answer, "remote_seal_invalid");
    assert!(c.incoming().is_empty());
}

// ---------------------------------------------------------------------------------
// Eligibility and receive-side validation
// ---------------------------------------------------------------------------------

/// A key marked "this computer only" would be shared by the receiving vault with every
/// other computer, so neither a new send nor a resumed one delivers it.
#[tokio::test]
async fn a_key_kept_on_this_computer_only_is_not_transferred() {
    let rig = Rig::new("transfer-this-computer-only").await;
    let id = "opaque:kept-here";
    let store = rig.a.store();
    store
        .create(
            id,
            &VaultRecord::new_static(CredentialKind::Opaque, "fixture", b"own".to_vec(), None),
        )
        .unwrap();
    let mark = |on: bool| {
        credentials_core::admin_ops::apply(
            store,
            credentials_core::admin_ops::AdminOpBody::SetThisComputerOnly {
                v: credentials_core::admin_ops::ADMIN_OP_SCHEMA_V1,
                credential_id: id.into(),
                this_computer_only: on,
                incarnation: None,
                items: None,
            },
            "fixture",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        )
        .unwrap();
    };
    mark(true);
    let refused = rig.a.transfers.send(id, &rig.b.member).await.unwrap_err();
    assert_eq!(
        refused.body(),
        json!({"code":"transfer_ineligible","class":"permanent","reason":"this_computer_only"})
    );
    assert!(store.list_outgoing_transfers().unwrap().is_empty());
    assert!(rig.deliveries().is_empty());

    // Marked after the transfer was sealed but before anyone accepted it.
    mark(false);
    let sent = rig.a.transfers.send(id, &rig.b.member).await.unwrap();
    let delivered = rig.deliveries().len();
    mark(true);
    let refused = rig.a.transfers.resume(&sent.transfer_id).await.unwrap_err();
    assert_eq!(refused.reason, Some("this_computer_only"));
    assert_eq!(rig.deliveries().len(), delivered);
}

/// The first try didn't arrive, and the key was deleted or replaced before the second.
#[tokio::test]
async fn resume_sends_no_key_that_was_deleted_or_replaced_since() {
    let rig = Rig::new("transfer-changed-key").await;
    rig.api_key_on_a(API_ID, b"sk-one");
    let store = rig.a.store();
    for replace in [true, false] {
        rig.then(Step::Unreachable("fed_target_unavailable"));
        let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
        assert!(sent.row_kept);
        if replace {
            store
                .overwrite_unconditional_audited(
                    API_ID,
                    &VaultRecord::new_static(
                        CredentialKind::ApiKey,
                        "operator",
                        b"sk-two".to_vec(),
                        None,
                    ),
                    AuditCtx::admin(AuditOp::Overwrite),
                )
                .unwrap();
        } else {
            store
                .remove_audited(API_ID, AuditCtx::admin(AuditOp::Remove))
                .unwrap();
        }
        let delivered = rig.deliveries().len();
        let refused = rig.a.transfers.resume(&sent.transfer_id).await.unwrap_err();
        assert_eq!(
            refused.body(),
            json!({"code": "transfer_abandoned", "class": "permanent"})
        );
        assert_eq!(rig.deliveries().len(), delivered, "resume sent nothing");
    }
    assert!(rig.b.incoming().is_empty());
}

/// `send` refuses every ineligible record before anything is looked up or committed.
#[tokio::test]
async fn send_refuses_logins_and_vault_held_keys() {
    let rig = Rig::new("transfer-send-ineligible").await;
    let store = rig.a.store();
    let rotating = VaultRecord::new_oauth(
        "opencode",
        "anthropic",
        credentials_core::oauth::OAuthCredential {
            access_token: "access".to_string().into(),
            refresh_token: "refresh".to_string().into(),
            expires_at_ms: None,
            token_url: "https://token.test/oauth".into(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access".to_vec(),
    );
    let mut not_rotating = rotating.clone();
    not_rotating.refresh_adapter = None;
    store.create("oauth:anthropic:work", &rotating).unwrap();
    store.create("oauth:custom:static", &not_rotating).unwrap();
    store
        .create(
            "signing:agent:1",
            &VaultRecord::new_static(
                CredentialKind::SigningKey,
                "operator",
                b"pem".to_vec(),
                None,
            ),
        )
        .unwrap();
    store
        .create(
            "kem:push",
            &VaultRecord::new_static(
                CredentialKind::KemKey,
                "operator",
                credentials_core::kem::generate_key().unwrap().into_bytes(),
                None,
            ),
        )
        .unwrap();
    for (id, reason) in [
        ("oauth:anthropic:work", "oauth"),
        ("oauth:custom:static", "oauth"),
        ("signing:agent:1", "signing_key"),
        ("kem:push", "kem_key"),
        (VAULT_TRANSFER_ID, "transfer_key"),
    ] {
        let refused = rig.a.transfers.send(id, &rig.b.member).await.unwrap_err();
        assert_eq!(refused.code, "transfer_ineligible", "{id}");
        assert_eq!(refused.reason, Some(reason), "{id}");
    }
    assert!(store.list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(audit_count(store, AuditOp::TransferOut), 0);
    assert!(rig.deliveries().is_empty());
}

#[tokio::test]
async fn gateway_transfer_is_refused_before_lookup_or_sealing() {
    let rig = Rig::new("transfer-gateway-ineligible").await;
    let store = rig.a.store();
    let id = "apikey:anthropic-gw-acme";
    rig.api_key_on_a(id, b"ordinary-key");
    let plan = rig
        .a
        .transfers
        .send_prepare(id, &rig.b.member)
        .await
        .unwrap();
    store
        .remove_audited(id, AuditCtx::admin(AuditOp::Remove))
        .unwrap();
    store
        .gateway_create_audited(
            id,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "test",
                b"gateway-key".to_vec(),
                None,
            ),
            &credentials_core::GatewaySettings {
                base_url: "https://token.test".into(),
                auth: credentials_core::GatewayAuth {
                    header: "authorization".into(),
                    scheme: "bearer".into(),
                },
                headers: vec![],
            },
            &["anthropic-gw-acme".into()],
            AuditCtx::admin(AuditOp::Put),
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    let audit = store.audit_tip().unwrap();
    // No outbound client is attached: reaching peer lookup would refuse for transport,
    // not for gateway eligibility.
    let transfers = Transfers::new(Arc::clone(&rig.a.home_store.store));
    let refused = transfers.send(id, &rig.b.member).await.unwrap_err();
    assert_eq!(
        refused.body(),
        json!({"code": "transfer_ineligible", "class": "permanent", "reason": "gateway"})
    );
    // A plan prepared for the earlier ordinary key must recheck store state before
    // it seals the replacement gateway key.
    assert_eq!(
        rig.a.transfers.send_commit(&plan).unwrap_err().body(),
        refused.body()
    );
    assert!(store.list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), audit);
    assert!(rig.deliveries().is_empty());
    assert!(rig.b.incoming().is_empty());
}

/// Hand-sealed, validly encrypted bodies that are not eligible are refused at delivery
/// as `transfer_body_invalid`, with no pending row and no record.
#[tokio::test]
async fn hand_sealed_oauth_and_other_ineligible_bodies_are_refused_at_delivery() {
    let rig = Rig::new("transfer-ineligible-delivery").await;
    for (index, sealed_body) in ineligible_bodies().into_iter().enumerate() {
        let params = rig
            .a
            .hand_seal(&rig.b, &tid(index as u32), API_ID, &sealed_body);
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "transfer_body_invalid",
            "{sealed_body}"
        );
    }
    assert!(rig.b.incoming().is_empty());
    assert!(rig.b.store().get(API_ID).is_err());
}

/// The bodies no transfer may carry: logins (with and without OAuth material), the
/// vault-held key kinds, a cookie with an expiry.
fn ineligible_bodies() -> Vec<Value> {
    let mut bodies = Vec::new();
    bodies.push(body(API_ID, "oauth", b"access-token"));
    let mut with_oauth = body(API_ID, "oauth", b"access-token");
    with_oauth["oauth"] = json!({ "refresh_token": "refresh" });
    bodies.push(with_oauth);
    // An allowed kind carrying a refresh adapter or OAuth material. The body format has
    // no field for either, so these are refused at parse (unknown field); the
    // eligibility check never sees them.
    let mut with_adapter = body(API_ID, "api_key", b"sk");
    with_adapter["refresh_adapter"] = json!("anthropic");
    bodies.push(with_adapter);
    let mut api_key_with_oauth = body(API_ID, "api_key", b"sk");
    api_key_with_oauth["oauth"] = json!({ "access_token": "a", "refresh_token": "r" });
    bodies.push(api_key_with_oauth);
    bodies.push(body(API_ID, "signing_key", b"pem"));
    bodies.push(body(API_ID, "kem_key", b"pem"));
    let mut cookie = body(API_ID, "cookie", b"session=abc");
    cookie["expires_at_ms"] = json!(wall_ms() + DAY_MS);
    bodies.push(cookie);
    bodies
}

/// The bodies that pass eligibility but fail a field rule.
fn malformed_bodies() -> Vec<(&'static str, Value)> {
    let mut tier = body(API_ID, "api_key", b"sk");
    tier["detected_plan"] = json!({ "tier": "MAX!", "raw": null, "observed_at_ms": 1 });
    let mut category = body(API_ID, "api_key", b"sk");
    category["categories"] = json!(["Not A Category"]);
    let mut provider = body(API_ID, "api_key", b"sk");
    provider["provider_ids"] = json!(["Bad_Provider"]);
    let mut identity = body(API_ID, "api_key", b"sk");
    identity["identity"] = json!({ "account_id": "a\u{7}b" });
    let mut version = body(API_ID, "api_key", b"sk");
    version["version"] = json!(2);
    let mut unknown = body(API_ID, "api_key", b"sk");
    unknown["note"] = json!("unknown fields are refused");
    vec![
        ("tier", tier),
        ("category", category),
        ("provider", provider),
        ("identity", identity),
        ("version", version),
        ("unknown", unknown),
    ]
}

/// A bad plan tier, a bad category and a bad provider id (and the other field rules)
/// are each refused at delivery.
#[tokio::test]
async fn hand_sealed_bodies_with_a_bad_tier_category_or_provider_id_are_refused_at_delivery() {
    let rig = Rig::new("transfer-malformed-delivery").await;
    for (index, (what, sealed_body)) in malformed_bodies().into_iter().enumerate() {
        let params = rig
            .a
            .hand_seal(&rig.b, &tid(100 + index as u32), API_ID, &sealed_body);
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "transfer_body_invalid",
            "{what}"
        );
    }
    assert!(rig.b.incoming().is_empty());
}

#[tokio::test]
async fn policy_root_ids_refuse_incoming_opaque_delivery_and_already_pending_accept() {
    let rig = Rig::new("transfer-policy-root").await;
    let store = rig.b.store();
    let tip = store.audit_tip().unwrap();
    for (index, id) in ["signing:gh-manifest-root:1", "signing:policy-root:foo"]
        .into_iter()
        .enumerate()
    {
        let transfer_id = tid(210 + index as u32);
        let params = rig
            .a
            .hand_seal(&rig.b, &transfer_id, id, &body(id, "opaque", b"one byte"));
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "policy_root_protected"
        );
        assert!(store
            .incoming_transfer(&rig.a.member, &transfer_id)
            .unwrap()
            .is_none());

        record_pending_unchecked(store, &rig.a.member, &transfer_id, id, "opaque", &params);
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "policy_root_protected"
        );
        for replace in [false, true] {
            let refused = rig
                .b
                .transfers
                .accept(&transfer_id, &rig.a.member, replace)
                .await
                .unwrap_err();
            assert_eq!(
                refused.body(),
                json!({"code":"policy_root_protected","class":"permanent"})
            );
        }
        let row = store
            .incoming_transfer(&rig.a.member, &transfer_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, IncomingTransferState::Pending);
        assert!(store.get(id).is_err());
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
}

#[tokio::test]
async fn github_app_companion_refuses_delivery_and_already_pending_accept() {
    use credentials_core::store::{GitHubAppCreation, StoreOpError};

    let rig = Rig::new("transfer-github-app-companion").await;
    let store = rig.b.store();
    store
        .create_visible_github_app_for_test(
            GitHubAppCreation {
                slug: "managed-transfer",
                app_id: 17,
                agent: "agent_0123456789abcdef",
                pem: &"test-pem".to_owned().into(),
                client_id: "test-client",
                relay: Some(("test-slot", &"test-webhook-secret".to_owned().into())),
            },
            "test",
        )
        .unwrap();
    let tip = store.audit_tip().unwrap();
    for (index, id) in [
        "opaque:github-app-webhook:absent-transfer",
        "opaque:github-app-webhook:managed-transfer",
    ]
    .into_iter()
    .enumerate()
    {
        let transfer_id = tid(220 + index as u32);
        let params = rig.a.hand_seal(
            &rig.b,
            &transfer_id,
            id,
            &body(id, "opaque", b"other payload"),
        );
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "github_app_companion_protected"
        );
        assert!(store
            .incoming_transfer(&rig.a.member, &transfer_id)
            .unwrap()
            .is_none());

        record_pending_unchecked(store, &rig.a.member, &transfer_id, id, "opaque", &params);
        assert_eq!(
            rig.serve_b(&rig.a.member, &params).await,
            "github_app_companion_protected"
        );
        for replace in [false, true] {
            let refused = rig
                .b
                .transfers
                .accept(&transfer_id, &rig.a.member, replace)
                .await
                .unwrap_err();
            assert_eq!(
                refused.body(),
                json!({"code":"github_app_companion_protected","class":"permanent"})
            );
        }
        let row = store
            .incoming_transfer(&rig.a.member, &transfer_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, IncomingTransferState::Pending);
        if index == 0 {
            assert!(matches!(store.get(id), Err(StoreOpError::NotFound)));
        } else {
            assert_eq!(store.get(id).unwrap().record_version, 1);
            let relay = store
                .github_app_relay("managed-transfer")
                .unwrap_or_else(|_| panic!("expected the original relay registration"));
            assert!(relay.current().expose() == "test-webhook-secret");
        }
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
}

/// Validation runs again at accept: a pending row whose body is ineligible or
/// malformed (recorded here without the delivery checks, the way a row from an older
/// build or a damaged store would look) is refused `transfer_body_invalid`, marked
/// rejected with one `transfer_reject` row, and no record, version or handle changes.
#[tokio::test]
async fn hand_sealed_ineligible_and_malformed_bodies_are_refused_at_accept() {
    let rig = Rig::new("transfer-invalid-accept").await;
    // An existing record of the same id, so a version change would show.
    rig.b
        .store()
        .create(
            API_ID,
            &VaultRecord::new_static(
                CredentialKind::ApiKey,
                "operator",
                b"keep-me".to_vec(),
                None,
            ),
        )
        .unwrap();
    let mut bodies = ineligible_bodies();
    bodies.extend(malformed_bodies().into_iter().map(|(_, body)| body));
    for (index, sealed_body) in bodies.iter().enumerate() {
        let transfer_id = tid(200 + index as u32);
        let params = rig.a.hand_seal(&rig.b, &transfer_id, API_ID, sealed_body);
        record_pending_unchecked(
            rig.b.store(),
            &rig.a.member,
            &transfer_id,
            API_ID,
            "api_key",
            &params,
        );
        let refused = rig
            .b
            .transfers
            .accept(&transfer_id, &rig.a.member, true)
            .await
            .unwrap_err();
        assert_eq!(refused.code, "transfer_body_invalid", "{sealed_body}");
        let row = rig
            .b
            .store()
            .incoming_transfer(&rig.a.member, &transfer_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, IncomingTransferState::Rejected, "{sealed_body}");
    }
    let record = rig.b.store().get(API_ID).unwrap();
    assert_eq!(record.payload.expose(), b"keep-me");
    assert_eq!(record.record_version, 1);
    assert_eq!(rig.b.pending(), 0);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 0);
    assert_eq!(
        audit_count(rig.b.store(), AuditOp::TransferReject),
        bodies.len()
    );
}

#[tokio::test]
async fn invalid_transfer_is_rejected_even_if_approval_rises_during_its_lookup() {
    use super::admin::{authenticated_surface, peer_keys_reply, run_on};
    use claustrum_daemon::test_access::admin_surface::AdminOutcome;
    use credentials_core::{AdminOpBody, ADMIN_OP_SCHEMA_V2};
    let rig = Rig::new("transfer-invalid-after-approval-raise").await;
    let transfer = tid(700);
    let invalid = &ineligible_bodies()[0];
    let params = rig.a.hand_seal(&rig.b, &transfer, API_ID, invalid);
    record_pending_unchecked(
        rig.b.store(),
        &rig.a.member,
        &transfer,
        API_ID,
        "api_key",
        &params,
    );
    let admin = authenticated_surface(&rig.b.home_store, &rig.vaults.b, Some(RIG_TRANSFER_BUDGET));
    let after_lookup = Held::new();
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Hold(after_lookup.clone()),
    );
    let op = AdminOpBody::TransferAccept {
        v: ADMIN_OP_SCHEMA_V2,
        transfer_id: transfer.clone(),
        from: rig.a.member.clone(),
        replace: false,
    };
    let accept = run_on(&admin, &op);
    tokio::pin!(accept);
    after_lookup.arrived_before(&mut accept).await;
    rig.b
        .store()
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    after_lookup.release(Reply::Ok(peer_keys_reply(
        &rig.a.member,
        &hex(&rig.a.public),
    )));
    assert!(
        matches!(wait_for_signal(accept).await, AdminOutcome::Refused(text) if text == "transfer_body_invalid/permanent")
    );
    let row = rig
        .b
        .store()
        .incoming_transfer(&rig.a.member, &transfer)
        .unwrap()
        .unwrap();
    assert_eq!(row.state, IncomingTransferState::Rejected);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferReject), 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 0);
}

/// Record `params` as a pending transfer straight through the store, skipping the
/// delivery checks, so a test can reach accept with a body delivery would refuse.
fn record_pending_unchecked(
    store: &EncryptedStore,
    sender: &str,
    transfer_id: &str,
    credential_id: &str,
    kind: &str,
    params: &Value,
) {
    let b64 = base64::engine::general_purpose::STANDARD;
    let inserted = store
        .insert_incoming_transfer(&credentials_core::federation::NewIncomingTransfer {
            sender_member: sender.to_string(),
            transfer_id: transfer_id.to_string(),
            credential_id: credential_id.to_string(),
            kind: kind.to_string(),
            categories: vec![],
            size_bytes: 1,
            sealed: credentials_core::federation::SealedTransfer {
                enc: b64.decode(params["enc"].as_str().unwrap()).unwrap(),
                ciphertext: b64.decode(params["ciphertext"].as_str().unwrap()).unwrap(),
                aad: params["aad"].as_str().unwrap().as_bytes().to_vec(),
            },
            received_at_ms: wall_ms(),
        })
        .unwrap();
    assert_eq!(
        inserted,
        credentials_core::federation::IncomingInsert::Inserted
    );
}

/// An envelope sealed under the token-reply `info` does not open as a transfer.
#[tokio::test]
async fn an_envelope_sealed_for_another_purpose_does_not_open() {
    let rig = Rig::new("transfer-wrong-info").await;
    let params = rig.a.hand_seal_with(
        &rig.b,
        &tid(1),
        API_ID,
        &body(API_ID, "api_key", b"sk"),
        claustrum_daemon::test_access::federation::ingress::REMOTE_TOKEN_INFO,
    );
    assert_eq!(
        rig.serve_b(&rig.a.member, &params).await,
        "remote_seal_invalid"
    );
    // An aad naming another sender than the attested member does not open either.
    let (_c_fixture, c) = rig.vault_c();
    let from_a = rig
        .a
        .hand_seal(&rig.b, &tid(2), API_ID, &body(API_ID, "api_key", b"sk"));
    assert_eq!(rig.serve_b(&c.member, &from_a).await, "remote_seal_invalid");
    assert!(rig.b.incoming().is_empty());
}

// ---------------------------------------------------------------------------------
// Bounds and concurrency
// ---------------------------------------------------------------------------------

/// The dedup runs before the queue bound: with A's queue full, a same-hash resend of a
/// pending transfer answers `pending` and writes nothing, while a new one is
/// `transfer_queue_full` with no row.
#[tokio::test]
async fn a_same_hash_resend_while_the_queue_is_full_answers_pending() {
    let rig = Rig::new("transfer-queue-full").await;
    rig.api_key_on_a(API_ID, b"sk-first");
    let first = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    for index in 1..8 {
        let params = rig.a.hand_seal(
            &rig.b,
            &tid(index),
            "apikey:groq",
            &body("apikey:groq", "api_key", format!("sk-{index}").as_bytes()),
        );
        assert_eq!(rig.serve_b(&rig.a.member, &params).await, "pending");
    }
    assert_eq!(rig.b.pending(), 8);
    let resent = rig.a.transfers.resume(&first.transfer_id).await.unwrap();
    assert_eq!(
        resent.reply,
        DeliveryReply::State(IncomingTransferState::Pending)
    );
    assert_eq!(rig.b.incoming().len(), 8, "the resend wrote nothing");

    let ninth = rig
        .a
        .hand_seal(&rig.b, &tid(9), API_ID, &body(API_ID, "api_key", b"ninth"));
    assert_eq!(
        rig.serve_b(&rig.a.member, &ninth).await,
        "transfer_queue_full"
    );
    assert_eq!(rig.b.incoming().len(), 8);
}

/// A body over the 64 KiB plaintext cap answers `transfer_too_large` with no row.
#[tokio::test]
async fn an_oversized_body_answers_transfer_too_large_with_no_row() {
    let rig = Rig::new("transfer-too-large").await;
    let normal = rig
        .a
        .hand_seal(&rig.b, &tid(1), API_ID, &body(API_ID, "api_key", b"sk"));
    let mut oversized = normal.clone();
    let b64 = base64::engine::general_purpose::STANDARD;
    oversized["ciphertext"] = json!(b64.encode(vec![7u8; 64 * 1024 + 17]));
    assert_eq!(
        rig.serve_b(&rig.a.member, &oversized).await,
        "transfer_too_large"
    );
    assert!(rig.b.incoming().is_empty());
}

/// Starting from 7 pending, two concurrent distinct deliveries add exactly one row;
/// two concurrent identical deliveries add one row.
#[tokio::test]
async fn concurrent_deliveries_never_overfill_the_queue_or_duplicate_a_row() {
    let rig = Rig::new("transfer-concurrent-deliveries").await;
    for index in 0..7 {
        let params = rig.a.hand_seal(
            &rig.b,
            &tid(index),
            API_ID,
            &body(API_ID, "api_key", format!("sk-{index}").as_bytes()),
        );
        assert_eq!(rig.serve_b(&rig.a.member, &params).await, "pending");
    }
    let x = rig
        .a
        .hand_seal(&rig.b, &tid(20), API_ID, &body(API_ID, "api_key", b"x"));
    let y = rig
        .a
        .hand_seal(&rig.b, &tid(21), API_ID, &body(API_ID, "api_key", b"y"));
    let (one, two) = tokio::join!(
        rig.serve_b(&rig.a.member, &x),
        rig.serve_b(&rig.a.member, &y)
    );
    let mut answers = vec![one, two];
    answers.sort();
    assert_eq!(answers, vec!["pending", "transfer_queue_full"]);
    assert_eq!(rig.b.pending(), 8);

    let rig = Rig::new("transfer-concurrent-identical").await;
    let z = rig
        .a
        .hand_seal(&rig.b, &tid(30), API_ID, &body(API_ID, "api_key", b"z"));
    let (one, two) = tokio::join!(
        rig.serve_b(&rig.a.member, &z),
        rig.serve_b(&rig.a.member, &z)
    );
    assert_eq!((one.as_str(), two.as_str()), ("pending", "pending"));
    assert_eq!(rig.b.incoming().len(), 1);
}

/// Two concurrent accepts of one transfer create one record and one `transfer_in`.
#[tokio::test]
async fn two_concurrent_accepts_create_one_record() {
    let rig = Rig::new("transfer-concurrent-accepts").await;
    rig.api_key_on_a(API_ID, b"sk-once");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    let (one, two) = tokio::join!(
        rig.b
            .transfers
            .accept(&sent.transfer_id, &rig.a.member, false),
        rig.b
            .transfers
            .accept(&sent.transfer_id, &rig.a.member, false),
    );
    let outcomes = [one.unwrap(), two.unwrap()];
    assert_eq!(
        outcomes
            .iter()
            .filter(|outcome| matches!(outcome, AcceptReport::Accepted { .. }))
            .count(),
        1,
        "{outcomes:?}"
    );
    assert!(outcomes.contains(&AcceptReport::AlreadyDecided(
        IncomingTransferState::Accepted
    )));
    assert_eq!(rig.b.store().get(API_ID).unwrap().record_version, 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
}

// ---------------------------------------------------------------------------------
// Lookups that fail
// ---------------------------------------------------------------------------------

/// `send` to a receiver with no announced key commits nothing.
#[tokio::test]
async fn send_to_a_receiver_with_no_announced_key_commits_nothing() {
    let rig = Rig::new("transfer-no-key").await;
    rig.api_key_on_a(API_ID, b"sk-no-key");
    let stranger = "fed-computer:99999999999999999999999999999999";
    let refused = rig.a.transfers.send(API_ID, stranger).await.unwrap_err();
    assert_eq!(refused.code, "remote_setup_incomplete");
    assert_eq!(refused.remedy_member.as_deref(), Some(stranger));
    rig.vaults.callosum.answer(
        "claustrum",
        "callosum.peer_keys_read",
        Reply::RouteRefusal("fed_bad_request".into()),
    );
    let refused = rig
        .a
        .transfers
        .send(API_ID, &rig.b.member)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "remote_setup_incomplete");
    assert_eq!(
        refused.remedy_member.as_deref(),
        Some(rig.b.member.as_str())
    );
    rig.stall_lookup("callosum.peer_keys_read");
    let refused = rig
        .a
        .transfers
        .send(API_ID, &rig.b.member)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "callosum_unavailable");
    assert!(rig.a.store().list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferOut), 0);
    assert!(rig.deliveries().is_empty());
}

#[tokio::test]
async fn module_transfer_refusal_keeps_the_row_with_the_mapped_code() {
    let rig = Rig::new("transfer-module-refusal").await;
    rig.api_key_on_a(API_ID, b"sk-module-refusal");
    rig.vaults.callosum.answer(
        "claustrum",
        OP_TRANSFER_DELIVER,
        Reply::RouteRefusal("unknown_method".into()),
    );
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    for attempt in [sent, resumed] {
        assert_eq!(
            attempt.reply,
            DeliveryReply::Refused {
                code: "home_unavailable".into(),
                class: "transient".into()
            }
        );
        assert!(attempt.row_kept);
        let row = rig
            .a
            .store()
            .outgoing_transfer(&attempt.transfer_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.last_reply_code.as_deref(), Some("home_unavailable"));
    }
    assert!(rig.b.incoming().is_empty());
}

#[tokio::test]
async fn channel_zero_transfer_refusals_follow_sender_row_policy_on_send_and_resume() {
    let rig = Rig::new("transfer-control-refusals").await;
    rig.api_key_on_a(API_ID, b"sk-control-refusals");
    for code in [
        "fed_not_exposed",
        "fed_unknown_module",
        "fed_bad_call",
        "fed_payload_too_large",
        "fed_busy",
        "fed_partition",
        "unknown_method",
    ] {
        let terminal = matches!(
            code,
            "fed_not_exposed" | "fed_unknown_module" | "fed_bad_call" | "fed_payload_too_large"
        );
        for resume in [false, true] {
            let queued = if resume {
                rig.vaults.callosum.answer(
                    "claustrum",
                    OP_TRANSFER_DELIVER,
                    Reply::Permanent("fed_busy".into()),
                );
                let queued = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
                assert!(queued.row_kept);
                Some(queued.transfer_id)
            } else {
                None
            };
            rig.vaults.callosum.answer(
                "claustrum",
                OP_TRANSFER_DELIVER,
                Reply::Permanent(code.into()),
            );
            let report = match queued {
                Some(id) => rig.a.transfers.resume(&id).await.unwrap(),
                None => rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap(),
            };
            assert_eq!(
                report.reply,
                DeliveryReply::Refused {
                    code: if terminal {
                        "federation_setup_invalid"
                    } else {
                        "home_unreachable"
                    }
                    .into(),
                    class: if terminal { "permanent" } else { "transient" }.into(),
                },
                "{code}, resume={resume}"
            );
            assert_eq!(report.row_kept, !terminal, "{code}, resume={resume}");
            let row = rig
                .a
                .store()
                .outgoing_transfer(&report.transfer_id)
                .unwrap();
            assert_eq!(row.is_some(), !terminal, "{code}, resume={resume}");
            if let Some(row) = row {
                assert_eq!(row.last_reply_code.as_deref(), Some("home_unreachable"));
            }
        }
    }
    assert!(rig.b.incoming().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_delayed_channel_zero_refusal_discards_the_committed_row() {
    let rig = Rig::new("transfer-delayed-control-refusal").await;
    rig.api_key_on_a(API_ID, b"sk-delayed-refusal");
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        OP_TRANSFER_DELIVER,
        Reply::Permanent("fed_unknown_module".into()),
    );

    let sender = &rig.a.transfers;
    let plan = wait_for_signal(sender.send_prepare(API_ID, &rig.b.member))
        .await
        .unwrap();
    let row = sender.send_commit(&plan).unwrap();
    // Spend just over 3 s between commit and delivery so a short fixture budget
    // fails at delivery, without racing timer expiry against the socket reply.
    tokio::time::advance(Duration::from_millis(3_001)).await;
    let report = wait_for_signal(sender.send_deliver(&row, &plan)).await;
    assert_eq!(
        report.reply,
        DeliveryReply::Refused {
            code: "federation_setup_invalid".into(),
            class: "permanent".into(),
        }
    );
    assert!(!report.row_kept);
    assert!(rig
        .a
        .store()
        .outgoing_transfer(&row.transfer_id)
        .unwrap()
        .is_none());
}

/// A failed pairing lookup at delivery is transient: no row on B, and A keeps its row
/// for a resume that then succeeds.
#[tokio::test]
async fn a_failed_pairing_lookup_at_delivery_is_transient_and_keeps_the_row() {
    let rig = Rig::new("transfer-pairing-lookup").await;
    rig.api_key_on_a(API_ID, b"sk-pairing");
    rig.vaults.callosum.answer(
        "claustrum",
        "callosum.paired_devices_read",
        Reply::RouteRefusal("fed_bad_request".into()),
    );
    let absent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    assert_eq!(refused_code(&absent.reply), "not_found");
    assert!(!absent.row_kept);
    assert!(rig.b.incoming().is_empty());
    rig.stall_lookup("callosum.paired_devices_read");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    assert_eq!(refused_code(&sent.reply), "callosum_unavailable");
    assert!(sent.row_kept);
    assert!(rig.b.incoming().is_empty());
    let row = rig
        .a
        .store()
        .outgoing_transfer(&sent.transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(row.last_reply_code.as_deref(), Some("callosum_unavailable"));

    rig.heal_lookups();
    let resumed = rig.a.transfers.resume(&sent.transfer_id).await.unwrap();
    assert_eq!(
        resumed.reply,
        DeliveryReply::State(IncomingTransferState::Pending)
    );
}

/// A failed key lookup at accept is transient: the row stays pending, no
/// `transfer_reject` is written, and a later accept succeeds.
#[tokio::test]
async fn a_failed_key_lookup_at_accept_is_transient_and_keeps_the_row() {
    let rig = Rig::new("transfer-accept-lookup").await;
    rig.api_key_on_a(API_ID, b"sk-accept-lookup");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.stall_lookup("callosum.peer_keys_read");
    let refused = rig
        .b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "callosum_unavailable");
    assert_eq!(refused.class, "transient");
    assert_eq!(rig.b.pending(), 1);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferReject), 0);
    assert!(rig.b.store().get(API_ID).is_err());

    rig.heal_lookups();
    let accepted = rig
        .b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap();
    assert!(matches!(accepted, AcceptReport::Accepted { .. }));
}

// ---------------------------------------------------------------------------------
// Transfer-key recovery
// ---------------------------------------------------------------------------------

/// `transfer init --replace` is refused while the key is `Active` and admitted once
/// it is off `Active`; that one transaction marks every pending row rejected with one
/// `transfer_reject` row each.
#[tokio::test]
async fn transfer_init_replace_is_refused_while_active_and_rejects_every_pending_row() {
    let mut rig = Rig::new("transfer-recovery-receiver").await;
    for index in 0..3 {
        let params = rig.a.hand_seal(
            &rig.b,
            &tid(index),
            API_ID,
            &body(API_ID, "api_key", format!("sk-{index}").as_bytes()),
        );
        assert_eq!(rig.serve_b(&rig.a.member, &params).await, "pending");
    }
    let refused = rig
        .b
        .transfers
        .replace_transfer_key("route-admin")
        .unwrap_err();
    assert_eq!(refused.code, "transfer_key_protected");
    assert_eq!(rig.b.pending(), 3);

    let recovery = rig.b.recover_key();
    let mut rejected: Vec<String> = recovery
        .rejected_incoming
        .iter()
        .map(|row| row.transfer_id.clone())
        .collect();
    rejected.sort();
    assert_eq!(rejected, vec![tid(0), tid(1), tid(2)]);
    assert!(rig
        .b
        .incoming()
        .iter()
        .all(|row| row.state == IncomingTransferState::Rejected
            && row.reject_reason.as_deref() == Some("remote_seal_invalid")));
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferReject), 3);
    assert_eq!(
        rig.b.store().vault_transfer_key_state().unwrap(),
        Some(RecordState::Active)
    );
}

/// After the sender replaces its key, `--resume` sends nothing for its pre-existing
/// outgoing rows, and the ids the recovery reports are exactly those rows.
#[tokio::test]
async fn after_the_senders_key_replacement_resume_sends_nothing_and_the_ids_match() {
    let mut rig = Rig::new("transfer-recovery-sender").await;
    rig.api_key_on_a(API_ID, b"sk-one");
    rig.api_key_on_a("apikey:groq", b"sk-two");
    rig.then(Step::Unreachable("fed_target_unavailable"));
    rig.then(Step::Unreachable("fed_target_unavailable"));
    let one = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    let two = rig
        .a
        .transfers
        .send("apikey:groq", &rig.b.member)
        .await
        .unwrap();
    assert!(one.row_kept && two.row_kept);
    let delivered_before = rig.deliveries().len();

    let recovery = rig.a.recover_key();
    let mut reported: Vec<(String, String, String)> = recovery
        .abandoned_outgoing
        .iter()
        .map(|row| {
            (
                row.transfer_id.clone(),
                row.credential_id.clone(),
                row.receiver_member.clone(),
            )
        })
        .collect();
    reported.sort();
    let mut expected = vec![
        (
            one.transfer_id.clone(),
            API_ID.to_string(),
            rig.b.member.clone(),
        ),
        (
            two.transfer_id.clone(),
            "apikey:groq".to_string(),
            rig.b.member.clone(),
        ),
    ];
    expected.sort();
    assert_eq!(reported, expected);
    for sent in [&one, &two] {
        let refused = rig.a.transfers.resume(&sent.transfer_id).await.unwrap_err();
        assert_eq!(refused.code, "transfer_abandoned");
        let row = rig
            .a
            .store()
            .outgoing_transfer(&sent.transfer_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.state, OutgoingTransferState::Abandoned);
    }
    assert_eq!(
        rig.deliveries().len(),
        delivered_before,
        "resume sent nothing"
    );
    assert_eq!(audit_count(rig.a.store(), AuditOp::TransferReject), 2);
}

/// A sender's still-pending rows fail at accept after its key changes: they open
/// against the newly announced key, fail, and are marked rejected.
#[tokio::test]
async fn a_senders_pending_rows_fail_at_accept_after_its_key_changes() {
    let mut rig = Rig::new("transfer-recovery-pending").await;
    rig.api_key_on_a(API_ID, b"sk-old-key");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.a.recover_key();
    rig.vaults
        .callosum
        .announce_peer_key(&rig.a.member, &hex(&rig.a.public));

    let refused = rig
        .b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "remote_seal_invalid");
    let row = rig
        .b
        .store()
        .incoming_transfer(&rig.a.member, &sent.transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(row.state, IncomingTransferState::Rejected);
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferReject), 1);
    assert!(rig.b.store().get(API_ID).is_err());
}

/// A resend of an already accepted transfer still answers `accepted` after the
/// sender's key change and again after the receiver's.
#[tokio::test]
async fn an_accepted_resend_still_answers_accepted_after_either_sides_key_change() {
    let mut rig = Rig::new("transfer-recovery-accepted").await;
    rig.api_key_on_a(API_ID, b"sk-accepted-before");
    let sent = rig.a.transfers.send(API_ID, &rig.b.member).await.unwrap();
    rig.b
        .transfers
        .accept(&sent.transfer_id, &rig.a.member, false)
        .await
        .unwrap();
    let envelope = rig.deliveries().pop().unwrap();

    rig.a.recover_key();
    rig.vaults
        .callosum
        .announce_peer_key(&rig.a.member, &hex(&rig.a.public));
    assert_eq!(rig.serve_b(&rig.a.member, &envelope).await, "accepted");

    rig.b.recover_key();
    rig.vaults
        .callosum
        .announce_peer_key(&rig.b.member, &hex(&rig.b.public));
    assert_eq!(rig.serve_b(&rig.a.member, &envelope).await, "accepted");
    assert_eq!(audit_count(rig.b.store(), AuditOp::TransferIn), 1);
}

/// One admin budget covers every outbound call a `send` makes: with the key lookup
/// slow and the delivery stalled, the operator still gets a definite reply well inside
/// the CLI's 15 s wait, and the committed row is kept for `--resume`.
#[tokio::test]
async fn a_send_with_a_slow_key_lookup_and_a_stalled_delivery_answers_inside_the_admin_budget() {
    let rig = Rig::new("transfer-admin-budget").await;
    rig.api_key_on_a(API_ID, b"sk-budget");
    let fingerprint = rig
        .b
        .member
        .strip_prefix("fed-computer:")
        .unwrap()
        .to_string();
    let peers = json!({ "peers": [{
        "fingerprint": fingerprint,
        "key_record": { "keys": {
            "vault_transfer_x25519": { "pub": hex(&rig.b.public), "version": "1" },
        } },
    }] });
    let lookup = Held::new();
    let delivery = Held::new();
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        "callosum.peer_keys_read",
        Reply::Hold(lookup.clone()),
    );
    rig.vaults.callosum.answer(
        crate::support::TARGET_MODULE,
        OP_TRANSFER_DELIVER,
        Reply::Hold(delivery.clone()),
    );
    // The production budget, not the rig's shortened one.
    let sender = Transfers::new(Arc::clone(&rig.a.home_store.store));
    assert!(sender.attach_outbound(rig.vaults.a.outbound.clone()));
    let to = rig.b.member.clone();
    tokio::time::pause();
    let mut send = tokio::spawn(async move { sender.send(API_ID, &to).await });
    lookup.arrived_before(&mut send).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(!send.is_finished(), "the key lookup is still held");
    lookup.release(Reply::Ok(peers));
    delivery.arrived_before(&mut send).await;
    assert!(
        poll_once(&mut send).await.is_none(),
        "the delivery is still held"
    );
    let sent = resolved_after_advance(send, Duration::from_millis(4_001))
        .await
        .expect("a definite reply");
    assert_eq!(refused_code(&sent.reply), "home_unreachable");
    assert!(sent.row_kept);
    assert_eq!(rig.deliveries().len(), 1);
}

/// An `ApiKey` record (an allowed kind) that carries a refresh adapter or an OAuth
/// struct can mint or refresh credentials, as a GitHub App or Meta-style record does.
/// `send` refuses both as `oauth` and writes nothing: no outgoing row, no audit row,
/// no delivery.
#[tokio::test]
async fn send_refuses_an_allowed_kind_carrying_a_refresh_adapter_or_oauth_material() {
    let rig = Rig::new("transfer-send-allowed-kind-oauth").await;
    let store = rig.a.store();
    let mut with_adapter =
        VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"sk-app".to_vec(), None);
    with_adapter.refresh_adapter = Some("github_app".to_string());
    let mut with_oauth = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "operator",
        b"sk-meta".to_vec(),
        None,
    );
    with_oauth.oauth = Some(credentials_core::oauth::OAuthCredential {
        access_token: "access".to_string().into(),
        refresh_token: "refresh".to_string().into(),
        expires_at_ms: None,
        token_url: "https://token.test/oauth".into(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: vec![],
    });
    store
        .create("apikey:github-app", &with_adapter)
        .expect("store the adapter record");
    store
        .create("apikey:meta", &with_oauth)
        .expect("store the oauth record");
    assert!(store
        .get("apikey:github-app")
        .unwrap()
        .refresh_adapter
        .is_some());
    assert!(store.get("apikey:meta").unwrap().oauth.is_some());

    for id in ["apikey:github-app", "apikey:meta"] {
        let refused = rig.a.transfers.send(id, &rig.b.member).await.unwrap_err();
        assert_eq!(refused.code, "transfer_ineligible", "{id}");
        assert_eq!(refused.reason, Some("oauth"), "{id}");
    }
    assert!(store.list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(audit_count(store, AuditOp::TransferOut), 0);
    assert!(rig.deliveries().is_empty());
    assert!(rig.b.incoming().is_empty());
}

/// A sender that is not A, as callosum would name it.
fn filler_sender(index: u32) -> String {
    format!("fed-computer:{:032x}", 0xf111_0000u64 + u64::from(index))
}

/// Record `count` pending transfers from `sender` straight through the store: queue
/// filler for the total cap, from members that never deliver anything themselves.
fn fill_pending(store: &EncryptedStore, sender: &str, count: u32) {
    for index in 0..count {
        let inserted = store
            .insert_incoming_transfer(&credentials_core::federation::NewIncomingTransfer {
                sender_member: sender.to_string(),
                transfer_id: tid(500 + index),
                credential_id: API_ID.to_string(),
                kind: "api_key".to_string(),
                categories: vec![],
                size_bytes: 1,
                sealed: credentials_core::federation::SealedTransfer {
                    enc: format!("{sender}-{index}-enc").into_bytes(),
                    ciphertext: format!("{sender}-{index}-ct").into_bytes(),
                    aad: b"{}".to_vec(),
                },
                received_at_ms: wall_ms(),
            })
            .unwrap();
        assert_eq!(
            inserted,
            credentials_core::federation::IncomingInsert::Inserted
        );
    }
}

/// The total cap: with 64 pending across other senders, a delivery from A (which has
/// none pending) is `transfer_queue_full` with no row.
#[tokio::test]
async fn sixty_four_pending_in_total_fill_the_queue_for_every_sender() {
    let rig = Rig::new("transfer-total-cap").await;
    for sender in 0..8 {
        fill_pending(rig.b.store(), &filler_sender(sender), 8);
    }
    assert_eq!(rig.b.pending(), 64);
    let params = rig
        .a
        .hand_seal(&rig.b, &tid(1), API_ID, &body(API_ID, "api_key", b"sk"));
    assert_eq!(
        rig.serve_b(&rig.a.member, &params).await,
        "transfer_queue_full"
    );
    assert_eq!(rig.b.pending(), 64);
    assert!(rig
        .b
        .store()
        .incoming_transfer(&rig.a.member, &tid(1))
        .unwrap()
        .is_none());
}

/// Starting from 63 pending in total, two concurrent distinct deliveries from two
/// senders add exactly one row.
#[tokio::test]
async fn from_sixty_three_in_total_two_concurrent_deliveries_add_one_row() {
    let rig = Rig::new("transfer-total-cap-race").await;
    let (_c_fixture, c) = rig.vault_c();
    for sender in 0..7 {
        fill_pending(rig.b.store(), &filler_sender(sender), 8);
    }
    fill_pending(rig.b.store(), &filler_sender(7), 7);
    assert_eq!(rig.b.pending(), 63);
    let from_a = rig
        .a
        .hand_seal(&rig.b, &tid(1), API_ID, &body(API_ID, "api_key", b"from-a"));
    let from_c = rig.c_seal(&c, &tid(2), "apikey:groq", b"from-c");
    // This is a queue-cap race, not a lookup-deadline test. Keep the home budget
    // frozen while the two deliveries exchange real socket frames with callosum.
    tokio::time::pause();
    let (one, two) = wait_for_signal(async {
        tokio::join!(
            rig.serve_b(&rig.a.member, &from_a),
            rig.serve_b(&c.member, &from_c)
        )
    })
    .await;
    let mut answers = vec![one, two];
    answers.sort();
    assert_eq!(answers, vec!["pending", "transfer_queue_full"]);
    assert_eq!(rig.b.pending(), 64);
}
