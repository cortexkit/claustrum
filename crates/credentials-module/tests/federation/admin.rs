//! The federation admin ops, driven through the daemon's own `AdminSurface`: the
//! master-key challenge, the MAC over the op body and the dispatch hook that runs an
//! outbound pre-step, one store commit and an outbound post-step.
//!
//! Each vault here is a real store with a real `AdminSurface` whose outbound client
//! points at the callosum stand-in. A vault that must answer another's federation call
//! (a delivery, a token fetch) does so through its own `HomeVault`, reached from a
//! handler on the stand-in as the attested calling member.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::Duration;

use claustrum_daemon::test_access::admin_surface::{AdminOutcome, AdminSurface};
use claustrum_daemon::test_access::federation::ingress::{OP_REMOTE_TOKEN, OP_TRANSFER_DELIVER};
use claustrum_daemon::test_access::federation::{HomeAnswer, RemoteReader};
use credentials_core::admin_auth::{AdminMacKey, TranscriptParts};
use credentials_core::admin_ops::{
    AdminAuditOp, AdminOpBody, SecretHomeTarget, SecretRevokeGrantRequest, StoreMode,
    ADMIN_OP_SCHEMA_V1, ADMIN_OP_SCHEMA_V2, FEDERATION_REQUIRES_DAEMON,
};
use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial, SecretPut, SecretScope};
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::federation::{
    member_grant_payload_hash, MemberGrantOperation, MemberGrantSelector, RemoteHomeState,
    RemoteRecord, RemoteRecordSource, RemoteWatchApplyMode, RemoteWatchRow, VAULT_TRANSFER_ID,
};
use credentials_core::key::MasterKey;
use credentials_core::oauth::OAuthCredential;
use credentials_core::record::{CredentialKind, VaultRecord};
use credentials_core::store::{
    mint_handle, payload_hash, resolve_secret_home_role, EncryptedStore, GrantOperation,
    PhoneDeposit, PhoneOperation, SecretHomeRole, SelectorKind, SetCategoryMode, SetProvidersMode,
    StoreOpError, SECRET_HOME_SETTING,
};
use serde_json::{json, Value};
use subc_protocol::Principal;

use crate::support::{
    answer_on_test_runtime, poll_once, poll_until_ready, resolved_after_advance, wait_for_signal,
    wall_ms, Held, HomeStore, Reply, Responder, TwoVaults, VaultFixture, FAKE_ADAPTERS,
    TARGET_MODULE,
};

const PAIRED_DEVICES_READ: &str = "callosum.paired_devices_read";
const PEER_KEYS_READ: &str = "callosum.peer_keys_read";
const API_ID: &str = "apikey:openai";
const LOGIN_ID: &str = "oauth:anthropic:work";
const CATEGORY: &str = "llm-provider";
const PAIRING: &str = "pair-1";
/// The key the HomeStore fixture opens every store with, so the caller side of the
/// admin transcript derives the same MAC key the surface verifies with.
const MASTER_KEY: [u8; 32] = [42; 32];
const VAULT_ID: [u8; 32] = [9; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn audit_count(store: &EncryptedStore, op: AuditOp) -> usize {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == op.as_str())
        .count()
}

/// The member id callosum gives the computer with Noise static key `key`, computed
/// here independently of the vault's own code: `fed-computer:` and the first 16 bytes
/// of SHA-256 over the key, as hex.
fn member_for_static_key(key: &[u8; 32]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key);
    format!("fed-computer:{}", hex(&digest.as_ref()[..16]))
}

/// One member's vault: its store, and its admin surface (whose home also answers
/// federation calls made to this vault).
struct Vault {
    member: String,
    home_store: HomeStore,
    admin: Arc<AdminSurface>,
}

static CHANNEL: AtomicU16 = AtomicU16::new(100);

impl Vault {
    fn open(fixture: &VaultFixture, budget: Option<Duration>) -> Self {
        let home_store = HomeStore::open(&fixture.data_dir);
        let admin = authenticated_surface(&home_store, fixture, budget);
        Self {
            member: fixture.member.member_id.clone(),
            home_store,
            admin,
        }
    }

    fn store(&self) -> &EncryptedStore {
        &self.home_store.store
    }

    /// Create the transfer key and set the self id directly in the store, for tests
    /// whose subject is not `transfer init`. Returns the key's public half as hex.
    fn install_transfer_key(&self) -> String {
        let pem = credentials_core::kem::generate_key().unwrap();
        let (public, _) = credentials_core::kem::public_half(&pem).unwrap();
        self.store()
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
            .unwrap();
        self.store()
            .set_federation_self_member_audited(
                &self.member,
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        hex(&public)
    }

    fn put_api_key(&self) {
        self.store()
            .create(
                API_ID,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "operator",
                    b"sk-test".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }

    /// Run one admin op as the CLI would: a direct bind, a challenge, the master-key
    /// MAC over the exact op bytes, then the op.
    async fn run(&self, op: &AdminOpBody) -> AdminOutcome {
        run_on(&self.admin, op).await
    }

    fn spawn(&self, op: AdminOpBody) -> tokio::task::JoinHandle<AdminOutcome> {
        let admin = Arc::clone(&self.admin);
        tokio::spawn(async move { run_on(&admin, &op).await })
    }
}

pub(super) fn authenticated_surface(
    home: &HomeStore,
    fixture: &VaultFixture,
    budget: Option<Duration>,
) -> Arc<AdminSurface> {
    let key = MasterKey::from_bytes(MASTER_KEY);
    let mut admin = AdminSurface::new(
        Arc::clone(&home.engine),
        AdminMacKey::derive(&key),
        VAULT_ID,
        key.key_id(),
    );
    if let Some(budget) = budget {
        admin = admin.with_federation_budget(budget);
    }
    assert!(admin.home().attach_outbound(fixture.outbound.clone()));
    Arc::new(admin)
}

pub(super) async fn run_on(admin: &AdminSurface, op: &AdminOpBody) -> AdminOutcome {
    let channel = CHANNEL.fetch_add(1, Ordering::Relaxed);
    admin.record_bind_at(channel, 0, Principal::Direct, "");
    let AdminOutcome::Challenge { nonce_hex, .. } =
        admin.challenge_as(channel, 0, Some(&Principal::Direct))
    else {
        panic!("challenge refused");
    };
    let nonce: [u8; 32] = unhex(&nonce_hex).try_into().unwrap();
    let body = op.to_bytes().unwrap();
    let key = MasterKey::from_bytes(MASTER_KEY);
    let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
        vault_id: &VAULT_ID,
        key_id: key.key_id(),
        nonce: &nonce,
        op_body: &body,
    });
    admin
        .execute_as(channel, 0, Some(&Principal::Direct), &body, &hex(&tag))
        .await
}

fn ok(outcome: AdminOutcome) -> Value {
    match outcome {
        AdminOutcome::Ok(value) => value,
        AdminOutcome::Refused(reason) => panic!("refused: {reason}"),
        AdminOutcome::Challenge { .. } => panic!("unexpected challenge"),
    }
}

fn refusal(outcome: AdminOutcome) -> String {
    match outcome {
        AdminOutcome::Refused(reason) => reason,
        AdminOutcome::Ok(value) => panic!("expected a refusal, got {value}"),
        AdminOutcome::Challenge { .. } => panic!("unexpected challenge"),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ReplacementSnapshot {
    kind: CredentialKind,
    version: u64,
    payload_digest: [u8; 32],
    handle_target: String,
    audit_tip: Option<(i64, String)>,
}

fn replacement_snapshot(store: &EncryptedStore, handle: &str) -> ReplacementSnapshot {
    let record = store.get(API_ID).unwrap();
    ReplacementSnapshot {
        kind: record.kind,
        version: record.record_version,
        payload_digest: payload_hash(record.payload.expose()),
        handle_target: store.resolve_handle(handle).unwrap(),
        audit_tip: store.audit_tip().unwrap(),
    }
}

#[tokio::test]
async fn online_admin_replace_refuses_a_kind_change_without_writing() {
    let root = crate::support::temp_root("admin-kind-mismatch");
    let vaults = TwoVaults::new(&root).await;
    let vault = Vault::open(&vaults.a, None);
    vault.put_api_key();
    let store = vault.store();
    let handle = mint_handle().unwrap();
    store
        .put_handle_hash(&handle.hash, API_ID, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    let before = replacement_snapshot(store, &handle.raw);
    let outcome = vault
        .run(&AdminOpBody::Store {
            this_computer_only: None,
            items: None,
            v: ADMIN_OP_SCHEMA_V1,
            id: API_ID.into(),
            record: Box::new(VaultRecord::new_static(
                CredentialKind::Opaque,
                "operator",
                b"new".to_vec(),
                None,
            )),
            audit_op: AdminAuditOp::Overwrite,
            mode: StoreMode::ReplaceUnconditional,
        })
        .await;
    assert_eq!(refusal(outcome), format!(
        "kind_mismatch/permanent: '{API_ID}' holds a api_key; remove it first with ck auth remove --id {API_ID} to store a different kind."
    ));
    assert_eq!(replacement_snapshot(store, &handle.raw), before);
}

/// `peer_keys_read`'s reply announcing `public_hex` for `member`, in callosum's shape.
pub(super) fn peer_keys_reply(member: &str, public_hex: &str) -> Value {
    let fingerprint = member.strip_prefix("fed-computer:").unwrap();
    json!({ "peers": [{
        "fingerprint": fingerprint,
        "key_record": { "keys": { "vault_transfer_x25519": { "pub": public_hex, "version": "1" } } },
    }] })
}

/// Hand `method` calls on the stand-in to `receiver`'s home as the attested `caller`.
/// The home answers on the calling test's runtime (see [`answer_on_test_runtime`]).
fn route_to_home(vaults: &TwoVaults, method: &'static str, receiver: &Vault, caller: &str) {
    let admin = Arc::clone(&receiver.admin);
    let caller = caller.to_string();
    let test_runtime = tokio::runtime::Handle::current();
    vaults.callosum.answer(
        TARGET_MODULE,
        method,
        Reply::Handler(Responder(Arc::new(move |params: Value| {
            let admin = Arc::clone(&admin);
            let caller = caller.clone();
            let test_runtime = test_runtime.clone();
            Box::pin(async move {
                answer_on_test_runtime(&test_runtime, async move {
                    match admin.home().serve(&caller, method, &params).await {
                        HomeAnswer::Reply(body) => Reply::Ok(body),
                        HomeAnswer::InvalidParams(_) => {
                            Reply::RouteRefusal("invalid_params".into())
                        }
                    }
                })
                .await
            })
        }))),
    );
}

// ---------------------------------------------------------------------------------
// The self id
// ---------------------------------------------------------------------------------

#[tokio::test]
async fn authenticated_admin_bad_version_is_refused_before_any_outbound_request() {
    let root = crate::support::temp_root("admin-bad-outbound-version");
    let vaults = TwoVaults::new(&root).await;
    let vault = Vault::open(&vaults.b, None);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let observed = Arc::clone(&calls);
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::Handler(Responder(Arc::new(move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Reply::Ok(json!({"devices": []})) })
        }))),
    );
    let op = |v| AdminOpBody::FederationSelfSet {
        v,
        member: vault.member.clone(),
    };
    let audit = vault.store().audit_tip().unwrap();
    assert_eq!(
        refusal(vault.run(&op(99)).await),
        "unsupported admin op schema version/variant pairing 99 (module accepts v1 and v2 for their declared variants; ProviderSet accepts v2 and v3)"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(vault.store().audit_tip().unwrap(), audit);

    // The same body at its supported version reaches the observer.
    assert!(refusal(vault.run(&op(ADMIN_OP_SCHEMA_V2)).await)
        .starts_with("self_member_unchecked/permanent"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// `transfer init --self` and `federation self` accept only the id callosum computes
/// for this computer from the `self` key of a version 1.3 `paired_devices_read` reply;
/// a different id, or a reply with no `self`, is refused and nothing is written.
#[tokio::test]
async fn transfer_init_and_federation_self_check_the_id_against_callosums_self_key() {
    let root = crate::support::temp_root("admin-self");
    let vaults = TwoVaults::new(&root).await;
    let b = Vault::open(&vaults.b, None);
    let static_key = [0x5a_u8; 32];
    let actual = member_for_static_key(&static_key);
    let typo = "fed-computer:00000000000000000000000000000001".to_string();
    // A literal 1.3-shaped reply: devices of `{class, fingerprint, pairing_id}`, and
    // this computer's own static key under the top-level `self`.
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::Ok(json!({
            "devices": [{
                "class": "computer",
                "fingerprint": "aa11bb22cc33dd44ee55ff6600112233",
                "pairing_id": "pair-a",
            }],
            "self": { "static_public_key_hex": hex(&static_key) },
        })),
    );

    let init = |member: &str| AdminOpBody::TransferInit {
        v: ADMIN_OP_SCHEMA_V2,
        self_member: member.to_string(),
    };
    let mismatch = refusal(b.run(&init(&typo)).await);
    assert!(
        mismatch.starts_with("self_member_mismatch/permanent"),
        "{mismatch}"
    );
    assert!(
        mismatch.contains(&typo) && mismatch.contains(&actual),
        "{mismatch}"
    );
    assert!(b.store().meta(VAULT_TRANSFER_ID).is_err());
    assert_eq!(b.store().federation_self_member().unwrap(), None);

    let created = ok(b.run(&init(&actual)).await);
    assert_eq!(created["transfer_key"], "created");
    assert_eq!(
        b.store().federation_self_member().unwrap().as_deref(),
        Some(actual.as_str())
    );
    assert_eq!(
        b.store().get(VAULT_TRANSFER_ID).unwrap().kind,
        CredentialKind::KemKey
    );
    // Callosum can announce the key's public half: the one admitted grant exists.
    assert!(b.store().list_read_grants().unwrap().iter().any(|grant| {
        grant.principal_kind == "reserved"
            && grant.principal_id == "callosum"
            && grant.selector_kind == SelectorKind::Exact
            && grant.selector == VAULT_TRANSFER_ID
            && grant.operation == GrantOperation::Read
    }));
    // Running it again keeps the key.
    assert_eq!(ok(b.run(&init(&actual)).await)["transfer_key"], "existing");

    let set_self = |member: &str| AdminOpBody::FederationSelfSet {
        v: ADMIN_OP_SCHEMA_V2,
        member: member.to_string(),
    };
    let self_rows = audit_count(b.store(), AuditOp::FederationSelfSet);
    let mismatch = refusal(b.run(&set_self(&typo)).await);
    assert!(
        mismatch.starts_with("self_member_mismatch/permanent"),
        "{mismatch}"
    );
    assert_eq!(
        audit_count(b.store(), AuditOp::FederationSelfSet),
        self_rows
    );

    // A callosum older than 1.3 sends no `self`: the id cannot be checked, so it is
    // refused rather than accepted unchecked.
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::Ok(json!({ "devices": [] })),
    );
    let unchecked = refusal(b.run(&set_self(&actual)).await);
    assert!(
        unchecked.starts_with("self_member_unchecked/permanent"),
        "{unchecked}"
    );
    assert_eq!(
        audit_count(b.store(), AuditOp::FederationSelfSet),
        self_rows
    );
    let unchecked = refusal(b.run(&init(&actual)).await);
    assert!(
        unchecked.starts_with("self_member_unchecked/permanent"),
        "{unchecked}"
    );
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::RouteRefusal("fed_not_ready".into()),
    );
    for op in [set_self(&actual), init(&actual)] {
        assert_eq!(refusal(b.run(&op).await), "callosum_unavailable/transient");
    }
    assert_eq!(
        audit_count(b.store(), AuditOp::FederationSelfSet),
        self_rows
    );
}

// ---------------------------------------------------------------------------------
// Member grants
// ---------------------------------------------------------------------------------

/// A member grant records the member's current pairing id, which only callosum knows.
/// An unpaired member is `member_not_paired`, a failed lookup `callosum_unavailable`,
/// and a malformed member id is refused before any lookup: none of them writes a row
/// or an audit entry.
#[tokio::test]
async fn member_grant_reads_the_pairing_and_refuses_with_no_row() {
    let root = crate::support::temp_root("admin-member");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, Some(Duration::from_millis(800)));
    let member = vaults.requester_member().to_string();
    let grant = |member: &str| AdminOpBody::MemberGrant {
        v: ADMIN_OP_SCHEMA_V2,
        member: member.to_string(),
        operation: MemberGrantOperation::RemoteRead,
        selector: MemberGrantSelector::Category(CATEGORY.into()),
    };
    let nothing_written = |a: &Vault| {
        assert!(a.store().list_member_grants().unwrap().is_empty());
        assert_eq!(audit_count(a.store(), AuditOp::MemberGrantCreate), 0);
    };

    for bad in [
        "fed-computer:XYZ",
        "fed-phone:11223344556677889900112233445566",
    ] {
        let refused = refusal(a.run(&grant(bad)).await);
        assert!(refused.starts_with("invalid_member_id"), "{refused}");
    }
    assert!(!vaults.callosum.saw_method(PAIRED_DEVICES_READ));
    nothing_written(&a);

    let unpaired = refusal(a.run(&grant(&member)).await);
    assert!(
        unpaired.starts_with("member_not_paired/permanent"),
        "{unpaired}"
    );
    nothing_written(&a);

    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::RouteRefusal("fed_not_ready".into()),
    );
    let unavailable = refusal(a.run(&grant(&member)).await);
    assert_eq!(unavailable, "callosum_unavailable/transient");
    nothing_written(&a);

    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::RouteRefusal("fed_bad_request".into()),
    );
    assert!(refusal(a.run(&grant(&member)).await).starts_with("member_not_paired/permanent"));
    nothing_written(&a);

    let lookup = Held::new();
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::Hold(lookup.clone()),
    );
    tokio::time::pause();
    let mut call = a.spawn(grant(&member));
    lookup.arrived_before(&mut call).await;
    assert!(poll_once(&mut call).await.is_none());
    let stalled = refusal(resolved_after_advance(call, Duration::from_millis(801)).await);
    assert_eq!(stalled, "callosum_unavailable/transient");
    tokio::time::resume();
    nothing_written(&a);

    // Paired: the grant stores the current pairing id, and a re-pair followed by a
    // grant replaces it, with the new id in the audit payload.
    vaults.callosum.forget_answers();
    vaults.callosum.set_pairing(&member, Some(PAIRING));
    let granted = ok(a.run(&grant(&member)).await);
    assert_eq!(granted["pairing_id"], PAIRING);
    vaults.callosum.set_pairing(&member, Some("pair-2"));
    ok(a.run(&grant(&member)).await);
    let grants = a.store().list_member_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].pairing_id, "pair-2");
    let last = a
        .store()
        .read_audit(None)
        .unwrap()
        .into_iter()
        .rev()
        .find(|entry| entry.op == AuditOp::MemberGrantCreate.as_str())
        .unwrap();
    assert_eq!(
        last.payload_hash.as_deref(),
        Some(
            member_grant_payload_hash(
                MemberGrantOperation::RemoteRead,
                &MemberGrantSelector::Category(CATEGORY.into()),
                "pair-2",
            )
            .as_str()
        )
    );
    assert_eq!(last.actor, member);
}

/// A `secret_use` grant takes no selector and records the member's current pairing id
/// exactly as `remote_read` does, so a re-pair replaces the stored id and voids the
/// grant made under the old one. An exact or category selector is refused before the
/// pairing lookup, with no row and no audit entry.
#[tokio::test]
async fn a_secret_use_grant_is_selector_free_and_records_the_current_pairing() {
    let root = crate::support::temp_root("admin-member-secret-use");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, None);
    let member = vaults.requester_member().to_string();
    let grant = |selector: MemberGrantSelector| AdminOpBody::MemberGrant {
        v: ADMIN_OP_SCHEMA_V2,
        member: member.clone(),
        operation: MemberGrantOperation::SecretUse,
        selector,
    };

    for selector in [
        MemberGrantSelector::Exact(API_ID.into()),
        MemberGrantSelector::Category(CATEGORY.into()),
    ] {
        let refused = refusal(a.run(&grant(selector)).await);
        assert!(refused.starts_with("invalid_params/permanent"), "{refused}");
        assert!(
            refused.contains("secret_use takes no selector"),
            "{refused}"
        );
    }
    assert!(!vaults.callosum.saw_method(PAIRED_DEVICES_READ));
    assert!(a.store().list_member_grants().unwrap().is_empty());
    assert_eq!(audit_count(a.store(), AuditOp::MemberGrantCreate), 0);

    vaults.callosum.set_pairing(&member, Some(PAIRING));
    let granted = ok(a.run(&grant(MemberGrantSelector::None)).await);
    assert_eq!(granted["operation"], "secret_use");
    assert_eq!(granted["selector_kind"], "none");
    assert_eq!(granted["selector"], "");
    assert_eq!(granted["pairing_id"], PAIRING);
    vaults.callosum.set_pairing(&member, Some("pair-2"));
    ok(a.run(&grant(MemberGrantSelector::None)).await);
    let grants = a.store().list_member_grants().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].member_id, member);
    assert_eq!(grants[0].operation, MemberGrantOperation::SecretUse);
    assert_eq!(grants[0].selector, MemberGrantSelector::None);
    assert_eq!(grants[0].pairing_id, "pair-2");
    assert_eq!(audit_count(a.store(), AuditOp::MemberGrantCreate), 2);
}

// ---------------------------------------------------------------------------------
// The secret home
// ---------------------------------------------------------------------------------

const OTHER_HOME: &str = "fed-computer:0000000000000000000000000000000a";
const UNPAIRED: &str = "fed-computer:0000000000000000000000000000000b";

fn home_set(home: SecretHomeTarget) -> AdminOpBody {
    AdminOpBody::SecretHomeSet {
        v: ADMIN_OP_SCHEMA_V2,
        home,
    }
}

fn secret_put_op(name: &str) -> AdminOpBody {
    AdminOpBody::SecretPut(credentials_core::admin_ops::SecretPutBody::legacy(
        ADMIN_OP_SCHEMA_V2,
        api_key_put(name),
        None,
    ))
}

fn api_key_put(name: &str) -> SecretPut {
    use base64::Engine;
    SecretPut {
        port: None,
        kind: "agent_api_key".into(),
        name: name.into(),
        host: Some("x.test".into()),
        path_prefix: None,
        location: Some("authorization_bearer".into()),
        origin: None,
        rules: None,
        origins: None,
        program: None,
        r#use: None,
        targets: None,
        material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            deposit_plaintext(&SecretMaterial::ApiKey(
                credentials_core::secret::Secret::new(b"sk-agent-fixture".to_vec()),
            ))
            .expose(),
        ),
    }
}

fn secret_names(data_dir: &std::path::Path) -> Vec<String> {
    credentials_core::store::list_agent_secrets_read_only(&data_dir.join("store.db"))
        .unwrap()
        .map(|listing| listing.secrets.into_iter().map(|row| row.name).collect())
        .unwrap_or_default()
}

/// Write the setting straight into the store file, bypassing `home set` and its count,
/// to stand for a vault that holds leftover secrets while naming another home.
fn force_home_setting(data_dir: &std::path::Path, value: &str) {
    let conn = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, 0) \
         ON CONFLICT(name) DO UPDATE SET value=excluded.value",
        rusqlite::params![SECRET_HOME_SETTING, value],
    )
    .unwrap();
}

/// `home set <member>` is checked against callosum's pairing like `federation self`: a
/// malformed id, an unpaired member and a failed lookup are refused with nothing
/// written. `set self`, and a member id that is this computer's own (by the stored self
/// id, or by callosum's `self` key), store the literal `self`. Setting self and unsetting
/// also run offline; naming a member needs the daemon.
#[tokio::test]
async fn home_set_checks_the_member_against_callosum_and_stores_this_vault_as_self() {
    let root = crate::support::temp_root("admin-secret-home");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, Some(Duration::from_millis(800)));
    let set_rows = || audit_count(a.store(), AuditOp::SecretHomeSet);
    let member = |id: &str| home_set(SecretHomeTarget::Member(id.into()));

    let refused = refusal(a.run(&member("fed-computer:XYZ")).await);
    assert!(refused.starts_with("invalid_member_id"), "{refused}");
    assert!(!vaults.callosum.saw_method(PAIRED_DEVICES_READ));
    let refused = refusal(a.run(&member(UNPAIRED)).await);
    assert_eq!(
        refused,
        format!("member_not_paired/permanent: remedy_member={UNPAIRED}")
    );
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::RouteRefusal("fed_not_ready".into()),
    );
    vaults.callosum.set_pairing(OTHER_HOME, Some(PAIRING));
    let refused = refusal(a.run(&member(OTHER_HOME)).await);
    assert_eq!(refused, "callosum_unavailable/transient");
    vaults.callosum.answer(
        TARGET_MODULE,
        PAIRED_DEVICES_READ,
        Reply::RouteRefusal("fed_bad_request".into()),
    );
    assert_eq!(
        refusal(a.run(&member(OTHER_HOME)).await),
        format!("member_not_paired/permanent: remedy_member={OTHER_HOME}")
    );
    vaults.callosum.forget_answers();
    assert_eq!(a.store().secret_home_role(), SecretHomeRole::Single);
    assert_eq!(set_rows(), 0);

    // With no self id stored, the id callosum computes from this computer's own static
    // key (the stand-in's `self` is 0xab repeated) is this vault, so it is stored as self.
    let callosum_self = member_for_static_key(&[0xab; 32]);
    let stored = ok(a.run(&member(&callosum_self)).await);
    assert_eq!(stored, json!({ "home_member": "self", "changed": true }));
    assert_eq!(
        a.store().secret_home_role(),
        SecretHomeRole::Home { self_member: None }
    );

    // Clearing and setting self are local writes that the offline applier runs too.
    let cleared = credentials_core::admin_ops::apply(
        a.store(),
        home_set(SecretHomeTarget::Unset),
        "offline-cli",
        credentials_core::admin_approval::ApprovalContext::Offline,
    )
    .unwrap();
    assert_eq!(cleared, json!({ "home_member": null, "changed": true }));
    a.install_transfer_key();
    let own = a.member.clone();
    let stored = ok(a.run(&home_set(SecretHomeTarget::ThisVault)).await);
    assert_eq!(stored, json!({ "home_member": "self", "changed": true }));
    assert_eq!(
        a.store().secret_home_role(),
        SecretHomeRole::Home {
            self_member: Some(own.clone())
        }
    );
    // This vault's own stored id is stored as self too, which it already is.
    let again = ok(a.run(&member(&own)).await);
    assert_eq!(again, json!({ "home_member": "self", "changed": false }));

    let remote = ok(a.run(&member(OTHER_HOME)).await);
    assert_eq!(
        remote,
        json!({ "home_member": OTHER_HOME, "changed": true })
    );
    assert_eq!(
        a.store().secret_home_role(),
        SecretHomeRole::Remote {
            home_member: OTHER_HOME.into()
        }
    );
    let shown = credentials_core::store::secret_home_read_only(&vaults.a.data_dir.join("store.db"))
        .unwrap();
    assert_eq!(shown.setting.as_deref(), Some(OTHER_HOME));
    assert_eq!(shown.role.as_str(), "remote");
    assert_eq!(set_rows(), 4);

    // Naming a member offline is refused before any write; self and unset are not.
    assert!(member(OTHER_HOME).requires_daemon());
    assert!(!home_set(SecretHomeTarget::ThisVault).requires_daemon());
    assert!(!home_set(SecretHomeTarget::Unset).requires_daemon());
}

/// The role follows the intent table: unset is single, `self` is home whatever the self
/// id, another member is remote, a member with the self id absent or equal to it is
/// `remote_setup_incomplete`, and an unreadable value is `store_error`.
#[test]
fn the_secret_home_role_follows_the_setting_and_the_live_self_id() {
    let own = "fed-computer:0000000000000000000000000000000c";
    let cases = [
        (None, Some(own), SecretHomeRole::Single),
        (None, None, SecretHomeRole::Single),
        (
            Some("self"),
            Some(own),
            SecretHomeRole::Home {
                self_member: Some(own.into()),
            },
        ),
        (
            Some("self"),
            None,
            SecretHomeRole::Home { self_member: None },
        ),
        (
            Some(OTHER_HOME),
            Some(own),
            SecretHomeRole::Remote {
                home_member: OTHER_HOME.into(),
            },
        ),
        (
            Some(OTHER_HOME),
            None,
            SecretHomeRole::RemoteSetupIncomplete { self_member: None },
        ),
        (
            Some(own),
            Some(own),
            SecretHomeRole::RemoteSetupIncomplete {
                self_member: Some(own.into()),
            },
        ),
        (
            Some("fed-computer:XYZ"),
            Some(own),
            SecretHomeRole::StoreError,
        ),
    ];
    for (setting, self_member, role) in cases {
        assert_eq!(
            resolve_secret_home_role(setting, self_member),
            role,
            "{setting:?} with self {self_member:?}"
        );
    }
}

/// `home set <other member>` is refused while this vault holds secret state, naming
/// the counts; setting self and unsetting stay allowed. A home whose federation self id
/// changes afterwards stays a home and still takes puts, because `self` is symbolic.
#[tokio::test]
async fn naming_another_home_is_refused_with_the_counts_and_a_self_id_change_keeps_a_home() {
    let root = crate::support::temp_root("admin-secret-home-counts");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, None);
    a.install_transfer_key();
    vaults.callosum.set_pairing(OTHER_HOME, Some(PAIRING));
    ok(a.run(&home_set(SecretHomeTarget::ThisVault)).await);
    ok(a.run(&secret_put_op("ops-key")).await);

    let rows = audit_count(a.store(), AuditOp::SecretHomeSet);
    let refused = refusal(
        a.run(&home_set(SecretHomeTarget::Member(OTHER_HOME.into())))
            .await,
    );
    assert!(
        refused.starts_with(
            "secret_home_not_empty/permanent: agent_secrets=1 grants=0 flow_grants=0 \
             pending_requests=0"
        ),
        "{refused}"
    );
    assert_eq!(audit_count(a.store(), AuditOp::SecretHomeSet), rows);

    // A changed self id moves nothing: the setting is still the literal `self`.
    a.store()
        .set_federation_self_member_audited(
            "fed-computer:0000000000000000000000000000000d",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    assert_eq!(
        a.store().secret_home_role(),
        SecretHomeRole::Home {
            self_member: Some("fed-computer:0000000000000000000000000000000d".into())
        }
    );
    ok(a.run(&secret_put_op("second-key")).await);

    // Clearing is always allowed, secrets or not, and so is setting self again.
    ok(a.run(&home_set(SecretHomeTarget::Unset)).await);
    assert_eq!(a.store().secret_home_role(), SecretHomeRole::Single);
    ok(a.run(&home_set(SecretHomeTarget::ThisVault)).await);
    assert_eq!(
        secret_names(&vaults.a.data_dir),
        vec!["ops-key".to_string(), "second-key".to_string()]
    );
}

/// On a remote-role vault, `admin.secret_put` online and offline and a phone deposit are
/// refused `secret_home_elsewhere` with the home as `remedy_member`, and create no row.
/// Leftover state can still be listed, deleted and revoked.
#[tokio::test]
async fn a_remote_role_vault_refuses_puts_and_deposits_but_allows_cleanup() {
    let root = crate::support::temp_root("admin-secret-home-remote");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, None);
    a.install_transfer_key();
    a.store().ensure_secret_deposit_key().unwrap();
    ok(a.run(&secret_put_op("leftover")).await);
    force_home_setting(&vaults.a.data_dir, OTHER_HOME);
    let stores = || audit_count(a.store(), AuditOp::SecretStore);
    let before = stores();
    let elsewhere = format!("secret_home_elsewhere/permanent: remedy_member={OTHER_HOME}");

    assert_eq!(refusal(a.run(&secret_put_op("new-key")).await), elsewhere);
    match credentials_core::admin_ops::apply(
        a.store(),
        secret_put_op("new-key"),
        "offline-cli",
        credentials_core::admin_approval::ApprovalContext::Offline,
    ) {
        Err(error) => assert_eq!(error.to_string(), elsewhere),
        Ok(value) => panic!("offline put stored {value}"),
    }

    let fingerprint = "33333333333333333333333333333333";
    let phone = |op: &PhoneOperation| {
        a.store()
            .secret_phone_operation(fingerprint, Some("pair-p"), 1, op, || true, || 1)
            .unwrap()
    };
    phone(&PhoneOperation::Register {
        deposit_pub: vec![2; 32],
        approval_pub: vec![3; 65],
    });
    let deposit = phone(&PhoneOperation::Deposit(PhoneDeposit {
        deposit_id: "0123456789abcdef0123456789abcdef".into(),
        member_id: a.member.clone(),
        name: "phone-key".into(),
        scope: SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: "authorization_bearer".into(),
        },
        enc: vec![0; 32],
        ciphertext: vec![0; 48],
    }));
    assert_eq!(
        deposit,
        json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":OTHER_HOME}})
    );
    assert_eq!(stores(), before);
    assert_eq!(
        secret_names(&vaults.a.data_dir),
        vec!["leftover".to_string()]
    );

    // Cleanup stays open: revoke answers for an unknown grant, delete removes the row.
    let revoked = ok(a
        .run(&AdminOpBody::SecretRevokeGrant {
            v: ADMIN_OP_SCHEMA_V2,
            request: SecretRevokeGrantRequest::Plain {
                grant_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".into(),
            },
        })
        .await);
    assert!(revoked.get("outcome").is_some(), "{revoked}");
    credentials_core::store::list_agent_secret_grants_read_only(
        &vaults.a.data_dir.join("store.db"),
    )
    .unwrap();
    ok(a.run(&AdminOpBody::SecretDelete {
        computer: None,
        items: None,
        v: ADMIN_OP_SCHEMA_V2,
        name: "leftover".into(),
    })
    .await);
    assert!(secret_names(&vaults.a.data_dir).is_empty());
}

/// A put held at a test gate inside its write transaction while `home set <other>` runs
/// cannot end with both committed: the set waits for the put and then refuses with the
/// count, or, had the set committed first, the put would be refused by the new setting.
/// The sequential half checks that second order directly.
#[test]
fn a_put_held_at_a_gate_during_home_set_blocks_the_set_or_is_refused() {
    let root = crate::support::temp_root("admin-secret-home-gate");
    let home = HomeStore::open(&root.join("vault"));
    let store = Arc::clone(&home.store);
    store
        .set_federation_self_member_audited(
            "fed-computer:0000000000000000000000000000000c",
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();

    let (entered_tx, entered) = std::sync::mpsc::channel::<()>();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = std::sync::Mutex::new(release_rx);
    let putter = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            store.secret_put_audited_with_gate(&api_key_put("gated"), "test", &|| {
                entered_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
            })
        })
    };
    entered.recv().unwrap();
    let (started_tx, started) = std::sync::mpsc::channel::<()>();
    let setter = {
        let store = Arc::clone(&store);
        std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            store.set_secret_home_audited(Some(OTHER_HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        })
    };
    started.recv().unwrap();
    release.send(()).unwrap();
    let put = putter.join().unwrap();
    let set = setter.join().unwrap();
    match (&put, &set) {
        (Ok(_), Err(StoreOpError::SecretHomeNotEmpty { agent_secrets, .. })) => {
            assert_eq!(*agent_secrets, 1);
            assert_eq!(store.secret_home_role().as_str(), "single");
        }
        (Err(StoreOpError::SecretHomeElsewhere { home_member }), Ok(_)) => {
            assert_eq!(home_member, OTHER_HOME);
        }
        other => panic!("the put and the set did not serialize: {other:?}"),
    }

    // The other order: a committed `home set` refuses the next put, and nothing is stored.
    store
        .secret_operator_delete_audited("gated", "test")
        .unwrap_or_default();
    store
        .set_secret_home_audited(Some(OTHER_HOME), AuditCtx::admin(AuditOp::SecretHomeSet))
        .unwrap();
    let gate_reached = std::sync::atomic::AtomicBool::new(false);
    let refused = store.secret_put_audited_with_gate(&api_key_put("late"), "test", &|| {
        gate_reached.store(true, Ordering::SeqCst);
    });
    assert!(
        matches!(&refused, Err(StoreOpError::SecretHomeElsewhere { home_member }) if home_member == OTHER_HOME),
        "{refused:?}"
    );
    assert!(!gate_reached.load(Ordering::SeqCst));
    assert!(credentials_core::store::list_agent_secrets_read_only(
        &root.join("vault").join("store.db")
    )
    .unwrap()
    .unwrap()
    .secrets
    .is_empty());
}

// ---------------------------------------------------------------------------------
// Send, accept and the budget
// ---------------------------------------------------------------------------------

/// A send's key lookup and delivery share one 10 s budget, so a lookup that stalls
/// most of it and a delivery that never answers still give the operator a definite
/// reply well inside the CLI's 15 s wait: the committed transfer, kept for `--resume`.
#[tokio::test]
async fn a_stalled_key_lookup_and_a_stalled_delivery_give_a_definite_reply_inside_15_s() {
    let root = crate::support::temp_root("admin-stall");
    let vaults = TwoVaults::new(&root).await;
    // The production budget: this test is about the real numbers.
    let b = Vault::open(&vaults.b, None);
    b.install_transfer_key();
    b.put_api_key();
    let receiver = vaults.home_member().to_string();
    let receiver_key = hex(&[7u8; 32]);
    let lookup = Held::new();
    let delivery = Held::new();
    vaults
        .callosum
        .answer(TARGET_MODULE, PEER_KEYS_READ, Reply::Hold(lookup.clone()));
    vaults.callosum.answer(
        TARGET_MODULE,
        OP_TRANSFER_DELIVER,
        Reply::Hold(delivery.clone()),
    );

    let admin = Arc::clone(&b.admin);
    let to = receiver.clone();
    tokio::time::pause();
    let mut send = tokio::spawn(async move {
        run_on(
            &admin,
            &AdminOpBody::TransferSend {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: API_ID.into(),
                to,
            },
        )
        .await
    });
    lookup.arrived_before(&mut send).await;
    tokio::time::advance(Duration::from_secs(6)).await;
    assert!(!send.is_finished(), "the key lookup is still held");
    lookup.release(Reply::Ok(peer_keys_reply(&receiver, &receiver_key)));
    delivery.arrived_before(&mut send).await;
    assert!(
        poll_once(&mut send).await.is_none(),
        "the delivery is still held"
    );
    let report = ok(resolved_after_advance(send, Duration::from_millis(4_001)).await);
    assert!(vaults.callosum.saw_method(OP_TRANSFER_DELIVER));
    assert_eq!(report["reply"], "home_unreachable");
    assert_eq!(report["reply_class"], "transient");
    assert_eq!(report["row_kept"], true);
    let rows = b.store().list_outgoing_transfers().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].transfer_id, report["transfer_id"].as_str().unwrap());
    assert_eq!(audit_count(b.store(), AuditOp::TransferOut), 1);
}

/// A key lookup that never answers ends the send inside the budget with
/// `callosum_unavailable`, and nothing is committed.
#[tokio::test]
async fn a_key_lookup_that_never_answers_commits_nothing_and_answers_inside_15_s() {
    let root = crate::support::temp_root("admin-stall-lookup");
    let vaults = TwoVaults::new(&root).await;
    let b = Vault::open(&vaults.b, None);
    b.install_transfer_key();
    b.put_api_key();
    let lookup = Held::new();
    vaults
        .callosum
        .answer(TARGET_MODULE, PEER_KEYS_READ, Reply::Hold(lookup.clone()));
    tokio::time::pause();
    let mut call = b.spawn(AdminOpBody::TransferSend {
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: API_ID.into(),
        to: vaults.home_member().into(),
    });
    lookup.arrived_before(&mut call).await;
    assert!(poll_once(&mut call).await.is_none());
    let refused = refusal(resolved_after_advance(call, Duration::from_millis(10_001)).await);
    assert_eq!(refused, "callosum_unavailable/transient");
    assert!(b.store().list_outgoing_transfers().unwrap().is_empty());
    assert_eq!(audit_count(b.store(), AuditOp::TransferOut), 0);
    assert!(!vaults.callosum.saw_method(OP_TRANSFER_DELIVER));
}

/// The record's admin lock is held only around the send's synchronous commit. While
/// the stand-in holds the key lookup, and again (after the commit) while it holds the
/// delivery, another admin write to the same credential takes that lock and finishes
/// without waiting for either outbound reply, and the send is still outstanding.
#[tokio::test]
async fn the_admin_lock_is_not_held_across_an_outbound_await() {
    let root = crate::support::temp_root("admin-lock");
    let vaults = TwoVaults::new(&root).await;
    // A 10-minute budget, far longer than this test needs to release each held call, so
    // the test decides when each call ends, not the budget.
    let b = Vault::open(&vaults.b, Some(Duration::from_secs(600)));
    b.install_transfer_key();
    b.put_api_key();
    let receiver = vaults.home_member().to_string();
    let lookup = Held::new();
    let delivery = Held::new();
    vaults
        .callosum
        .answer(TARGET_MODULE, PEER_KEYS_READ, Reply::Hold(lookup.clone()));
    vaults.callosum.answer(
        TARGET_MODULE,
        OP_TRANSFER_DELIVER,
        Reply::Hold(delivery.clone()),
    );

    let admin = Arc::clone(&b.admin);
    let to = receiver.clone();
    let send = tokio::spawn(async move {
        run_on(
            &admin,
            &AdminOpBody::TransferSend {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: API_ID.into(),
                to,
            },
        )
        .await
    });
    let set_category = |category: &str| AdminOpBody::SetCategory {
        items: None,
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: API_ID.into(),
        mode: SetCategoryMode::Add,
        categories: vec![category.into()],
    };

    // Freeze the send's deadline so a write cannot appear to succeed only because
    // the held lookup or delivery timed out and released the admin lock.
    tokio::time::pause();
    // The send is waiting on its key lookup.
    lookup.arrived().await;
    let during_lookup = poll_until_ready(run_on(&b.admin, &set_category(CATEGORY))).await;
    assert!(
        during_lookup.is_some(),
        "an admin write to the record waited while the send's key lookup was outstanding"
    );
    ok(during_lookup.unwrap());
    assert!(!send.is_finished(), "the send waits for its key lookup");
    assert!(b.store().list_outgoing_transfers().unwrap().is_empty());

    // Release the lookup: the send commits, then waits on its delivery.
    lookup.release(Reply::Ok(peer_keys_reply(&receiver, &hex(&[7u8; 32]))));
    delivery.arrived().await;
    assert_eq!(b.store().list_outgoing_transfers().unwrap().len(), 1);
    let during_delivery = poll_until_ready(run_on(&b.admin, &set_category("search"))).await;
    assert!(
        during_delivery.is_some(),
        "an admin write to the record waited while the send's delivery was outstanding"
    );
    ok(during_delivery.unwrap());
    assert!(!send.is_finished(), "the send waits for its delivery");

    delivery.release(Reply::Ok(json!({ "state": "pending" })));
    let report = ok(wait_for_signal(send).await.unwrap());
    assert_eq!(report["reply"], "pending");
    assert_eq!(report["row_kept"], true);
    let categories = b.store().categories(API_ID).unwrap();
    assert!(
        categories.contains(&CATEGORY.to_string()) && categories.contains(&"search".to_string())
    );
}

/// A send from A and the accept on B, both through the admin hook: the record exists
/// on B only after accept, with its categories, and a second accept is a no-op.
#[tokio::test]
async fn send_and_accept_run_through_the_admin_hook() {
    let root = crate::support::temp_root("admin-send-accept");
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, Some(Duration::from_secs(4)));
    let b = Vault::open(&vaults.b, Some(Duration::from_secs(4)));
    let a_public = a.install_transfer_key();
    let b_public = b.install_transfer_key();
    a.put_api_key();
    a.store()
        .set_categories_audited(
            API_ID,
            SetCategoryMode::Set,
            &[CATEGORY.to_string()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    vaults.callosum.announce_peer_key(&a.member, &a_public);
    vaults.callosum.announce_peer_key(&b.member, &b_public);
    vaults.callosum.set_pairing(&a.member, Some(PAIRING));
    b.store()
        .create_member_grant_audited(
            &a.member,
            MemberGrantOperation::TransferDeliver,
            &MemberGrantSelector::None,
            PAIRING,
        )
        .unwrap();
    route_to_home(&vaults, OP_TRANSFER_DELIVER, &b, &a.member);

    let report = ok(a
        .run(&AdminOpBody::TransferSend {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: API_ID.into(),
            to: b.member.clone(),
        })
        .await);
    assert_eq!(report["reply"], "pending", "{report}");
    assert!(
        b.store().meta(API_ID).is_err(),
        "nothing exists before accept"
    );

    let receive = ok(b
        .run(&AdminOpBody::TransferReceive {
            v: ADMIN_OP_SCHEMA_V2,
        })
        .await);
    let pending = receive["pending"].as_array().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0]["sender"], a.member.as_str());
    let transfer_id = pending[0]["transfer_id"].as_str().unwrap().to_string();

    let lookup = Held::new();
    vaults
        .callosum
        .answer(TARGET_MODULE, PEER_KEYS_READ, Reply::Hold(lookup.clone()));
    let mut stale = b.spawn(AdminOpBody::TransferAccept {
        v: ADMIN_OP_SCHEMA_V2,
        transfer_id: transfer_id.clone(),
        from: a.member.clone(),
        replace: false,
    });
    lookup.arrived_before(&mut stale).await;
    let lowerings = b
        .store()
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    b.store().record_safety_lowerings(lowerings).unwrap();
    let before = b.store().audit_tip().unwrap();
    lookup.release(Reply::Ok(peer_keys_reply(&a.member, &a_public)));
    assert_eq!(
        refusal(wait_for_signal(stale).await.unwrap()),
        "approval_stale/transient"
    );
    let row = b
        .store()
        .incoming_transfer(&a.member, &transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        row.state,
        credentials_core::federation::IncomingTransferState::Pending
    );
    assert!(matches!(
        b.store().meta(API_ID),
        Err(StoreOpError::NotFound)
    ));
    assert_eq!(b.store().audit_tip().unwrap(), before);
    let lowerings = b
        .store()
        .record_safety_raises(credentials_core::settings::SafetySettings::default())
        .unwrap();
    b.store().record_safety_lowerings(lowerings).unwrap();
    vaults.callosum.answer(
        TARGET_MODULE,
        PEER_KEYS_READ,
        Reply::Ok(peer_keys_reply(&a.member, &a_public)),
    );

    let store = b.store();
    store
        .create(
            API_ID,
            &VaultRecord::new_static(
                CredentialKind::Opaque,
                "operator",
                b"existing".to_vec(),
                None,
            ),
        )
        .unwrap();
    let handle = mint_handle().unwrap();
    store
        .put_handle_hash(&handle.hash, API_ID, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    let before = replacement_snapshot(store, &handle.raw);
    let refused = refusal(
        b.run(&AdminOpBody::TransferAccept {
            v: ADMIN_OP_SCHEMA_V2,
            transfer_id: transfer_id.clone(),
            from: a.member.clone(),
            replace: true,
        })
        .await,
    );
    assert_eq!(refused, format!(
        "kind_mismatch/permanent: '{API_ID}' holds a opaque; remove it first with ck auth remove --id {API_ID} to store a different kind."
    ));
    assert_eq!(replacement_snapshot(store, &handle.raw), before);
    let pending = store
        .incoming_transfer(&a.member, &transfer_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        pending.state,
        credentials_core::federation::IncomingTransferState::Pending
    );
    store
        .remove_audited(API_ID, AuditCtx::admin(AuditOp::Remove))
        .unwrap();

    let accept = AdminOpBody::TransferAccept {
        v: ADMIN_OP_SCHEMA_V2,
        transfer_id: transfer_id.clone(),
        from: a.member.clone(),
        replace: false,
    };
    let accepted = ok(b.run(&accept).await);
    assert_eq!(accepted["state"], "accepted");
    assert_eq!(accepted["credential_id"], API_ID);
    assert_eq!(b.store().get(API_ID).unwrap().payload.expose(), b"sk-test");
    assert_eq!(
        b.store().categories(API_ID).unwrap(),
        vec![CATEGORY.to_string()]
    );
    assert_eq!(audit_count(b.store(), AuditOp::TransferIn), 1);

    let again = ok(b.run(&accept).await);
    assert_eq!(again["already_decided"], true);
    assert_eq!(audit_count(b.store(), AuditOp::TransferIn), 1);
}

// ---------------------------------------------------------------------------------
// Remote records
// ---------------------------------------------------------------------------------

fn login_record(adapter: &str) -> VaultRecord {
    VaultRecord::new_oauth(
        "opencode",
        adapter,
        OAuthCredential {
            access_token: "access-home-1".to_string().into(),
            refresh_token: "refresh-home-1".to_string().into(),
            expires_at_ms: Some(wall_ms() + 3_600_000),
            token_url: "https://token.test/oauth".into(),
            client_id: Some("client".into()),
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access-home-1".to_vec(),
    )
}

/// A as home of a login granted to B, with both transfer keys
/// announced, and A's home answering B's token fetches through the stand-in.
async fn remote_rig(
    tag: &str,
    id: &str,
    adapter: &str,
) -> (
    credentials_core::test_support::TestTempDir,
    TwoVaults,
    Vault,
    Vault,
) {
    let root = crate::support::temp_root(tag);
    let vaults = TwoVaults::new(&root).await;
    let a = Vault::open(&vaults.a, Some(Duration::from_secs(4)));
    let b = Vault::open(&vaults.b, Some(Duration::from_secs(4)));
    let a_public = a.install_transfer_key();
    let b_public = b.install_transfer_key();
    vaults.callosum.announce_peer_key(&a.member, &a_public);
    vaults.callosum.announce_peer_key(&b.member, &b_public);
    vaults.callosum.set_pairing(&b.member, Some(PAIRING));
    a.store().create(id, &login_record(adapter)).unwrap();
    a.store()
        .set_categories_audited(
            id,
            SetCategoryMode::Set,
            &[CATEGORY.to_string()],
            AuditCtx::admin(AuditOp::SetCategory),
        )
        .unwrap();
    a.store()
        .create_member_grant_audited(
            &b.member,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Exact(id.into()),
            PAIRING,
        )
        .unwrap();
    route_to_home(&vaults, OP_REMOTE_TOKEN, &a, &b.member);
    (root, vaults, a, b)
}

#[tokio::test]
async fn relay_own_names_stay_local_on_every_federation_door_without_the_mark() {
    use credentials_core::federation::{NewOutgoingTransfer, SealedTransfer};
    use credentials_core::{seal, RecordBinding};

    let (_root, vaults, a, b) = remote_rig("relay-own-custody", LOGIN_ID, "anthropic").await;
    let own_login = "relay-own:github";
    let own_static = "relay-own:github-apps";
    let key = MasterKey::from_bytes(MASTER_KEY);
    let db = rusqlite::Connection::open(vaults.a.data_dir.join("store.db")).unwrap();
    // Model an older vault's unmarked rows, including a login that would otherwise
    // qualify for category-based remote reads and listings.
    for (id, record) in [
        (own_login, login_record("anthropic")),
        (
            own_static,
            VaultRecord::new_static(CredentialKind::Opaque, "fixture", b"fixture".to_vec(), None),
        ),
    ] {
        let envelope = seal(
            &key,
            &record.encode().unwrap(),
            &RecordBinding {
                credential_id: id,
                record_version: 1,
            },
        )
        .unwrap();
        db.execute(
            "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, 'active', ?3, 0, 0, 'operator')",
            rusqlite::params![id, hex(key.key_id().as_bytes()), envelope],
        )
        .unwrap();
        assert!(a.store().get(id).is_ok());
        assert!(!a.store().is_this_computer_only(id).unwrap());
    }
    db.execute(
        "INSERT INTO credential_categories (credential_id, category) VALUES (?1, ?2)",
        (own_login, CATEGORY),
    )
    .unwrap();
    a.store()
        .create_member_grant_audited(
            &b.member,
            MemberGrantOperation::RemoteRead,
            &MemberGrantSelector::Category(CATEGORY.into()),
            PAIRING,
        )
        .unwrap();

    let transfer_id = "12".repeat(16);
    a.store()
        .commit_outgoing_transfer_audited(&NewOutgoingTransfer {
            transfer_id: transfer_id.clone(),
            receiver_member: b.member.clone(),
            credential_id: own_static.into(),
            sealed: SealedTransfer {
                enc: vec![0],
                ciphertext: vec![0],
                aad: vec![0],
            },
            created_at_ms: wall_ms(),
        })
        .unwrap();
    for (op, code, detail) in [
        (
            AdminOpBody::TransferSend {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: own_static.into(),
                to: b.member.clone(),
            },
            "transfer_ineligible",
            "reason=this_computer_only",
        ),
        (
            AdminOpBody::TransferResume {
                v: ADMIN_OP_SCHEMA_V2,
                transfer_id,
            },
            "transfer_ineligible",
            "reason=this_computer_only",
        ),
        (
            AdminOpBody::RemoteAdd {
                v: ADMIN_OP_SCHEMA_V2,
                credential_id: own_login.into(),
                home: b.member.clone(),
            },
            "not_found",
            "permanent",
        ),
    ] {
        let answer = refusal(a.run(&op).await);
        assert!(
            answer.contains(code) && answer.contains(detail),
            "{}: {answer}",
            op.op_name()
        );
    }

    let pem = b.store().get(VAULT_TRANSFER_ID).unwrap();
    let (_, recipient_key_id) =
        credentials_core::kem::public_half(std::str::from_utf8(pem.payload.expose()).unwrap())
            .unwrap();
    for (id, visible) in [(LOGIN_ID, true), (own_login, false)] {
        let aad = json!({"credential_id":id,"requester":b.member,"home":a.member,"nonce":"00112233445566778899aabbccddeeff","recipient_key_id":recipient_key_id}).to_string();
        let HomeAnswer::Reply(reply) = a
            .admin
            .home()
            .serve(&b.member, OP_REMOTE_TOKEN, &json!({"aad":aad}))
            .await
        else {
            panic!("expected a remote token reply");
        };
        if visible {
            assert!(reply["ciphertext"].is_string());
        } else {
            assert_eq!(reply["error"]["code"], "not_found");
        }
    }
    let rows = a
        .admin
        .home()
        .remote_watch_projection(&b.member, PAIRING)
        .unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row.credential_id.as_str())
            .collect::<Vec<_>>(),
        [LOGIN_ID]
    );
}

fn reader(b: &Vault, fixture: &VaultFixture, adapters: &[&str]) -> Arc<RemoteReader> {
    let reader = RemoteReader::new(
        Arc::clone(&b.home_store.store),
        adapters.iter().map(|name| name.to_string()),
    );
    assert!(reader.attach_outbound(fixture.outbound.clone()));
    Arc::new(reader)
}

fn seed_home_watch(b: &Vault, home: &str, state: RemoteHomeState) -> RemoteRecord {
    b.store()
        .remote_watch_apply_audited(
            home,
            PAIRING,
            &[RemoteWatchRow {
                credential_id: LOGIN_ID.into(),
                state,
                refresh_adapter: Some("anthropic".into()),
                identity: Default::default(),
                categories: vec![CATEGORY.into()],
                provider_ids: None,
                detected_plan: None,
                home_version: 17,
                condition: None,
                resource: None,
            }],
            RemoteWatchApplyMode::Full,
            &[],
        )
        .unwrap();
    b.store().remote_record(LOGIN_ID).unwrap().unwrap()
}

#[tokio::test]
async fn home_watch_operator_commands_refuse_remove_category_and_different_home_without_writes() {
    let root = crate::support::temp_root("admin-watch-refuse");
    let vaults = TwoVaults::new(&root).await;
    let b = Vault::open(&vaults.b, None);
    let home = vaults.home_member();
    seed_home_watch(&b, home, RemoteHomeState::Active);
    let inventory = b.store().remote_inventory().unwrap();
    let audits = b.store().read_audit(None).unwrap();
    let generation = b.store().grants_generation().unwrap();
    let writes = b.store().subscribe_writes();
    let calls = vaults.callosum.methods(TARGET_MODULE);
    let expected = format!(
        "remote_record_home_watch/permanent: {LOGIN_ID} is kept by {home}'s vault-sharing switch"
    );
    for op in [
        AdminOpBody::RemoteRemove {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: LOGIN_ID.into(),
        },
        AdminOpBody::SetCategory {
            items: None,
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: LOGIN_ID.into(),
            mode: SetCategoryMode::Set,
            categories: vec!["custom-team".into()],
        },
        AdminOpBody::RemoteAdd {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: LOGIN_ID.into(),
            home: b.member.clone(),
        },
    ] {
        assert_eq!(refusal(b.run(&op).await), expected);
        assert_eq!(b.store().remote_inventory().unwrap(), inventory);
        assert_eq!(b.store().read_audit(None).unwrap(), audits);
        assert_eq!(b.store().grants_generation().unwrap(), generation);
        assert!(!writes.has_changed().unwrap());
    }
    assert_eq!(vaults.callosum.methods(TARGET_MODULE), calls);
}

#[tokio::test]
async fn home_watch_operator_add_converts_needs_reauth_without_fetch_and_keeps_add_reply() {
    let root = crate::support::temp_root("admin-watch-convert");
    let vaults = TwoVaults::new(&root).await;
    let b = Vault::open(&vaults.b, None);
    // No home route or transfer setup exists. An attempted fetch cannot succeed.
    assert!(b
        .admin
        .attach_remote_reader(reader(&b, &vaults.b, &FAKE_ADAPTERS)));
    let home = vaults.home_member();
    let before = seed_home_watch(&b, home, RemoteHomeState::NeedsReauth);
    let calls = vaults.callosum.methods(TARGET_MODULE);
    let added = ok(b
        .run(&AdminOpBody::RemoteAdd {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: LOGIN_ID.into(),
            home: home.into(),
        })
        .await);
    assert_eq!(
        added,
        json!({
            "credential_id": LOGIN_ID,
            "home": home,
            "incarnation": before.incarnation,
            "last_home_version": 17,
            "refresh_adapter": "anthropic",
            "categories": [CATEGORY],
        })
    );
    let mut expected = before;
    expected.source = RemoteRecordSource::Operator;
    expected.home_pairing_id = None;
    assert_eq!(
        b.store().remote_record(LOGIN_ID).unwrap().unwrap(),
        expected
    );
    assert_eq!(vaults.callosum.methods(TARGET_MODULE), calls);
    let audits = b.store().read_audit(None).unwrap();
    assert_eq!(audits.len(), 2);
    assert_eq!(audits[1].op, "remote_add");
    assert_eq!(audits[1].actor, home);
    assert_eq!(audits[1].alarm_reason.as_deref(), Some("admin_write"));
    assert_eq!(b.store().verify_audit_chain().unwrap(), None);
    for home in [home, b.member.as_str()] {
        assert_eq!(
            refusal(
                b.run(&AdminOpBody::RemoteAdd {
                    v: ADMIN_OP_SCHEMA_V2,
                    credential_id: LOGIN_ID.into(),
                    home: home.into(),
                })
                .await
            ),
            "credential already exists"
        );
    }
    assert_eq!(vaults.callosum.methods(TARGET_MODULE), calls);
    assert_eq!(b.store().read_audit(None).unwrap(), audits);
}

/// `remote add` fetches once from the home and stores only its description, through
/// the same reader and reply validation a consumer read uses: a reply naming an adapter
/// this vault does not register is refused with no row. A handle cannot be minted for
/// the remote id, and an id held locally is refused before any fetch.
#[tokio::test]
async fn remote_add_stores_the_home_description_and_refuses_an_unregistered_adapter() {
    let (_root, vaults, _a, b) = remote_rig("admin-remote", LOGIN_ID, "anthropic").await;
    let add = AdminOpBody::RemoteAdd {
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: LOGIN_ID.into(),
        home: vaults.home_member().into(),
    };

    // A vault that registers no `anthropic` adapter.
    let narrow = Arc::new({
        let key = MasterKey::from_bytes(MASTER_KEY);
        let admin = AdminSurface::new(
            Arc::clone(&b.home_store.engine),
            AdminMacKey::derive(&key),
            VAULT_ID,
            key.key_id(),
        );
        assert!(admin.home().attach_outbound(vaults.b.outbound.clone()));
        assert!(admin.attach_remote_reader(reader(&b, &vaults.b, &["openai"])));
        admin
    });
    let refused = refusal(run_on(&narrow, &add).await);
    assert!(
        refused.starts_with("remote_reply_invalid/permanent"),
        "{refused}"
    );
    assert!(b.store().list_remote_records().unwrap().is_empty());
    assert_eq!(audit_count(b.store(), AuditOp::RemoteAdd), 0);

    assert!(b
        .admin
        .attach_remote_reader(reader(&b, &vaults.b, &FAKE_ADAPTERS)));
    let added = ok(b.run(&add).await);
    assert_eq!(added["home"], vaults.home_member());
    let records = b.store().list_remote_records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].refresh_adapter.as_deref(), Some("anthropic"));
    assert_eq!(
        b.store().remote_inventory().unwrap()[0].categories,
        vec![CATEGORY.to_string()]
    );
    assert_eq!(audit_count(b.store(), AuditOp::RemoteAdd), 1);

    let mint = refusal(
        b.run(&AdminOpBody::MintHandle {
            v: ADMIN_OP_SCHEMA_V1,
            id: LOGIN_ID.into(),
        })
        .await,
    );
    assert!(mint.starts_with("remote_record/permanent"), "{mint}");

    b.put_api_key();
    let fetches = vaults.callosum.methods(TARGET_MODULE).len();
    let local = refusal(
        b.run(&AdminOpBody::RemoteAdd {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: API_ID.into(),
            home: vaults.home_member().into(),
        })
        .await,
    );
    assert!(local.starts_with("credential_id_is_local"), "{local}");
    assert_eq!(vaults.callosum.methods(TARGET_MODULE).len(), fetches);
}

#[tokio::test]
async fn remote_add_decline_makes_no_outbound_calls() {
    use claustrum_daemon::test_access::operator_confirmation::{refused, StandIn};
    let (_root, vaults, _a, b) = remote_rig("admin-remote-decline", LOGIN_ID, "anthropic").await;
    assert!(b
        .admin
        .attach_remote_reader(reader(&b, &vaults.b, &FAKE_ADAPTERS)));
    b.store()
        .record_safety_raises(credentials_core::settings::SafetySettings::STRICT)
        .unwrap();
    let confirmer = StandIn::attach(
        &b.admin,
        Ok(refused(
            subc_protocol::error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        )),
        None,
    );
    let before = vaults.callosum.methods(TARGET_MODULE);
    let result = b
        .run(&AdminOpBody::RemoteAdd {
            v: ADMIN_OP_SCHEMA_V2,
            credential_id: LOGIN_ID.into(),
            home: vaults.home_member().into(),
        })
        .await;
    assert_eq!(refusal(result), "approval_declined/permanent");
    assert_eq!(confirmer.requests.lock().unwrap().len(), 1);
    assert_eq!(vaults.callosum.methods(TARGET_MODULE), before);
    assert!(b.store().remote_record(LOGIN_ID).unwrap().is_none());
    assert_eq!(audit_count(b.store(), AuditOp::RemoteAdd), 0);
}

#[tokio::test]
async fn remote_add_provider_ids_seed_from_catalog_and_remain_operator_editable() {
    let id = "oauth:xai";
    let (_root, vaults, _a, b) = remote_rig("admin-remote-catalog", id, "xai").await;
    assert!(b
        .admin
        .attach_remote_reader(reader(&b, &vaults.b, &FAKE_ADAPTERS)));
    ok(b.run(&AdminOpBody::RemoteAdd {
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: id.into(),
        home: vaults.home_member().into(),
    })
    .await);
    assert_eq!(b.store().provider_ids(id).unwrap(), ["xai"]);

    ok(b.run(&AdminOpBody::SetProviders {
        items: None,
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: id.into(),
        mode: SetProvidersMode::Set,
        provider_ids: vec!["openai".into()],
    })
    .await);
    assert_eq!(b.store().provider_ids(id).unwrap(), ["openai"]);
}

#[tokio::test]
async fn remote_add_provider_ids_stay_empty_without_catalog_defaults() {
    let id = "oauth:google";
    let (_root, vaults, _a, b) = remote_rig("admin-remote-no-default", id, "google").await;
    assert!(b
        .admin
        .attach_remote_reader(reader(&b, &vaults.b, &FAKE_ADAPTERS)));
    ok(b.run(&AdminOpBody::RemoteAdd {
        v: ADMIN_OP_SCHEMA_V2,
        credential_id: id.into(),
        home: vaults.home_member().into(),
    })
    .await);
    assert!(b.store().provider_ids(id).unwrap().is_empty());
}

// ---------------------------------------------------------------------------------
// Offline, and the read surface
// ---------------------------------------------------------------------------------

/// Every admin op that needs an outbound call is refused by the shared applier, which
/// is what the offline lease path runs, with `federation_requires_daemon` and before
/// any write: no record, row, setting or audit entry appears.
#[tokio::test]
async fn offline_runs_of_the_outbound_admin_ops_answer_federation_requires_daemon_with_no_write() {
    let root = crate::support::temp_root("admin-offline");
    let fixture_store = HomeStore::open(&root.join("offline"));
    let store = &fixture_store.store;
    store
        .create(
            API_ID,
            &VaultRecord::new_static(CredentialKind::ApiKey, "operator", b"sk".to_vec(), None),
        )
        .unwrap();
    let member = "fed-computer:0123456789abcdef0123456789abcdef".to_string();
    let transfer_id = "00112233445566778899aabbccddeeff".to_string();
    let v = ADMIN_OP_SCHEMA_V2;
    let ops = [
        AdminOpBody::TransferInit {
            v,
            self_member: member.clone(),
        },
        AdminOpBody::FederationSelfSet {
            v,
            member: member.clone(),
        },
        AdminOpBody::TransferSend {
            v,
            credential_id: API_ID.into(),
            to: member.clone(),
        },
        AdminOpBody::TransferResume {
            v,
            transfer_id: transfer_id.clone(),
        },
        AdminOpBody::TransferAccept {
            v,
            transfer_id,
            from: member.clone(),
            replace: false,
        },
        AdminOpBody::RemoteAdd {
            v,
            credential_id: LOGIN_ID.into(),
            home: member.clone(),
        },
        AdminOpBody::MemberGrant {
            v,
            member: member.clone(),
            operation: MemberGrantOperation::TransferDeliver,
            selector: MemberGrantSelector::None,
        },
        AdminOpBody::SecretRevokeGrant {
            v,
            request: SecretRevokeGrantRequest::Shown {
                shown: credentials_core::store::ShownRevokeRequest {
                    grant_id: "abcdef0123456789abcdef0123456789".into(),
                    computer: member.clone(),
                    record_digest: "ab".repeat(32),
                },
            },
        },
        AdminOpBody::SecretHomeSet {
            v,
            home: SecretHomeTarget::Member(member),
        },
        AdminOpBody::RecoveryTransferStatus(
            credentials_core::admin_ops::RecoveryTransferStatusArgs {
                v,
                request_id: None,
                start_id: None,
            },
        ),
        AdminOpBody::RecoveryTransferCancel(
            credentials_core::admin_ops::RecoveryTransferCancelArgs {
                v,
                request_id: "00112233445566778899aabbccddeeff".into(),
            },
        ),
        AdminOpBody::RecoveryTransferStart(
            credentials_core::admin_ops::RecoveryTransferStartArgs {
                v,
                from: "fed-computer:00112233445566778899aabbccddeeff".into(),
                expect_id: "ffeeddccbbaa99887766554433221100".into(),
                replace: false,
                start_id: "00112233445566778899aabbccddeeff".into(),
            },
        ),
    ];
    let snapshot = |store: &EncryptedStore| {
        (
            store.read_audit(None).unwrap().len(),
            store.list_meta().unwrap().len(),
            store.list_remote_records().unwrap().len(),
            store.list_member_grants().unwrap().len(),
            store.list_outgoing_transfers().unwrap().len(),
            store.federation_self_member().unwrap(),
            store.secret_home_role(),
        )
    };
    let before = snapshot(store);
    for op in ops {
        assert!(op.requires_daemon(), "{op:?}");
        let name = format!("{op:?}");
        match credentials_core::admin_ops::apply(
            store,
            op,
            "offline-cli",
            credentials_core::admin_approval::ApprovalContext::Offline,
        ) {
            Err(credentials_core::store::StoreOpError::Encode(message)) => {
                assert!(
                    message.starts_with(FEDERATION_REQUIRES_DAEMON),
                    "{name}: {message}"
                )
            }
            other => panic!("{name} was not refused as federation_requires_daemon: {other:?}"),
        }
    }
    assert_eq!(snapshot(store), before);
}

/// The manifest of daemon source files, and which of them may name the transfer
/// sender (`Transfers`, which is what sends): only the federation module that defines
/// it and the admin surface, which only dispatches sends for authenticated admin ops. So
/// no read-surface op (nor the frame loop, the watch hub or the account-token path) can
/// trigger a send. A new source file fails the manifest until it is classified here.
#[test]
fn the_manifest_shows_no_read_surface_op_can_trigger_a_send() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../claustrum-daemon/src");
    let may_send = [
        "admin_surface.rs",
        "federation/mod.rs",
        "federation/transfer.rs",
    ];
    let may_not_send = [
        "test_access.rs",
        "doctor.rs",
        "copied.rs",
        "copied_separate.rs",
        "agent_move.rs",
        "agent_move_door.rs",
        "agent_move_recordings.rs",
        "agent_move_settle.rs", // Asks Agents and Projects, not the vault transfer sender.
        "agent_move_settle_tests.rs",
        "agent_move_tests.rs",
        "agent_move_writes.rs",
        "log_policy_tests.rs",
        "fleet_ops.rs",
        "fleet_ops_tests.rs",
        "callosum_fleet.rs",
        "callosum_fleet/hold_ack_tests.rs",
        "callosum_fleet/inventory_tests.rs",
        "callosum_fleet/keybook.rs",
        "callosum_fleet/lifecycle.rs",
        "callosum_fleet/own_app_vectors_tests.rs",
        "callosum_fleet/shown.rs",
        "callosum_fleet/shown_tests.rs",
        "callosum_fleet/tests.rs",
        "callosum_fleet/watch_key_book_tests.rs",
        "module_secret.rs",
        "module_secret_tests.rs",
        "recovery_route.rs",
        "recovery_lock_route.rs",
        "restore_command.rs",
        "restore_step_tests.rs",
        "restore_key_command.rs",
        "restore_key_route.rs",
        "restore_key_route/state.rs",
        "restore_key_route/tests.rs",
        "recovery_passkey_phone.rs",
        "recovery_passkey_route.rs",
        "recovery_create_route.rs",
        "recovery_file_route.rs",
        "recovery_import_route.rs",
        "recovery_status_route.rs",
        "recovery_create_table.rs",
        "recovery_change_lock.rs",
        "recovery_transfer/approval_pass.rs",
        "recovery_transfer/approvals.rs",
        "recovery_transfer/clock.rs",
        "recovery_transfer/desktop_sign.rs",
        "recovery_transfer/desktop_reply_sample_tests.rs",
        "recovery_transfer/giving.rs",
        "recovery_transfer/giving_approval_replay.rs",
        "recovery_transfer/giving_approvals.rs",
        "recovery_transfer/giving_local_checks_tests.rs",
        "recovery_transfer/giving_tests.rs",
        "recovery_transfer/local.rs",
        "recovery_transfer/local_checks_tests.rs",
        "recovery_transfer/local_route_tests.rs",
        "recovery_transfer/local_start_tests.rs",
        "recovery_transfer/mod.rs",
        "recovery_transfer/peer.rs",
        "recovery_transfer/peer_tests.rs",
        "recovery_transfer/publications.rs",
        "recovery_transfer/receiving.rs",
        "recovery_transfer/receiving_local_checks_tests.rs",
        "recovery_transfer/receiving_peer.rs",
        "recovery_transfer/receiving_progress.rs",
        "recovery_transfer/receiving_tests.rs",
        "recovery_transfer/roster.rs",
        "recovery_transfer/tests.rs",
        "recovery_transfer_loop_tests.rs",
        "operation_titles.rs",
        "operator_admission.rs",
        "secret_edit_admin.rs",
        "manage_phone.rs",
        "manage_phone_tests.rs",
        "manage_desktop_tests.rs",
        "managed_restore/answer.rs",
        "managed_restore/answer_tests.rs",
        "managed_restore/call.rs",
        "managed_restore/check.rs",
        "managed_restore/check_tests.rs",
        "managed_restore/destination.rs",
        "managed_restore/failure_tests.rs",
        "managed_restore/handoff.rs",
        "managed_restore/handoff_tests.rs",
        "managed_restore/mod.rs",
        "managed_restore/place.rs",
        "managed_restore/place_tests.rs",
        "managed_restore/plan.rs",
        "managed_restore/plan_tests.rs",
        "managed_restore/refusal.rs",
        "managed_restore/refusal_tests.rs",
        "managed_restore/scratch.rs",
        "managed_restore/serve.rs",
        "managed_restore/serve_tests.rs",
        "managed_restore/scratch_tests.rs",
        "managed_restore/step.rs",
        "managed_restore/step_tests.rs",
        "managed_restore/success_tests.rs",
        "managed_restore/test_support.rs",
        "managed_restore/working_source.rs",
        "managed_restore/working_source_tests.rs",
        "access_request.rs",
        "access_switches.rs",
        "access_switches_tests.rs",
        "access_cingulate.rs", // Talks to the consent service, not the vault transfer sender.
        "access_cingulate_agent_cards.rs",
        "access_cingulate_card_check.rs",
        "access_cingulate_join.rs",
        "terminal_history.rs",
        "terminal_history_tests.rs",
        "access_approval_samples_tests.rs",
        "login_daemon.rs",
        "config_gate.rs",
        "config_gate_tests.rs",
        "automatic_secret_switch.rs",
        "automatic_secret_switch_tests.rs",
        "new_vault_mode.rs",
        "new_vault_mode_tests.rs",
        "startup_frames.rs",
        "locked_frames_tests.rs",
        "frame_loop.rs",
        "frame_loop_tests.rs",
        "lib.rs",
        "wall_deadline.rs",
        "process_name.rs",
        "read_surface.rs",
        "relay_own.rs",
        "relay_own_decision.rs",
        "relay_own_http.rs",
        "relay_own_worker.rs",
        "relay_own_worker_tests.rs",
        "own_record_state.rs",
        "own_record_state_tests.rs",
        "copilot_usage.rs",
        "copilot_usage_tests.rs",
        "token_key_read.rs",
        "token_key_create.rs",
        "key_take_back.rs",
        "token_key_read_tests.rs",
        "consumer_conditions.rs",
        "launch_args.rs",
        "limiter.rs",
        "manifest.rs",
        "manifest_identity.rs",
        "manifest_propose.rs",
        "manifest_propose_bindings.rs",
        "manifest_propose_bindings_samples.rs",
        "manifest_propose_bindings_tests.rs",
        "manifest_propose_groups.rs",
        "manifest_propose_groups_samples.rs",
        "manifest_propose_groups_tests.rs",
        "permissions_start_row_tests.rs",
        "manifest_propose_tests.rs",
        "manifest_tests.rs",
        // Signs only approval texts it has read, and calls Connected Devices, not the
        // transfer sender.
        "approver_key.rs",
        "fonso_names.rs", // Asks Agents and Projects for names, not the transfer sender.
        "approver_key_samples.rs",
        "approver_key_tests.rs",
        "policy_reads_tests.rs",
        "policy_token.rs",
        "push_keys.rs",
        "bus_hub_tls.rs",
        "push_keys_tests.rs",
        "policy_token_tests.rs",
        "installation_repositories_tests.rs",
        "plan_warnings.rs",
        "long_lived_plan.rs",
        "health_check.rs",
        "health_summary.rs",
        "plugin_reads.rs",
        "org_learner.rs",
        "watch_scoped.rs",
        "watch_scoped_tests.rs",
        "secret_watch.rs",
        "secret_watch_tests.rs",
        "grant_revoke_wait.rs",
        "grant_revocations_pending_samples.rs",
        "grant_revoke_consumer.rs",
        "grant_revoke_request.rs",
        "secret_call_route.rs",
        "secret_delete_elsewhere_tests.rs",
        "secret_delete_names.rs",
        "account_finish.rs",
        "account_finish_tests.rs",
        "app_causes.rs",
        "account_token.rs",
        "account_token_confirmed.rs",
        "account_token_confirmed_tests.rs",
        "account_token_mint.rs",
        "account_token_tests.rs",
        "account_warnings.rs",
        "account_warnings_tests.rs",
        "error_class.rs",
        "github_app_admin.rs",
        "github_app_approval.rs",
        "github_app_admin_tests.rs",
        "github_app_identity.rs", // Sends identities to Agents and Projects only.
        "github_app_identity_tests.rs",
        "agent_residence.rs",
        "github_app_install_watch.rs", // Asks GitHub, tells Agents and Projects only.
        "github_app_install_watch_tests.rs",
        "github_app_present.rs",
        "github_app_present_tests.rs",
        "github_installations.rs",
        "github_installations_tests.rs",
        "incarnation_tests.rs",
        "list_scoped_vectors_tests.rs",
        "secret_phone.rs",
        "secret_copies.rs",
        "secret_copies_tests.rs",
        "connect_describe.rs",
        "phone_connect_tests.rs",
        "flow_refusal_samples_tests.rs",
        "flow_approval_grant_replies_tests.rs",
        "desktop_confirm.rs",
        "desktop_confirm_tests.rs",
        "secret_use.rs",
        "secret_use_tests.rs",
        "secret_use_first_book_tests.rs",
        "secret_phone_tests.rs",
        "secret_ports.rs",
        "secret_contract_tests.rs",
        "credential_permissions_tests.rs",
        "connectors.rs",
        "connectors_tests.rs",
        "module_manifest.rs",
        "secret_flow.rs",
        "secret_flow_contract_tests.rs",
        "secret_home_vectors_tests.rs",
        "secret_switch_preflight.rs",
        "secret_switch_preflight_tests.rs",
        "secret_switch_admin.rs",
        "test_support.rs",
        "usage_forwarder.rs",
        "catalog_copy.rs",
        "causes.rs",
        "usage_report_tests.rs",
        "federation/ingress.rs",
        "federation/hub.rs",
        "federation/hub_binding.rs",
        "federation/hub_home_writer.rs",
        "federation/hub_home_writer_tests.rs",
        "federation/hub_work.rs",
        "federation/hub_logins.rs",
        "federation/hub_member_watcher.rs",
        "federation/hub_member_watcher_tests.rs",
        "federation/hub_recovery_key.rs",
        "federation/hub_recovery_key_tests.rs",
        "federation/hub_nats.rs",
        "federation/hub_tasks.rs",
        "federation/hub_tasks_tests.rs",
        "federation/hub_wire_tests.rs",
        "federation/hub_stand_in.rs",
        "federation/remote_read.rs",
        "federation/secret_grant_states.rs",
        "federation/secret_grant_states_tests.rs",
        "federation/shown_grant_states.rs",
        "federation/shown_grant_states_tests.rs",
        "federation/shown_revoke.rs",
        "federation/shown_revoke_tests.rs",
        "federation/sharing.rs",
        "federation/replacement_watch.rs",
        "federation/replacement_watch_tests.rs",
        "federation/sync_handover.rs",
        "federation/sync_mesh_tests.rs",
        "federation/sync_reader.rs",
        "federation/sync_resolve.rs",
        "federation/sync_restore.rs",
        "federation/sync_status.rs",
        "federation/sync_writer.rs",
        "federation/login_sharing.rs",
        // It sends only what its own store lists as leaving, never a transfer.
        "federation/login_move.rs",
        "login_move_admin.rs",
        // It names a login and the day of its end in a notice.
        "login_end_notice.rs",
        "login_move_admin_tests.rs",
        "federation/login_move_tests.rs",
        "federation/home_watch_projection_tests.rs",
        "federation/long_lived_remote_tests.rs",
    ];
    let mut on_disk = Vec::new();
    for dir in [
        "",
        "callosum_fleet",
        "federation",
        "managed_restore",
        "recovery_transfer",
        "restore_key_route",
    ] {
        for entry in std::fs::read_dir(src.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                on_disk.push(if dir.is_empty() {
                    name
                } else {
                    format!("{dir}/{name}")
                });
            }
        }
    }
    on_disk.sort();
    let mut classified: Vec<String> = may_send
        .iter()
        .chain(may_not_send.iter())
        .map(|name| name.to_string())
        .collect();
    classified.sort();
    assert_eq!(
        on_disk, classified,
        "a daemon source file was added or removed: classify it in this manifest"
    );

    // What the daemon shares with the command is in a crate of its own. No file there may
    // name the transfer sender.
    let shared = src.join("../../claustrum-outbound/src");
    let mut shared_on_disk: Vec<_> = std::fs::read_dir(&shared)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    shared_on_disk.sort();
    let shared_may_not_send = [
        "admin_refusal.rs",
        "data_home.rs",
        "desktop_confirm.rs",
        "engram_catalog.rs",
        "lib.rs",
        "login_shared.rs",
        "outbound.rs",
        "supervisor_catalog.rs",
        "switch_readers.rs",
    ];
    assert_eq!(
        shared_on_disk, shared_may_not_send,
        "a shared source file was added or removed: classify it in this manifest"
    );

    // Built by concatenation, so this file's own text is never what the scan finds.
    let sender = format!("{}{}", "Trans", "fers");
    let may_not_send = may_not_send
        .iter()
        .map(|name| src.join(name))
        .chain(shared_may_not_send.iter().map(|name| shared.join(name)));
    for path in may_not_send {
        let name = path.display();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains(&sender),
            "{name} names the transfer sender; only the admin surface may dispatch a send"
        );
    }
    // Positive control: the scan finds the sender where it is used.
    let admin = std::fs::read_to_string(src.join("admin_surface.rs")).unwrap();
    assert!(admin.contains(&format!("{sender}::new")));
    assert!(admin.contains("send_deliver") && admin.contains("fn dispatch_federation"));
}
