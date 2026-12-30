//! `manage.*` on a phone route: admission order, guards, the phone's confirmation at
//! each safety level, and summaries. The phone's answer comes from the vault's
//! `operator.confirm` stand-in, which records every request the vault sends. What differs
//! on a paired desktop app's route is in `manage_desktop_tests.rs`.

use super::*;
use crate::operator_confirmation::{confirmed, refused, StandIn};
use credentials_core::admin_auth::AdminMacKey;
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::engine::RefreshEngine;
use credentials_core::federation::NewRemoteRecord;
use credentials_core::key::{MasterKey, MASTER_KEY_LEN};
use credentials_core::record::{CredentialKind, RecordIdentity, VaultRecord};
use credentials_core::settings::{MediaKeysForNewKeys, SafetySettings, TerminalWidening};
use credentials_core::store::{EncryptedStore, GrantOperation, SelectorKind};
use credentials_core::test_support::TestTempDir;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use subc_protocol::error_codes;

// The operator tests load the same fixture privately; this test needs it too.
#[allow(dead_code, clippy::duplicate_mod)]
#[path = "../../credentials-module/tests/support/sync_conflict_fixture.rs"]
mod sync_fixture;

#[path = "../../credentials-module/tests/support/manage_phone_samples.rs"]
mod samples;

#[path = "manage_desktop_tests.rs"]
mod desktop;

const PHONE: &str = "11111111111111111111111111111111";
const CHANNEL: u16 = 9;
const EPOCH: u32 = 3;
const ID: &str = "apikey:openai:manage-fixture";
/// How the summaries name [`ID`]: the catalog's name and the id's label.
const ROW: &str = "OpenAI (manage-fixture)";
/// This computer's name in [`computers`].
const THIS_NAME: &str = "Work MacBook";
const KEY_CANARY: &[u8] = b"manage-fixture-key-canary";
const SECRET: &str = "deploy-key";
const COPY: &str = "oauth:anthropic:manage-copy";
const HOME: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const SELF_KEY: [u8; 32] = [0xab; 32];
const COMPUTERS_READ_CASES: &[u8] = include_bytes!(
    "../../credentials-module/tests/fixtures/callosum/computers-read-v1.5/cases.json"
);
const COMPUTERS_READ_README: &[u8] = include_bytes!(
    "../../credentials-module/tests/fixtures/callosum/computers-read-v1.5/README.md"
);
const COMPUTERS_READ_SUMS: &[u8] = include_bytes!(
    "../../credentials-module/tests/fixtures/callosum/computers-read-v1.5/SHA256SUMS"
);
const PROMPTING: [&str; 8] = [
    LOGOUT,
    REMOVE,
    REACTIVATE,
    CLEAR_CONDITION,
    REVOKE_GRANT,
    SYNC_RESOLVE,
    SET_THIS_COMPUTER_ONLY,
    SECRET_SET_THIS_COMPUTER_ONLY,
];

type Hook = Box<dyn Fn() + Send + Sync>;

struct Rig {
    admin: Arc<AdminSurface>,
    /// The read surface the daemon's route dispatcher serves `connectors.list` from.
    surface: Arc<crate::ReadSurface>,
    store: Arc<EncryptedStore>,
    db: std::path::PathBuf,
    epochs: Arc<RouteEpochMap>,
    stand: Option<Arc<StandIn>>,
    _root: TestTempDir,
}

/// A vault with sync ready, the phone route live and, when `reply` is given, an
/// `operator.confirm` stand-in that answers with it. `hook` runs while the phone's
/// prompt is open.
fn rig_with(
    seed: u8,
    reply: Option<Result<Value, &'static str>>,
    hook: impl FnOnce(Arc<EncryptedStore>, Arc<RouteEpochMap>) -> Option<Hook>,
) -> Rig {
    rig_with_machine(seed, reply, hook, None)
}

fn rig_with_machine(
    seed: u8,
    reply: Option<Result<Value, &'static str>>,
    hook: impl FnOnce(Arc<EncryptedStore>, Arc<RouteEpochMap>) -> Option<Hook>,
    machine: Option<&str>,
) -> Rig {
    let (surface, store, db_path, root) = crate::tests::tmp_surface_with_store(seed);
    let engine = Arc::new(RefreshEngine::new(
        Arc::clone(&store),
        Vec::new(),
        Arc::new(crate::test_support::NoHttp),
    ));
    let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
    let vault_id = credentials_core::vault_id_for(db_path.parent().unwrap()).unwrap();
    let admin = Arc::new(
        AdminSurface::new(engine, AdminMacKey::derive(&key), vault_id, key.key_id())
            .with_fleet_machine(machine),
    );
    store
        .set_federation_member_mapping_audited(true, AuditCtx::admin(AuditOp::FederationGateSet))
        .unwrap();
    let epochs: Arc<RouteEpochMap> = Arc::default();
    epochs.lock().unwrap().insert(CHANNEL, EPOCH);
    let hook = hook(Arc::clone(&store), Arc::clone(&epochs));
    let stand = reply.map(|reply| StandIn::attach(&admin, reply, hook));
    Rig {
        admin,
        surface,
        store,
        db: db_path,
        epochs,
        stand,
        _root: root,
    }
}

fn rig(seed: u8) -> Rig {
    rig_with(seed, Some(Ok(confirmed())), |_, _| None)
}

fn phone() -> PhoneCaller {
    PhoneCaller {
        class: ApproverClass::Phone,
        fingerprint: PHONE.into(),
        peer_build: Some("production".into()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn roster() -> Value {
    json!({
        "devices":[{"class":"phone","fingerprint":PHONE,"pairing_id":"pairing-fixture"}],
        "self":{"static_public_key_hex":hex(&SELF_KEY)},
    })
}

fn this_computer() -> String {
    federation::ingress::member_id_for_static_key(&SELF_KEY)
}

fn recorded_computer_reply(name: &str) -> Value {
    let file: Value =
        serde_json::from_slice(COMPUTERS_READ_CASES).expect("recorded replies are JSON");
    let case = file["cases"]
        .as_array()
        .expect("recorded replies have a cases list")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("recorded replies have no {name} case"));
    assert_eq!(case["request"]["method"], COMPUTERS_READ, "{name}");
    case["reply"].clone()
}

/// A reply with this rig's roster member and sync fixture's owner ids, which the
/// published recording's synthetic ids cannot cover. It names this computer and the
/// `aaaa…` computer, and has no name for the `bbbb…` one.
fn computers() -> Value {
    let own = this_computer();
    json!({
        "self":{
            "machine_id":"machine-self",
            "fingerprint":own.strip_prefix(MEMBER_ID_PREFIX).unwrap(),
            "name":THIS_NAME,
        },
        "computers":[
            {"machine_id":"machine-a","fingerprint":"a".repeat(32),"name":"Home iMac"},
            {"machine_id":"machine-b","fingerprint":"b".repeat(32)},
        ],
    })
}

async fn call_as(
    rig: &Rig,
    phone: &PhoneCaller,
    roster: RosterReply,
    method: &str,
    params: Value,
) -> Option<Value> {
    let names = decode_computer_names(&computers());
    call_named(rig, (phone, roster), names, method, params).await
}

async fn call_named(
    rig: &Rig,
    caller: (&PhoneCaller, RosterReply),
    names: ComputerNames,
    method: &str,
    params: Value,
) -> Option<Value> {
    let modules = ModuleNames::default();
    call_with(rig, caller, (names, modules), method, params).await
}

async fn call_with(
    rig: &Rig,
    (phone, roster): (&PhoneCaller, RosterReply),
    (names, modules): (ComputerNames, ModuleNames),
    method: &str,
    params: Value,
) -> Option<Value> {
    let route = Route {
        channel: CHANNEL,
        epoch: EPOCH,
        epochs: &rig.epochs,
        class: phone.class,
    };
    let deadline = tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE;
    let roster = (std::future::ready(roster), deadline);
    let names = (std::future::ready(names), std::future::ready(modules));
    serve_with_roster(&rig.admin, phone, &route, (method, &params), roster, names).await
}

async fn call(rig: &Rig, method: &str, params: Value) -> Value {
    call_as(rig, &phone(), Ok(roster()), method, params)
        .await
        .expect("the route stays live")
}

fn code(reply: &Value) -> &str {
    reply["error"]["code"].as_str().unwrap_or("")
}

fn key(store: &EncryptedStore) -> String {
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", KEY_CANARY.to_vec(), None);
    store.create(ID, &record).unwrap();
    store.credential_incarnation(ID).unwrap()
}

/// A Fonso's API key named `name`, saved on this computer.
fn secret(store: &EncryptedStore, name: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let material = SecretMaterial::ApiKey(KEY_CANARY.to_vec().into());
    let put = json!({"op":"admin.secret_put","v":2,"name":name,"kind":"agent_api_key",
        "host":"x.test","location":"authorization_bearer",
        "material_b64url":URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose())});
    apply_op(store, put);
    let ManageTarget::Local { incarnation } = store.manage_secret_target(name).unwrap() else {
        panic!("{name} is held here");
    };
    incarnation
}

/// Apply a Desktop or terminal operation straight to the store, without a prompt.
fn apply_op(store: &EncryptedStore, op: Value) {
    use credentials_core::admin_approval::ApprovalContext;
    let op = serde_json::from_value(op).unwrap();
    credentials_core::admin_ops::apply(store, op, "fixture", ApprovalContext::Exempt).unwrap();
}

fn copy(store: &EncryptedStore) -> String {
    store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: COPY.into(),
            home_member: HOME.into(),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap()
        .incarnation
}

fn audit_len(store: &EncryptedStore) -> usize {
    store.read_audit(None).unwrap().len()
}

fn requests(rig: &Rig) -> Vec<Value> {
    rig.stand.as_ref().map_or_else(Vec::new, |stand| {
        stand
            .requests
            .lock()
            .unwrap()
            .iter()
            .map(|request| serde_json::to_value(request).unwrap())
            .collect()
    })
}

fn set_reply(rig: &Rig, reply: Result<Value, &'static str>) {
    rig.stand.as_ref().unwrap().set_reply(reply);
}

/// The four safety levels as this vault stores them. Open and Balanced both leave
/// `ck auth` access changes to apply at once; Careful and Locked both ask first.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Level {
    Open,
    Balanced,
    Careful,
    Locked,
}

const LEVELS: [Level; 4] = [Level::Open, Level::Balanced, Level::Careful, Level::Locked];

impl Level {
    fn apply(self, store: &EncryptedStore) {
        let media = match self {
            Level::Locked => MediaKeysForNewKeys::Ask,
            _ => MediaKeysForNewKeys::Automatic,
        };
        if matches!(self, Level::Careful | Level::Locked) {
            store
                .record_safety_raises(SafetySettings {
                    media_keys_for_new_keys: media,
                    terminal_widening: TerminalWidening::Approve,
                })
                .unwrap();
        }
    }
}

fn grant(store: &EncryptedStore) -> String {
    store
        .create_read_grant_audited(
            "reserved",
            "plexus",
            SelectorKind::Exact,
            ID,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let listed = store.secret_permissions_list(None, 1).unwrap();
    listed["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str())
        .find(|id| id.starts_with("cg_"))
        .unwrap()
        .to_owned()
}

/// Seed what `method` acts on and return its body and its success reply, or `None`
/// for a reply whose content the counterpart decides.
fn prepare(store: &EncryptedStore, method: &str) -> (Value, Option<Value>) {
    use sync_fixture::{apply_copy, expected_conflict, KEY_ID};
    if method == SYNC_RESOLVE {
        apply_copy(store, 0);
        apply_copy(store, 1);
        let candidates: Vec<Value> = expected_conflict(false)["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| json!({"item_id":c["item_id"],"version":c["version"]}))
            .collect();
        let keep = candidates[0]["item_id"].clone();
        let body = json!({"id":format!("credential:{KEY_ID}"),"keep":keep,"candidates":candidates});
        return (body, Some(json!({"status":"resolved"})));
    }
    if method == SECRET_SET_THIS_COMPUTER_ONLY {
        let incarnation = secret(store, SECRET);
        return (
            json!({"name":SECRET,"incarnation":incarnation,"this_computer_only":true}),
            Some(json!({"this_computer_only":true})),
        );
    }
    let incarnation = key(store);
    match method {
        SET_THIS_COMPUTER_ONLY => (
            json!({"credential_id":ID,"incarnation":incarnation,"this_computer_only":true}),
            Some(json!({"this_computer_only":true})),
        ),
        LOGOUT => (
            json!({"id":ID,"incarnation":incarnation}),
            Some(json!({"handles_revoked":0,"state_changed":true,"intent_cleared":false})),
        ),
        REMOVE => (
            json!({"id":ID,"incarnation":incarnation}),
            Some(json!({"removed":true,"handles_deleted":0})),
        ),
        REACTIVATE => {
            store
                .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
                .unwrap();
            (
                json!({"id":ID,"incarnation":incarnation}),
                Some(json!({"state_changed":true})),
            )
        }
        CLEAR_CONDITION => (
            json!({"credential_id":ID,"incarnation":incarnation}),
            Some(json!({"cleared":false})),
        ),
        REVOKE_GRANT => (
            json!({"grant_id":grant(store)}),
            Some(json!({"outcome":"revoked"})),
        ),
        other => panic!("{other} does not prompt"),
    }
}

fn assert_one_phone_request(request: &Value, method: &str) {
    assert_eq!(request["op"], "operator.confirm", "{method}");
    assert_eq!(request["route_channel"], CHANNEL, "{method}");
    assert_eq!(request["route_epoch"], EPOCH, "{method}");
    assert_eq!(request["kind"], "operation", "{method}");
    assert_eq!(request["operation"], method, "{method}");
    let summary = request["summary"].as_str().unwrap();
    assert!(daemon_accepts(summary), "{method}: {summary}");
}

/// Whether the daemon shows `summary` in its `operator.confirm` prompt, by the same
/// three checks it applies: 1 to 200 characters, no whitespace at either end, and
/// every character one a single printable line may hold.
fn daemon_accepts(summary: &str) -> bool {
    (1..=200).contains(&summary.chars().count())
        && !summary.starts_with(char::is_whitespace)
        && !summary.ends_with(char::is_whitespace)
        && summary
            .chars()
            .all(subc_protocol::manifest::is_display_safe_char)
}

#[test]
fn the_operation_names_are_declared_mutations_with_titles() {
    assert_eq!(
        OPS,
        [
            "manage.logout",
            "manage.remove",
            "manage.reactivate",
            "manage.set_plan",
            "manage.set_charge_basis",
            "manage.clear_condition",
            "manage.revoke_grant",
            "manage.sync_resolve",
            "manage.set_this_computer_only",
            "manage.secret_set_this_computer_only",
            "manage.secret_program_confirm",
            "manage.secret_program_remove",
        ]
    );
    for op in OPS {
        assert!(is_op(op));
    }
    for other in [
        "manage.secret_revoke_grant",
        "manage.secret_program_add",
        "admin.remove",
        "manage.",
    ] {
        assert!(!is_op(other), "{other}");
    }
    assert_eq!(TITLES.map(|(name, _)| name), OPS);
    let declared = with_operations(Vec::new());
    assert_eq!(declared.len(), OPS.len());
    for (operation, name) in declared.iter().zip(OPS) {
        assert_eq!(operation.name, name);
        assert_eq!(operation.kind, ManagementOperationKind::Mutate);
    }
    let manifest = serde_json::to_string(&crate::manifest("claustrum", None)).unwrap();
    for (name, title) in TITLES {
        assert!(manifest.contains(&format!("\"{name}\"")), "{name}");
        assert!(manifest.contains(title), "{name}");
    }
    let capabilities = crate::manifest("claustrum", None).capabilities.unwrap();
    for capability in ["manage-this-computer-only/v1", "manage-desktop/v1"] {
        assert!(
            capabilities.provides.contains(&capability.to_owned()),
            "{capability}"
        );
    }
}

/// Each check answers before the later ones run, and none of them prompts or writes.
#[tokio::test]
async fn refusals_follow_the_evaluation_order_and_change_nothing() {
    let rig = rig(201);
    let incarnation = key(&rig.store);
    let good = json!({"id":ID,"incarnation":incarnation});
    let before = audit_len(&rig.store);
    let unmarked = PhoneCaller {
        peer_build: None,
        ..phone()
    };
    let development = PhoneCaller {
        peer_build: Some("development".into()),
        ..phone()
    };
    let unavailable = || Err(federation::OutboundError::Unavailable("fixture".into()));
    let unpaired = || Ok(json!({"devices":[]}));
    for op in OPS {
        let cases = [
            (
                &development,
                unavailable(),
                json!({}),
                "pairing_unavailable",
            ),
            (&development, unpaired(), json!({}), "phone_not_registered"),
            (&development, Ok(roster()), json!({}), "phone_not_attested"),
            (&unmarked, Ok(roster()), json!({}), "phone_not_attested"),
        ];
        for (caller, roster, params, expected) in cases {
            let reply = call_as(&rig, caller, roster, op, params).await.unwrap();
            assert_eq!(code(&reply), expected, "{op}");
        }
    }
    // Past the deadline the lookup is unavailable, even if it would answer later.
    let route = Route {
        channel: CHANNEL,
        epoch: EPOCH,
        epochs: &rig.epochs,
        class: ApproverClass::Phone,
    };
    let late = (std::future::pending(), tokio::time::Instant::now());
    let names = (
        std::future::ready(ComputerNames::default()),
        std::future::ready(ModuleNames::default()),
    );
    let reply = serve_with_roster(&rig.admin, &phone(), &route, (LOGOUT, &good), late, names).await;
    assert_eq!(code(&reply.unwrap()), "pairing_unavailable");

    rig.store.record_secrets_sync(false).unwrap();
    let reply = call(&rig, SYNC_RESOLVE, json!("malformed")).await;
    assert_eq!(code(&reply), "sync_not_ready");
    let reply = call_as(&rig, &development, Ok(roster()), LOGOUT, json!({})).await;
    assert_eq!(code(&reply.unwrap()), "phone_not_attested");
    rig.store.record_secrets_sync(true).unwrap();

    for (op, params) in [
        (LOGOUT, json!("malformed")),
        (LOGOUT, json!({"id":ID})),
        (LOGOUT, json!({"id":ID,"incarnation":incarnation,"v":1})),
        (
            LOGOUT,
            json!({"id":ID,"incarnation":incarnation,"handle":"h"}),
        ),
        (
            LOGOUT,
            json!({"id":ID,"incarnation":incarnation,"items":[]}),
        ),
        (
            REACTIVATE,
            json!({"id":ID,"incarnation":incarnation,"items":[]}),
        ),
        (
            CLEAR_CONDITION,
            json!({"credential_id":ID,"incarnation":incarnation,"items":[]}),
        ),
        (LOGOUT, json!({"id":ID,"incarnation":incarnation,"extra":1})),
        (LOGOUT, json!({"id":"apikey:absent"})),
        (SET_PLAN, json!({"credential_id":ID,"plan_tier":"pro"})),
        (
            SET_CHARGE_BASIS,
            json!({"credential_id":ID,"charge_basis":"metered_api"}),
        ),
        (
            SYNC_RESOLVE,
            json!({"id":"credential:apikey:x","keep":"a".repeat(32)}),
        ),
        (REVOKE_GRANT, json!({})),
    ] {
        let reply = call(&rig, op, params.clone()).await;
        assert_eq!(code(&reply), "invalid_params", "{op} {params}");
    }
    let stale = "0".repeat(32);
    let reply = call(
        &rig,
        LOGOUT,
        json!({"id":"apikey:absent","incarnation":stale}),
    )
    .await;
    assert_eq!(
        reply,
        json!({"error":{"code":"not_found","class":"permanent"}})
    );
    let reply = call(&rig, LOGOUT, json!({"id":ID,"incarnation":stale})).await;
    assert_eq!(code(&reply), "row_changed");
    assert_eq!(reply["error"]["class"], "permanent");

    assert!(requests(&rig).is_empty());
    assert_eq!(audit_len(&rig.store), before);
    assert_eq!(
        rig.store.manage_target(ID).unwrap(),
        credentials_core::store::ManageTarget::Local { incarnation }
    );
}

/// At every level each prompting op sends exactly one phone request, applies only on
/// `confirmed`, and leaves everything as it was on a decline or an unavailable phone.
#[tokio::test]
async fn each_prompting_op_asks_the_phone_once_at_every_level() {
    let mut seed = 0;
    for level in LEVELS {
        for method in PROMPTING {
            seed += 1;
            let rig = rig(seed);
            level.apply(&rig.store);
            let (body, success) = prepare(&rig.store, method);
            let at = format!("{method} at {level:?}");
            let before = audit_len(&rig.store);

            set_reply(
                &rig,
                Ok(refused(
                    error_codes::OPERATOR_DECLINED,
                    json!({"reason":"person"}),
                )),
            );
            let reply = call(&rig, method, body.clone()).await;
            assert_eq!(
                reply,
                json!({"error":{"code":"approval_declined","class":"permanent","reason":"person"}}),
                "{at}"
            );
            set_reply(&rig, Err("timeout"));
            let reply = call(&rig, method, body.clone()).await;
            assert_eq!(
                reply,
                json!({"error":{"code":"approval_unavailable","class":"transient","reason":"timeout"}}),
                "{at}"
            );
            assert_eq!(audit_len(&rig.store), before, "{at}: nothing changed");

            set_reply(&rig, Ok(confirmed()));
            let reply = call(&rig, method, body).await;
            if let Some(success) = success {
                assert_eq!(reply, success, "{at}");
            }
            if method != CLEAR_CONDITION {
                assert!(audit_len(&rig.store) > before, "{at}: applied");
            }
            let sent = requests(&rig);
            assert_eq!(sent.len(), 3, "{at}: one request per call");
            for request in &sent {
                assert_one_phone_request(request, method);
            }
        }
    }
}

/// With no `operator.confirm` the phone can't answer, and the change fails closed.
#[tokio::test]
async fn a_vault_without_operator_confirm_fails_closed() {
    let rig = rig_with(230, None, |_, _| None);
    let (body, _) = prepare(&rig.store, LOGOUT);
    let before = audit_len(&rig.store);
    let reply = call(&rig, LOGOUT, body).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"approval_unavailable","class":"transient","reason":"unsupported_platform"}})
    );
    assert_eq!(audit_len(&rig.store), before);
}

#[tokio::test]
async fn set_plan_never_asks_the_phone() {
    for (index, level) in LEVELS.into_iter().enumerate() {
        let rig = rig(40 + index as u8);
        level.apply(&rig.store);
        let incarnation = key(&rig.store);
        let reply = call(
            &rig,
            SET_PLAN,
            json!({"credential_id":ID,"plan_tier":"pro","incarnation":incarnation}),
        )
        .await;
        assert_eq!(reply, json!({"plan_tier":"pro"}), "{level:?}");
        assert!(requests(&rig).is_empty(), "{level:?}");
    }
}

/// How a key is paid for is a label, so the phone changes it without a question at every
/// level, also where `ck auth` asks because the key may cost more afterwards.
#[tokio::test]
async fn set_charge_basis_never_asks_the_phone() {
    let allowance = |amount: &str, unit: &str| json!({"amount":amount,"unit":unit});
    let cases = [
        ("metered without an allowance", "metered_api", None),
        (
            "allowance added",
            "metered_api",
            Some(allowance("10", "usd")),
        ),
        (
            "allowance raised",
            "metered_api",
            Some(allowance("20", "usd")),
        ),
        (
            "allowance lowered",
            "metered_api",
            Some(allowance("5", "usd")),
        ),
        (
            "unit changed",
            "metered_api",
            Some(allowance("5", "request")),
        ),
        ("subscription included", "subscription_included", None),
    ];
    for (index, level) in LEVELS.into_iter().enumerate() {
        let rig = rig(50 + index as u8);
        level.apply(&rig.store);
        let incarnation = key(&rig.store);
        for (case, basis, allowance) in cases.clone() {
            let mut body =
                json!({"credential_id":ID,"incarnation":incarnation,"charge_basis":basis});
            if let Some(allowance) = allowance.clone() {
                body["allowance"] = allowance;
            }
            let reply = call(&rig, SET_CHARGE_BASIS, body).await;
            assert_eq!(reply["charge_basis"], basis, "{case} at {level:?}: {reply}");
            assert!(requests(&rig).is_empty(), "{case} at {level:?}");
        }
    }
}

/// With the sync of keys off, a change that stays on this computer is made as usual. One
/// that travels by sync is refused for a synced key, and says which setting is the reason.
#[tokio::test]
async fn with_sync_off_only_a_change_that_travels_by_sync_is_refused() {
    use sync_fixture::{apply_copy, KEY_ID};

    type TurnOff = fn(&EncryptedStore);
    let off: [(&str, TurnOff); 3] = [
        ("secrets_sync_off", |store| {
            store.record_secrets_sync(false).unwrap();
        }),
        ("login_sharing_off", |store| {
            store.set_login_sharing_audited(false, "fixture").unwrap();
        }),
        ("member_mapping_off", |store| {
            store
                .set_federation_member_mapping_audited(
                    false,
                    AuditCtx::admin(AuditOp::FederationGateSet),
                )
                .unwrap();
        }),
    ];
    let labels = |id: &str, incarnation: &str| {
        [
            (
                SET_PLAN,
                json!({"credential_id":id,"incarnation":incarnation,"plan_tier":"pro"}),
            ),
            (
                SET_CHARGE_BASIS,
                json!({"credential_id":id,"incarnation":incarnation,"charge_basis":"metered_api"}),
            ),
        ]
    };
    for (index, (reason, turn_off)) in off.into_iter().enumerate() {
        let seed = 210 + 10 * index as u8;
        // A key that only this computer has.
        for (step, method) in [LOGOUT, REACTIVATE, CLEAR_CONDITION, REVOKE_GRANT, REMOVE]
            .into_iter()
            .enumerate()
        {
            let rig = rig(seed + step as u8);
            let (body, expected) = prepare(&rig.store, method);
            turn_off(&rig.store);
            let reply = call(&rig, method, body).await;
            assert_eq!(Some(reply), expected, "{method} {reason}");
        }
        let alone = rig(seed + 5);
        let incarnation = key(&alone.store);
        turn_off(&alone.store);
        for (method, body) in labels(ID, &incarnation) {
            let reply = call(&alone, method, body).await;
            assert!(reply.get("error").is_none(), "{method} {reason}: {reply}");
        }

        // A key that sync brought from another computer.
        let shared = rig(seed + 6);
        apply_copy(&shared.store, 0);
        let incarnation = shared.store.credential_incarnation(KEY_ID).unwrap();
        turn_off(&shared.store);
        let before = audit_len(&shared.store);
        let remove = (REMOVE, json!({"id":KEY_ID,"incarnation":incarnation}));
        for (method, body) in labels(KEY_ID, &incarnation).into_iter().chain([remove]) {
            let reply = call(&shared, method, body).await;
            assert_eq!(code(&reply), "sync_not_ready", "{method} {reason}: {reply}");
            assert_eq!(reply["error"]["class"], "permanent", "{method}");
            assert_eq!(reply["error"]["reason"], reason, "{method}");
            assert!(reply["error"]["message"].is_string(), "{method}: {reply}");
        }
        assert!(requests(&shared).is_empty(), "{reason}");
        assert_eq!(audit_len(&shared.store), before, "{reason}");
        let logout = json!({"id":KEY_ID,"incarnation":incarnation});
        let reply = call(&shared, LOGOUT, logout.clone()).await;
        assert_eq!(reply["state_changed"], true, "{reason}: {reply}");
        let reply = call(&shared, REACTIVATE, logout).await;
        assert_eq!(reply["state_changed"], true, "{reason}: {reply}");
    }
}

/// Before the vault opened to other computers, nobody has turned anything off, so the phone
/// is told to try again.
#[tokio::test]
async fn a_vault_that_has_not_started_to_sync_asks_the_phone_to_try_again() {
    let rig = rig(209);
    let (body, _) = prepare(&rig.store, SYNC_RESOLVE);
    let changed = rusqlite::Connection::open(&rig.db)
        .unwrap()
        .execute(
            "DELETE FROM settings WHERE name = ?1",
            [credentials_core::federation::MEMBER_MAPPING_SETTING],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let reply = call(&rig, SYNC_RESOLVE, body).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"sync_not_ready","class":"transient"}})
    );
}

/// A sign-in copy is refused with the computer that holds it, before any prompt.
#[tokio::test]
async fn a_copy_is_refused_with_its_home_before_any_prompt() {
    let rig = rig(60);
    let incarnation = copy(&rig.store);
    let before = audit_len(&rig.store);
    for (op, body) in [
        (LOGOUT, json!({"id":COPY,"incarnation":incarnation})),
        (REMOVE, json!({"id":COPY,"incarnation":incarnation})),
        (REACTIVATE, json!({"id":COPY,"incarnation":incarnation})),
        (
            CLEAR_CONDITION,
            json!({"credential_id":COPY,"incarnation":incarnation}),
        ),
        (
            SET_PLAN,
            json!({"credential_id":COPY,"plan_tier":"pro","incarnation":incarnation}),
        ),
        (
            SET_CHARGE_BASIS,
            json!({"credential_id":COPY,"charge_basis":"metered_api","incarnation":incarnation}),
        ),
    ] {
        let reply = call(&rig, op, body).await;
        assert_eq!(
            reply,
            json!({"error":{"code":"manage_home_elsewhere","class":"permanent","detail":{"home_computer":HOME}}}),
            "{op}"
        );
    }
    assert!(requests(&rig).is_empty());
    assert_eq!(audit_len(&rig.store), before);
}

/// `items` is the reviewed set: required for a synced name and refused otherwise.
#[tokio::test]
async fn items_are_required_exactly_for_a_synced_name() {
    use sync_fixture::{apply_copy, KEY_ID};
    let unsynced = rig(62);
    let rig = rig(61);
    apply_copy(&rig.store, 0);
    let Ok(ManageTarget::Local { incarnation }) = rig.store.manage_target(KEY_ID) else {
        panic!("the synced key is held here");
    };
    let items =
        serde_json::to_value(rig.store.sync_items_for("credential", KEY_ID).unwrap()).unwrap();
    let reply = call(&rig, REMOVE, json!({"id":KEY_ID,"incarnation":incarnation})).await;
    assert_eq!(code(&reply), "invalid_params");
    let reply = call(
        &rig,
        SET_PLAN,
        json!({"credential_id":KEY_ID,"plan_tier":"pro","incarnation":incarnation}),
    )
    .await;
    assert_eq!(code(&reply), "invalid_params");
    // A vault with no sync box holds no synced name, so a reviewed set is refused.
    let local = key(&unsynced.store);
    let reply = call(
        &unsynced,
        REMOVE,
        json!({"id":ID,"incarnation":local,"items":items}),
    )
    .await;
    assert_eq!(code(&reply), "invalid_params");
    assert!(requests(&unsynced).is_empty());
    assert!(requests(&rig).is_empty());

    let reply = call(
        &rig,
        REMOVE,
        json!({"id":KEY_ID,"incarnation":incarnation,"items":items}),
    )
    .await;
    assert_eq!(reply, json!({"removed":true,"handles_deleted":0}));
    let summary = requests(&rig)[0]["summary"].as_str().unwrap().to_owned();
    assert_eq!(
        summary,
        format!("Delete {KEY_ID} from all your computers. This can't be undone.")
    );
}

/// The row named by a confirmed change is replaced, turned into a copy or removed
/// while the phone's prompt is open: the apply refuses and changes nothing.
#[tokio::test]
async fn a_guard_gone_stale_during_the_prompt_changes_nothing() {
    #[derive(Clone, Copy, Debug)]
    enum Meanwhile {
        Replaced,
        Copied,
        Removed,
    }
    let mut seed = 70;
    for meanwhile in [Meanwhile::Replaced, Meanwhile::Copied, Meanwhile::Removed] {
        for method in [
            LOGOUT,
            REMOVE,
            REACTIVATE,
            CLEAR_CONDITION,
            SET_THIS_COMPUTER_ONLY,
        ] {
            seed += 1;
            let after_hook = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&after_hook);
            let rig = rig_with(seed, Some(Ok(confirmed())), move |store, _| {
                Some(Box::new(move || {
                    let ctx = AuditCtx::admin(AuditOp::Remove);
                    store.remove_audited(ID, ctx).unwrap();
                    match meanwhile {
                        Meanwhile::Replaced => drop(key(&store)),
                        Meanwhile::Copied => {
                            let record = NewRemoteRecord {
                                provider_ids: Vec::new(),
                                credential_id: ID.into(),
                                home_member: HOME.into(),
                                refresh_adapter: Some("anthropic".into()),
                                detected_plan: None,
                                identity: RecordIdentity::default(),
                                home_version: 1,
                                categories: vec![],
                            };
                            store.remote_add_audited(&record).unwrap();
                        }
                        Meanwhile::Removed => {}
                    }
                    seen.store(audit_len(&store), Ordering::SeqCst);
                }) as Hook)
            });
            Level::Careful.apply(&rig.store);
            let incarnation = key(&rig.store);
            let body = match method {
                LOGOUT | REMOVE | REACTIVATE => json!({"id":ID,"incarnation":incarnation}),
                CLEAR_CONDITION => json!({"credential_id":ID,"incarnation":incarnation}),
                _ => {
                    json!({"credential_id":ID,"incarnation":incarnation,"this_computer_only":true})
                }
            };
            let reply = call(&rig, method, body).await;
            let at = format!("{method} {meanwhile:?}");
            assert_eq!(requests(&rig).len(), 1, "{at}");
            match meanwhile {
                Meanwhile::Replaced => assert_eq!(code(&reply), "row_changed", "{at}"),
                Meanwhile::Copied => assert_eq!(
                    reply["error"],
                    json!({"code":"manage_home_elsewhere","class":"permanent","detail":{"home_computer":HOME}}),
                    "{at}"
                ),
                Meanwhile::Removed => assert_eq!(code(&reply), "not_found", "{at}"),
            }
            assert_eq!(
                audit_len(&rig.store),
                after_hook.load(Ordering::SeqCst),
                "{at}: nothing written after the prompt"
            );
        }
    }
}

/// A reviewed set that changes while the prompt is open refuses with the Desktop
/// counterpart's reviewed-set code and keeps the row.
#[tokio::test]
async fn a_reviewed_set_gone_stale_during_the_prompt_changes_nothing() {
    use sync_fixture::{apply_copy, KEY_ID};
    let rig = rig_with(90, Some(Ok(confirmed())), |store, _| {
        Some(Box::new(move || apply_copy(&store, 1)) as Hook)
    });
    apply_copy(&rig.store, 0);
    let Ok(ManageTarget::Local { incarnation }) = rig.store.manage_target(KEY_ID) else {
        panic!("the synced key is held here");
    };
    let items = rig.store.sync_items_for("credential", KEY_ID).unwrap();
    let body = json!({"id":KEY_ID,"incarnation":incarnation,"items":items});
    let reply = call(&rig, REMOVE, body).await;
    assert!(
        matches!(code(&reply), "not_found" | "sync_conflict_unresolved"),
        "{reply}"
    );
    assert!(matches!(
        rig.store.manage_target(KEY_ID).unwrap(),
        ManageTarget::Local { .. }
    ));
}

/// A phone route rebound while a confirmed prompt was open gets no write and no reply.
#[tokio::test]
async fn a_route_rebound_during_a_confirmed_prompt_changes_nothing_and_sends_nothing() {
    for (index, method) in PROMPTING.into_iter().enumerate() {
        let rig = rig_with(100 + index as u8, Some(Ok(confirmed())), |_, epochs| {
            Some(Box::new(move || {
                epochs.lock().unwrap().insert(CHANNEL, EPOCH + 1);
            }) as Hook)
        });
        let (body, _) = prepare(&rig.store, method);
        let before = audit_len(&rig.store);
        let reply = call_as(&rig, &phone(), Ok(roster()), method, body).await;
        assert_eq!(reply, None, "{method}");
        assert_eq!(audit_len(&rig.store), before, "{method}");
        assert_eq!(requests(&rig).len(), 1, "{method}");
    }
}

mod phone_value_deposits {
    use super::*;
    use crate::secret_phone::{self, DEPOSIT_OP, PHONE_OP_DEADLINE};
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use credentials_core::{
        agent_secret::{self, SecretMaterial, SecretScope},
        kem,
        store::{SecretEdit, SecretEditOutcome},
    };

    const DEPOSIT_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAZ";
    const NEW_VALUE: &[u8] = b"phone-replacement-fixture";

    fn scope() -> SecretScope {
        SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: "authorization_bearer".into(),
        }
    }

    fn register(rig: &Rig) -> String {
        rig.store
            .set_federation_self_member_audited(
                &this_computer(),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        rig.store.ensure_secret_deposit_key().unwrap();
        register_keys(rig, PHONE, "pairing-fixture")
    }

    fn register_keys(rig: &Rig, fingerprint: &str, pairing: &str) -> String {
        let sender = kem::generate_key().unwrap();
        let (deposit_pub, _) = kem::public_half(&sender).unwrap();
        let signer = p256::ecdsa::SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
        let registered = secret_phone::parse(
            "secret.phone_keys_register",
            &json!({
                "deposit_pub": hex(&deposit_pub),
                "approval_pub": hex(signer.verifying_key().to_encoded_point(false).as_bytes()),
            }),
            false,
        )
        .unwrap();
        assert_eq!(
            rig.store
                .secret_phone_operation(fingerprint, Some(pairing), 0, &registered, || true, || 0)
                .unwrap(),
            json!({"status":"stored"})
        );
        sender
    }

    fn seal(rig: &Rig, sender: &str, name: &str, replacement: Option<&str>) -> Value {
        seal_for_member(rig, sender, name, replacement, &this_computer())
    }

    fn seal_for_member(
        rig: &Rig,
        sender: &str,
        name: &str,
        replacement: Option<&str>,
        member: &str,
    ) -> Value {
        let aad = match replacement {
            Some(incarnation) => agent_secret::deposit_replace_aad(
                DEPOSIT_ID,
                member,
                name,
                &scope(),
                incarnation,
                1,
                std::iter::empty(),
            ),
            None => agent_secret::deposit_aad(DEPOSIT_ID, member, name, &scope()),
        }
        .unwrap();
        let material = SecretMaterial::ApiKey(NEW_VALUE.to_vec().into());
        let (enc, ct) = kem::seal_auth(
            sender,
            &rig.store.secret_deposit_public_key().unwrap().public_key,
            agent_secret::deposit_plaintext(&material).expose(),
            agent_secret::DEPOSIT_INFO,
            &aad,
        )
        .unwrap();
        let mut body = json!({
            "deposit_id": DEPOSIT_ID, "member_id": member, "name": name, "kind": "agent_api_key",
            "host": "x.test", "location": "authorization_bearer", "enc_b64url": URL_SAFE_NO_PAD.encode(enc),
            "ciphertext_b64url": URL_SAFE_NO_PAD.encode(ct),
        });
        if let Some(incarnation) = replacement {
            body["replaces"] = json!({"incarnation":incarnation,"revision":1});
        }
        body
    }

    async fn replace(
        rig: &Rig,
        phone: &PhoneCaller,
        pairing: Value,
        body: &Value,
    ) -> Option<Value> {
        let route = Route {
            channel: CHANNEL,
            epoch: EPOCH,
            epochs: &rig.epochs,
            class: phone.class,
        };
        rig.admin
            .replace_secret_from_phone(
                phone,
                &route,
                body,
                std::future::ready(federation::ingress::lookup_approver_pairing(
                    &Ok(pairing),
                    phone.device(),
                )),
                tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            )
            .await
    }

    async fn ordinary(rig: &Rig, method: &str, params: &Value) -> Value {
        let secret_phone::PhoneAnswer::Reply(reply) = secret_phone::serve_with_lookup(
            Arc::clone(&rig.store),
            PHONE,
            Some("production"),
            method,
            params,
            tokio::time::Instant::now() + PHONE_OP_DEADLINE,
            std::future::ready(Some(roster())),
        )
        .await
        else {
            panic!("expected a deposit reply")
        };
        reply
    }

    fn deposit_state(rig: &Rig) -> (i64, i64, i64) {
        rusqlite::Connection::open(&rig.db)
            .unwrap()
            .query_row(
                "SELECT (SELECT count(*) FROM secret_deposit_tombstones),
                    (SELECT count(*) FROM secret_edit_receipts),
                    (SELECT count(*) FROM agent_secrets)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn replacement_retries_return_only_the_callers_matching_receipt_even_after_deletion() {
        use credentials_core::test_support::secret_page::record_secret_edit_sample;
        const SEED: u8 = 196;
        let rig = rig(SEED);
        let sender = register(&rig);
        let incarnation = secret(&rig.store, SECRET);
        let initial_audit = audit_len(&rig.store);
        let body = seal(&rig, &sender, SECRET, Some(&incarnation));
        let edited = replace(&rig, &phone(), roster(), &body).await.unwrap();
        assert_eq!(
            edited,
            json!({
                "status":"edited","incarnation":incarnation,"revision":2,
            })
        );
        let prompts = requests(&rig);
        assert_eq!(prompts.len(), 1);
        assert_one_phone_request(&prompts[0], DEPOSIT_OP);
        assert!(prompts[0]["summary"]
            .as_str()
            .unwrap()
            .contains("replace the value"));
        assert!(prompts[0]["summary"].as_str().unwrap().contains(SECRET));
        let conn = rusqlite::Connection::open(&rig.db).unwrap();
        let (blob, revision): (Vec<u8>, i64) = conn
            .query_row(
                "SELECT envelope, revision FROM agent_secrets WHERE name=?1",
                [SECRET],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(revision, 2);
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let SecretMaterial::ApiKey(value) =
            agent_secret::open(&key, &incarnation, SECRET, &scope(), &blob).unwrap()
        else {
            panic!("expected an API key")
        };
        assert!(value.expose() == NEW_VALUE);
        assert_eq!(deposit_state(&rig), (1, 1, 1));
        let audit = rig.store.read_audit(None).unwrap();
        assert_eq!(audit.len(), initial_audit + 1);
        let last = audit.iter().max_by_key(|row| row.seq).unwrap();
        assert_eq!(last.op, "secret_edit");
        assert!(!format!("{last:?}").contains(std::str::from_utf8(NEW_VALUE).unwrap()));

        let different_bytes = seal(&rig, &sender, SECRET, Some(&incarnation));
        assert_eq!(
            code(
                &replace(&rig, &phone(), roster(), &different_bytes)
                    .await
                    .unwrap()
            ),
            "deposit_conflict"
        );
        let mut create = body.clone();
        create.as_object_mut().unwrap().remove("replaces");
        assert_eq!(
            code(&ordinary(&rig, DEPOSIT_OP, &create).await),
            "deposit_conflict"
        );
        let mut provider = json!({"provider":"openai"});
        for field in ["deposit_id", "member_id", "enc_b64url", "ciphertext_b64url"] {
            provider[field] = body[field].clone();
        }
        assert_eq!(
            code(&ordinary(&rig, "key.deposit", &provider).await),
            "deposit_conflict"
        );

        // The scope-edit route adds a prefix to the caller ID; the deposit route does not.
        // Call the store directly so both requests use the same second phone's caller ID.
        let mut other = phone();
        other.fingerprint = "2".repeat(32);
        let other_pairing = "other-pairing-fixture";
        register_keys(&rig, &other.fingerprint, other_pairing);
        let mut other_roster = roster();
        other_roster["devices"][0]["fingerprint"] = json!(other.fingerprint);
        other_roster["devices"][0]["pairing_id"] = json!(other_pairing);
        let unchanged_scope = json!({"host":"x.test"});
        let edit = SecretEdit {
            edit_id: DEPOSIT_ID,
            name: SECRET,
            incarnation: &incarnation,
            revision: 2,
            scope: Some(&unchanged_scope),
            material_b64url: None,
            items: None,
        };
        let SecretEditOutcome::Complete(scope_edit) = rig
            .store
            .review_secret_edit(&edit, &other.device().route_id(), &|_| Ok(()))
            .unwrap()
        else {
            panic!("the unchanged scope should record a receipt without confirmation");
        };
        assert_eq!(scope_edit.incarnation, incarnation);
        assert_eq!(scope_edit.revision, 2);
        assert!(!scope_edit.already_edited);
        assert_eq!(
            code(&replace(&rig, &other, other_roster, &body).await.unwrap()),
            "deposit_conflict",
            "a scope-edit receipt must not tell another phone that its replacement was saved"
        );

        rig.store
            .secret_operator_delete_audited(SECRET, "fixture")
            .unwrap();
        let before_retry = audit_len(&rig.store);
        let repeat = replace(&rig, &phone(), roster(), &body).await.unwrap();
        assert_eq!(
            repeat,
            json!({
                "status":"already_edited","incarnation":incarnation,"revision":2,
            })
        );
        assert_eq!(audit_len(&rig.store), before_retry);
        assert_eq!(requests(&rig).len(), 1);
        assert_eq!(deposit_state(&rig), (1, 2, 0));
        // The envelope changes on each seal. The deposit fixture pins the associated data.
        let mut params = body;
        for field in ["enc_b64url", "ciphertext_b64url"] {
            assert!(params[field].is_string());
            params[field] = json!("<opaque>");
        }
        record_secret_edit_sample(
            "phone-value.json",
            json!({
                "method":DEPOSIT_OP, "params":params, "confirmation":prompts[0],
                "result":edited, "repeat":{"result":repeat},
            }),
        );
    }

    #[tokio::test]
    async fn refuses_wrong_computer_or_unregistered_phone_and_never_treats_replacement_as_create() {
        let rig = rig(197);
        let sender = register(&rig);
        let incarnation = secret(&rig.store, SECRET);
        let body = seal(&rig, &sender, SECRET, Some(&incarnation));
        let before = audit_len(&rig.store);
        let mut caller = phone();
        caller.class = ApproverClass::App;
        assert_eq!(
            code(&replace(&rig, &caller, roster(), &body).await.unwrap()),
            "not_found"
        );
        caller.class = ApproverClass::Phone;
        caller.peer_build = None;
        assert_eq!(
            code(&replace(&rig, &caller, roster(), &body).await.unwrap()),
            "phone_not_attested"
        );
        assert_eq!(
            code(
                &replace(&rig, &phone(), json!({"devices": []}), &body)
                    .await
                    .unwrap()
            ),
            "phone_not_registered"
        );
        let mut re_paired = roster();
        re_paired["devices"][0]["pairing_id"] = json!("pairing-without-registered-keys");
        assert_eq!(
            code(&replace(&rig, &phone(), re_paired, &body).await.unwrap()),
            "phone_not_registered",
            "the phone must be told to register its keys for the new pairing"
        );
        let for_other_computer = seal_for_member(&rig, &sender, SECRET, Some(&incarnation), HOME);
        assert_eq!(
            code(
                &replace(&rig, &phone(), roster(), &for_other_computer)
                    .await
                    .unwrap()
            ),
            "not_found",
            "a saved key here cannot be replaced by an envelope addressed to another computer"
        );
        for invalid in [json!([]), json!(null)] {
            let mut request = body.clone();
            request["replaces"]["items"] = invalid;
            assert_eq!(
                code(&replace(&rig, &phone(), roster(), &request).await.unwrap()),
                "invalid_params"
            );
        }
        for (field, different) in [
            ("path_prefix", json!("/reports")),
            ("location", json!("header:x-phone-key")),
            ("replaces", json!({"incarnation":incarnation,"revision":2})),
        ] {
            let mut changed = body.clone();
            changed[field] = different;
            let reply = replace(&rig, &phone(), roster(), &changed).await.unwrap();
            assert_eq!(code(&reply), "row_changed", "{field}");
            assert_eq!(reply["error"]["row"]["incarnation"], incarnation);
        }
        let mut login = body.clone();
        let fields = login.as_object_mut().unwrap();
        fields.remove("host");
        fields.remove("location");
        fields.insert("kind".into(), json!("site_login"));
        fields.insert("origin".into(), json!("https://x.test"));
        assert_eq!(
            code(&replace(&rig, &phone(), roster(), &login).await.unwrap()),
            "row_changed"
        );
        let missing = seal(&rig, &sender, "other-key", Some(&incarnation));
        assert_eq!(
            code(&replace(&rig, &phone(), roster(), &missing).await.unwrap()),
            "not_found"
        );

        let mut create_aad = seal(&rig, &sender, SECRET, None);
        create_aad["replaces"] = body["replaces"].clone();
        assert_eq!(
            code(
                &replace(&rig, &phone(), roster(), &create_aad)
                    .await
                    .unwrap()
            ),
            "not_found"
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);
        assert_eq!(deposit_state(&rig), (0, 0, 1));

        let create = seal(&rig, &sender, "other-key", None);
        assert_eq!(
            ordinary(&rig, DEPOSIT_OP, &create).await["status"],
            "stored"
        );
        assert_eq!(
            code(&replace(&rig, &phone(), roster(), &body).await.unwrap()),
            "deposit_conflict"
        );
        assert_eq!(deposit_state(&rig), (1, 0, 2));
        assert!(requests(&rig).is_empty());
    }

    #[tokio::test]
    async fn refuses_a_timed_out_confirmation_and_a_rebound_route() {
        for rebind in [false, true] {
            let response = if rebind {
                Ok(confirmed())
            } else {
                Err("timeout")
            };
            let rig = rig_with(198, Some(response), |_, epochs| {
                rebind.then(|| {
                    Box::new(move || {
                        epochs.lock().unwrap().insert(CHANNEL, EPOCH + 1);
                    }) as Hook
                })
            });
            let sender = register(&rig);
            let incarnation = secret(&rig.store, SECRET);
            let body = seal(&rig, &sender, SECRET, Some(&incarnation));
            let before = audit_len(&rig.store);
            let result = replace(&rig, &phone(), roster(), &body).await;
            if rebind {
                assert_eq!(result, None);
            } else {
                assert_eq!(
                    result.unwrap(),
                    json!({"error":{
                        "code":"approval_unavailable","class":"transient","reason":"timeout",
                    }})
                );
            }
            assert_eq!(requests(&rig).len(), 1);
            assert_eq!(audit_len(&rig.store), before);
            assert_eq!(deposit_state(&rig), (0, 0, 1));
            assert_eq!(
                rig.store
                    .secret_edit_listed_row(SECRET, None)
                    .unwrap()
                    .unwrap()["revision"],
                1
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_person_can_confirm_after_the_initial_deposit_deadline() {
        let rig = rig_with(198, None, |_, _| None);
        let (stand, mut prompts) = StandIn::hold(&rig.admin);
        let sender = register(&rig);
        let incarnation = secret(&rig.store, SECRET);
        let body = seal(&rig, &sender, SECRET, Some(&incarnation));
        let caller = phone();
        let replacement = replace(&rig, &caller, roster(), &body);
        tokio::pin!(replacement);

        let answer = tokio::select! {
            reply = &mut replacement => panic!("expected a confirmation prompt, got {reply:?}"),
            answer = prompts.recv() => answer.unwrap(),
        };
        tokio::time::advance(PHONE_OP_DEADLINE).await;
        answer.send(()).unwrap();
        assert_eq!(
            replacement.await,
            Some(json!({"status":"edited","incarnation":incarnation,"revision":2})),
            "waiting for the person's answer must not use up the confirmed write's budget"
        );
        assert_eq!(stand.requests.lock().unwrap().len(), 1);
        assert_eq!(deposit_state(&rig), (1, 1, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn closed_route_or_expired_admission_cannot_replace_a_saved_key_after_confirmation() {
        for rebind in [false, true] {
            let rig = rig_with(198, None, |_, _| None);
            let (_, mut prompts) = StandIn::hold(&rig.admin);
            let sender = register(&rig);
            let incarnation = secret(&rig.store, SECRET);
            let body = seal(&rig, &sender, SECRET, Some(&incarnation));
            let before = audit_len(&rig.store);
            let caller = phone();
            let replacement = replace(&rig, &caller, roster(), &body);
            tokio::pin!(replacement);

            let answer = tokio::select! {
                reply = &mut replacement => panic!("expected a confirmation prompt, got {reply:?}"),
                answer = prompts.recv() => answer.unwrap(),
            };
            let (locked, wait_for_lock) = tokio::sync::oneshot::channel();
            let (unlock, wait_for_unlock) = tokio::sync::oneshot::channel();
            let store = Arc::clone(&rig.store);
            let writer = tokio::task::spawn_blocking(move || {
                store.with_fleet_record_transaction(|_| {
                    locked.send(()).unwrap();
                    wait_for_unlock.blocking_recv().unwrap();
                    Ok(())
                })
            });
            wait_for_lock.await.unwrap();
            answer.send(()).unwrap();
            // Let the confirmed edit queue for the writer before changing the route or clock.
            tokio::select! {
                biased;
                reply = &mut replacement => panic!("replacement finished before acquiring the writer: {reply:?}"),
                () = std::future::ready(()) => {},
            }
            if rebind {
                rig.epochs.lock().unwrap().insert(CHANNEL, EPOCH - 1);
            } else {
                tokio::time::advance(PHONE_OP_DEADLINE).await;
            }
            unlock.send(()).unwrap();
            writer.await.unwrap().unwrap();

            let reply = replacement.await;
            if rebind {
                assert_eq!(reply, None, "no reply may go to a different route epoch");
            } else {
                assert_eq!(
                    code(&reply.unwrap()),
                    "pairing_unavailable",
                    "the phone must be told to retry when its write waits past the deadline"
                );
            }
            assert_eq!(
                rig.store
                    .secret_edit_listed_row(SECRET, None)
                    .unwrap()
                    .unwrap()["revision"],
                1,
                "the approved value must not be written after its route or admission expires"
            );
            assert_eq!(deposit_state(&rig), (0, 0, 1));
            assert_eq!(audit_len(&rig.store), before);
        }
    }

    #[tokio::test]
    async fn rechecks_the_role_and_deposit_id_in_the_write_transaction() {
        for provider_race in [false, true] {
            let db = Arc::new(std::sync::OnceLock::<std::path::PathBuf>::new());
            let hook_db = Arc::clone(&db);
            let rig = rig_with(199, Some(Ok(confirmed())), move |_, _| {
                Some(Box::new(move || {
                    let conn = rusqlite::Connection::open(hook_db.get().unwrap()).unwrap();
                    if provider_race {
                        conn.execute(
                            "INSERT INTO secret_deposit_tombstones (deposit_id,digest,member_id,incarnation,target)
                             VALUES (?1,'fixture',?2,'fixture','tokenkey:openai')",
                            [DEPOSIT_ID, &this_computer()],
                        ).unwrap();
                    } else {
                        conn.execute(
                            "INSERT INTO settings (name,value,updated_at_ms) VALUES ('secrets.home_member',?1,0)",
                            [HOME],
                        ).unwrap();
                    }
                }) as Hook)
            });
            db.set(rig.db.clone()).unwrap();
            let sender = register(&rig);
            let incarnation = secret(&rig.store, SECRET);
            let body = seal(&rig, &sender, SECRET, Some(&incarnation));
            let before = audit_len(&rig.store);
            let reply = replace(&rig, &phone(), roster(), &body).await.unwrap();
            let expected = if provider_race {
                "deposit_conflict"
            } else {
                "secret_home_elsewhere"
            };
            assert_eq!(code(&reply), expected);
            assert_eq!(audit_len(&rig.store), before);
            assert_eq!(requests(&rig).len(), 1);
            assert_eq!(deposit_state(&rig), (i64::from(provider_race), 0, 1));
            if provider_race {
                assert_eq!(
                    code(&replace(&rig, &phone(), roster(), &body).await.unwrap()),
                    expected
                );
                assert_eq!(requests(&rig).len(), 1);
            }
        }
    }
}

mod phone_website_edits {
    use super::*;
    use base64::{engine::general_purpose, Engine as _};
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    use std::{
        future::{poll_fn, Future},
        pin::Pin,
        task::Poll,
    };
    use tokio::sync::{mpsc, oneshot};

    const EDIT_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const NOOP_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAW";

    fn body(incarnation: &str) -> Value {
        json!({"edit_id":EDIT_ID,"name":SECRET,"incarnation":incarnation,"revision":1,
            "scope":{"host":"x.test","path_prefix":"/reports"}})
    }

    #[tokio::test]
    async fn asks_once_at_every_level_and_shows_the_whole_added_rule() {
        use credentials_core::test_support::secret_page::record_secret_edit_sample;
        for (i, level) in LEVELS.into_iter().enumerate() {
            let rig = rig(185 + i as u8);
            level.apply(&rig.store);
            let incarnation = secret(&rig.store, SECRET);
            let before = audit_len(&rig.store);
            let reply = call(&rig, SECRET_EDIT, body(&incarnation)).await;
            assert_eq!(
                reply,
                json!({"status":"edited","incarnation":incarnation,"revision":2})
            );
            let requests = requests(&rig);
            assert_eq!(requests.len(), 1);
            assert_one_phone_request(&requests[0], SECRET_EDIT);
            assert_eq!(
                requests[0]["summary"],
                "Edit deploy-key: add x.test/reports; remove 1 website rule."
            );
            let audit = rig.store.read_audit(None).unwrap();
            assert_eq!(audit.len(), before + 1);
            let last = audit.iter().max_by_key(|row| row.seq).unwrap();
            assert_eq!(last.op, "secret_edit");
            assert_eq!(last.actor, format!("operator_device:fed-phone:{PHONE}"));
            assert!(!format!("{last:?}").contains(std::str::from_utf8(KEY_CANARY).unwrap()));
            if i == 0 {
                record_secret_edit_sample(
                    "phone-scope.json",
                    json!({
                        "method":SECRET_EDIT, "params":body(&incarnation),
                        "confirmation":requests[0], "result":reply,
                    }),
                );
            }
        }
    }

    #[tokio::test]
    async fn phone_secret_edit_adds_the_first_website_only_with_location_inside_scope() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};

        let rig = rig(185);
        rig.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let material = SecretMaterial::ApiKey(KEY_CANARY.to_vec().into());
        apply_op(
            &rig.store,
            json!({"op":"admin.secret_put","v":4,"kind":"agent_api_key",
            "name":SECRET,"programs_only":true,
            "material_b64url":URL_SAFE_NO_PAD.encode(deposit_plaintext(&material).expose())}),
        );
        let listed = rig.store.secret_desktop_list(|| 1_000).unwrap();
        let incarnation = listed["program_secrets"][0]["incarnation"]
            .as_str()
            .unwrap();
        let mut request = body(incarnation);
        let before = audit_len(&rig.store);
        assert_eq!(
            code(&call(&rig, SECRET_EDIT, request.clone()).await),
            "invalid_params"
        );
        request["location"] = json!("header:X-Deploy");
        assert_eq!(
            code(&call(&rig, SECRET_EDIT, request.clone()).await),
            "invalid_params"
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);

        request.as_object_mut().unwrap().remove("location");
        request["scope"]["location"] = json!("header:X-Deploy");
        assert_eq!(
            call(&rig, SECRET_EDIT, request).await,
            json!({"status":"edited","incarnation":incarnation,"revision":2})
        );
        let prompts = requests(&rig);
        assert_eq!(prompts.len(), 1);
        assert_one_phone_request(&prompts[0], SECRET_EDIT);
        assert_eq!(
            prompts[0]["summary"],
            "Edit deploy-key: add x.test/reports."
        );
        let listed = rig.store.secret_desktop_list(|| 1_000).unwrap();
        assert!(listed.get("program_secrets").is_none());
        assert_eq!(listed["secrets"][0]["location"], "header:X-Deploy");
    }

    #[tokio::test]
    async fn requires_a_paired_production_phone_and_checks_edits_before_asking() {
        assert!(is_op(SECRET_EDIT));
        let rig = rig(189);
        let incarnation = secret(&rig.store, SECRET);
        let body = body(&incarnation);
        let before = audit_len(&rig.store);
        let mut caller = phone();
        caller.class = ApproverClass::App;
        caller.peer_build = None;
        let app_roster =
            json!({"devices":[{"class":"app","fingerprint":PHONE,"pairing_id":"app-fixture"}]});
        let refused = call_as(&rig, &caller, Ok(app_roster), SECRET_EDIT, body.clone())
            .await
            .unwrap();
        assert_eq!(code(&refused), "not_found");
        caller.class = ApproverClass::Phone;
        for (pairing, expected) in [
            (json!({"devices":[]}), "phone_not_registered"),
            (roster(), "phone_not_attested"),
        ] {
            let refused = call_as(&rig, &caller, Ok(pairing), SECRET_EDIT, body.clone())
                .await
                .unwrap();
            assert_eq!(code(&refused), expected);
        }
        for (field, invalid) in [
            ("scope", json!(null)),
            ("scope", json!({"host":"x.test","kind":"agent_api_key"})),
            (
                "scope",
                json!({"host":"x.test","location":"authorization_bearer"}),
            ),
            ("items", json!([])),
            ("v", json!(1)),
            ("enrollment_token", json!("not-a-token")),
        ] {
            let mut request = body.clone();
            request[field] = invalid;
            assert_eq!(
                code(&call(&rig, SECRET_EDIT, request).await),
                "invalid_params",
                "{field}"
            );
        }
        let mut stale = body.clone();
        stale["revision"] = json!(2);
        stale["scope"]["kind"] = json!("agent_api_key");
        let reply = call(&rig, SECRET_EDIT, stale).await;
        assert_eq!(code(&reply), "row_changed");
        assert_eq!(reply["error"]["class"], "permanent");
        assert_eq!(reply["error"]["row"]["incarnation"], incarnation);
        assert_eq!(reply["error"]["row"]["revision"], 1);
        let mut empty = body.clone();
        empty["scope"] = json!({"rules":[]});
        let reply = call(&rig, SECRET_EDIT, empty).await;
        assert_eq!(reply["error"]["code"], "last_website");
        assert_eq!(reply["error"]["class"], "permanent");
        let mut gated = body;
        gated["scope"] =
            json!({"rules":[{"host":"x.test"},{"host":"x.test","path_prefix":"/reports"}]});
        assert_eq!(
            code(&call(&rig, SECRET_EDIT, gated).await),
            "secret_multi_host_disabled"
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);
    }

    #[tokio::test]
    async fn a_phone_website_edit_cannot_replace_the_saved_value() {
        let rig = rig(189);
        let incarnation = secret(&rig.store, SECRET);
        let before = audit_len(&rig.store);
        let replacement = SecretMaterial::ApiKey(b"synthetic-replacement-value".to_vec().into());
        let mut request = body(&incarnation);
        request["material_b64url"] = json!(
            general_purpose::URL_SAFE_NO_PAD.encode(deposit_plaintext(&replacement).expose())
        );

        let reply = call(&rig, SECRET_EDIT, request).await;
        assert_eq!(
            code(&reply),
            "invalid_params",
            "a website edit must not accept a replacement value"
        );
        assert!(
            requests(&rig).is_empty(),
            "the phone must not be asked to approve a replacement"
        );
        assert_eq!(audit_len(&rig.store), before, "no edit may be written");
    }

    #[tokio::test]
    async fn a_phone_can_edit_with_the_reviewed_versions_in_either_order() {
        use credentials_core::store::{SyncApplyOutcome, SyncReadContext};

        let rig = rig(194);
        let material = SecretMaterial::ApiKey(KEY_CANARY.to_vec().into());
        let material = general_purpose::STANDARD.encode(deposit_plaintext(&material).expose());
        // Two computers have the same key and scope; there is no conflict to resolve.
        for (writer, item) in [("a", "1"), ("b", "2")] {
            let writer = writer.repeat(32);
            let list = json!({
                "kind":"list", "generation":"1", "notes":[],
                "items":[{"item_id":item.repeat(32), "owner":writer,
                    "name":{"domain":"secret","id":SECRET}, "version":1,"created_at_ms":1_700_000_000_000i64,
                    "value":{"kind":"agent_api_key","scope":{"host":"x.test","path_prefix":"","location":"authorization_bearer"},
                        "material":material}}],
                "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}
            });
            let context = SyncReadContext {
                fingerprint: &writer,
                writer_box: &writer,
                stream_key: "fixture",
                own_box: "cccccccccccccccccccccccccccccccc",
                generation: 1,
            };
            assert_eq!(
                rig.store
                    .apply_verified_sync_list(&context, &serde_json::to_vec(&list).unwrap())
                    .unwrap(),
                SyncApplyOutcome::Applied
            );
        }
        let row = rig
            .store
            .secret_edit_listed_row(SECRET, None)
            .unwrap()
            .unwrap();
        let incarnation = row["incarnation"].as_str().unwrap();
        let mut request = body(incarnation);
        request["revision"] = row["revision"].clone();
        let mut items = rig.store.sync_items_for("secret", SECRET).unwrap().unwrap();
        assert_eq!(items.len(), 2);
        items.sort_unstable_by(|a, b| b.item_id.cmp(&a.item_id));
        request["items"] = json!(items);

        let edited = call(&rig, SECRET_EDIT, request.clone()).await;
        assert_eq!(
            edited["status"], "edited",
            "sending the reviewed versions out of item ID order must not block an edit: {edited}"
        );
        request["items"].as_array_mut().unwrap().reverse();
        let retry = call(&rig, SECRET_EDIT, request).await;
        assert_eq!(
            retry["status"], "already_edited",
            "reordering the same versions must not change the edit receipt: {retry}"
        );
        assert_eq!(retry["revision"], edited["revision"]);
        assert_eq!(
            requests(&rig).len(),
            1,
            "retrying must not ask the phone to approve the same edit again"
        );
    }

    #[tokio::test]
    async fn timeout_or_route_rebind_leaves_no_edit() {
        let rig = rig_with(190, Some(Err("timeout")), |_, _| None);
        let incarnation = secret(&rig.store, SECRET);
        let before = audit_len(&rig.store);
        assert_eq!(
            call(&rig, SECRET_EDIT, body(&incarnation)).await,
            json!({"error":{
                "code":"approval_unavailable","class":"transient","reason":"timeout"
            }})
        );
        assert_eq!(requests(&rig).len(), 1);
        assert_eq!(audit_len(&rig.store), before);
        assert_eq!(
            rig.store
                .secret_edit_listed_row(SECRET, None)
                .unwrap()
                .unwrap()["revision"],
            1
        );

        let rig = rig_with(191, Some(Ok(confirmed())), |_, epochs| {
            Some(Box::new(move || {
                epochs.lock().unwrap().insert(CHANNEL, EPOCH + 1);
            }) as Hook)
        });
        let incarnation = secret(&rig.store, SECRET);
        let before = audit_len(&rig.store);
        assert_eq!(
            call_as(
                &rig,
                &phone(),
                Ok(roster()),
                SECRET_EDIT,
                body(&incarnation)
            )
            .await,
            None
        );
        assert_eq!(requests(&rig).len(), 1);
        assert_eq!(audit_len(&rig.store), before);
        assert_eq!(
            rig.store
                .secret_edit_listed_row(SECRET, None)
                .unwrap()
                .unwrap()["revision"],
            1
        );
    }

    async fn wait_for_edit_prompt(
        request: Pin<&mut impl Future<Output = Option<Value>>>,
        prompts: &mut mpsc::UnboundedReceiver<oneshot::Sender<()>>,
    ) -> oneshot::Sender<()> {
        tokio::select! {
            answer = prompts.recv() => answer.expect("confirmation provider must stay attached"),
            reply = request => panic!("the edit replied before asking the phone: {reply:?}"),
        }
    }

    fn revision(rig: &Rig) -> u64 {
        rig.store
            .secret_edit_listed_row(SECRET, None)
            .unwrap()
            .unwrap()["revision"]
            .as_u64()
            .unwrap()
    }

    #[tokio::test]
    async fn the_phone_edit_refuses_a_port_if_a_reader_loses_support_during_confirmation() {
        use crate::tests::federation_fixture_support::SharedCallosumStandIn;
        use credentials_core::agent_secret::PORT_RULE_CAPABILITY;

        let rig = rig_with(195, None, |_, _| None);
        let incarnation = secret(&rig.store, SECRET);
        let before = audit_len(&rig.store);
        let supervisor = SharedCallosumStandIn::start(rig.db.parent().unwrap()).await;
        let supports_ports =
            |module| json!({"module_id":module,"capabilities":{"provides":[PORT_RULE_CAPABILITY]}});
        supervisor.set_catalog_modules(vec![supports_ports("cingulate"), supports_ports("aft")]);
        assert!(rig
            .admin
            .home()
            .attach_outbound(federation::OutboundClient::for_daemon(
                supervisor.connection_file(),
                "claustrum",
                Some("phone-website-edit")
            )));
        let (confirm, mut prompts) = StandIn::hold(&rig.admin);
        let mut edit = body(&incarnation);
        edit["scope"] = json!({"rules":[{"host":"x.test","port":8443}]});
        let phone = phone();
        let mut request = std::pin::pin!(call_as(&rig, &phone, Ok(roster()), SECRET_EDIT, edit));
        let yes = wait_for_edit_prompt(request.as_mut(), &mut prompts).await;
        assert!(confirm.requests.lock().unwrap()[0]
            .summary
            .contains("x.test:8443"));
        assert_eq!(
            supervisor.catalog_reads(),
            1,
            "the port was supported when reviewed"
        );

        supervisor.set_catalog_modules(vec![supports_ports("cingulate")]);
        yes.send(()).unwrap();
        let reply = request.await.expect("the phone's route is still open");
        assert_eq!(
            code(&reply),
            "secret_port_unsupported",
            "an approval cannot save a port the tools can no longer read"
        );
        assert_eq!(supervisor.catalog_reads(), 2);
        assert_eq!(revision(&rig), 1, "the old websites must stay in place");
        assert_eq!(audit_len(&rig.store), before);
    }

    #[derive(PartialEq, Eq)]
    enum RouteClose {
        BeforeWrite,
        AfterWrite,
    }

    fn confirmed_edit_with_route_close(close: RouteClose) -> (Option<Value>, u64, usize) {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let rig = rig_with(195, None, |_, _| None);
                let incarnation = secret(&rig.store, SECRET);
                let before = audit_len(&rig.store);
                let mut writes = rig.store.subscribe_writes();
                let (_confirm, mut prompts) = StandIn::hold(&rig.admin);
                let phone = phone();
                let mut request = std::pin::pin!(call_as(
                    &rig,
                    &phone,
                    Ok(roster()),
                    SECRET_EDIT,
                    body(&incarnation)
                ));
                let yes = wait_for_edit_prompt(request.as_mut(), &mut prompts).await;

                // Queue the write behind the only blocking worker. The phone's answer
                // can be handled while the route is live, but the edit cannot finish yet.
                let (started, ready) = oneshot::channel();
                let (release, blocked) = oneshot::channel::<()>();
                let blocker = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    let _ = blocked.blocking_recv();
                });
                ready.await.unwrap();
                yes.send(()).unwrap();
                poll_fn(|cx| {
                    assert!(
                        request.as_mut().poll(cx).is_pending(),
                        "the confirmed write is still queued"
                    );
                    Poll::Ready(())
                })
                .await;

                let close_route = || rig.epochs.lock().unwrap().remove(&CHANNEL);
                if close == RouteClose::BeforeWrite {
                    assert_eq!(close_route(), Some(EPOCH));
                }
                release.send(()).unwrap();
                blocker.await.unwrap();
                if close == RouteClose::AfterWrite {
                    // Leave the reply future unpolled until the store's commit signal.
                    tokio::time::timeout(std::time::Duration::from_secs(5), writes.changed())
                        .await
                        .expect("the approved edit must commit")
                        .unwrap();
                    assert_eq!(close_route(), Some(EPOCH));
                }
                let reply = request.await;
                (reply, revision(&rig), audit_len(&rig.store) - before)
            })
    }

    #[test]
    fn a_phone_route_closed_after_yes_cannot_write_the_queued_edit() {
        let (reply, revision, audits) = confirmed_edit_with_route_close(RouteClose::BeforeWrite);
        assert_eq!(
            revision, 1,
            "a yes from the closed route must not change the key's websites"
        );
        assert_eq!(audits, 0, "there was no authorized edit to record");
        assert_eq!(reply, None, "no reply belongs on the closed route");
    }

    #[test]
    fn a_successful_phone_edit_does_not_reply_on_a_route_closed_after_commit() {
        let (reply, revision, audits) = confirmed_edit_with_route_close(RouteClose::AfterWrite);
        assert_eq!(
            revision, 2,
            "the approved websites were saved before the route closed"
        );
        assert_eq!(audits, 1, "the successful edit was recorded once");
        assert_eq!(
            reply, None,
            "a committed edit must not send a success reply on a closed route"
        );
    }

    #[tokio::test]
    async fn rechecks_the_home_and_row_after_the_answer() {
        for remove in [false, true] {
            let hook_audit = Arc::new(AtomicUsize::new(0));
            let observed = hook_audit.clone();
            let db = Arc::new(std::sync::OnceLock::<std::path::PathBuf>::new());
            let hook_db = db.clone();
            let rig = rig_with(192, Some(Ok(confirmed())), move |store, _| {
                Some(Box::new(move || {
                    if remove {
                        store
                            .secret_operator_delete_audited(SECRET, "fixture")
                            .unwrap();
                    } else {
                        // The normal setter refuses to move a vault while it has saved keys.
                        // Install the new serving role to exercise the edit's write-side check.
                        rusqlite::Connection::open(hook_db.get().unwrap()).unwrap().execute(
                            "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
                            [HOME],
                        ).unwrap();
                    }
                    observed.store(audit_len(&store), Ordering::SeqCst);
                }) as Hook)
            });
            db.set(rig.db.clone()).unwrap();
            let incarnation = secret(&rig.store, SECRET);
            if !remove {
                rig.store
                    .set_federation_self_member_audited(
                        &this_computer(),
                        AuditCtx::admin(AuditOp::FederationSelfSet),
                    )
                    .unwrap();
            }
            let reply = call(&rig, SECRET_EDIT, body(&incarnation)).await;
            assert_eq!(reply["error"]["class"], "permanent");
            if remove {
                assert_eq!(code(&reply), "row_changed");
                assert!(reply["error"].get("row").is_none());
            } else {
                assert_eq!(code(&reply), "secret_home_elsewhere");
            }
            assert_eq!(requests(&rig).len(), 1);
            assert_eq!(audit_len(&rig.store), hook_audit.load(Ordering::SeqCst));
        }
    }

    #[tokio::test]
    async fn changed_and_unchanged_receipts_survive_deletion_and_restart_on_a_new_route() {
        use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

        const SEED: u8 = 193;
        let rig = rig(SEED);
        let incarnation = secret(&rig.store, SECRET);
        let before = audit_len(&rig.store);
        let changed = body(&incarnation);
        let mut noop = changed.clone();
        noop["edit_id"] = json!(NOOP_ID);
        noop["scope"] = json!({"host":"x.test"});
        assert_eq!(
            call(&rig, SECRET_EDIT, noop.clone()).await,
            json!({
                "status":"edited","incarnation":incarnation,"revision":1
            })
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);
        assert_eq!(
            call(&rig, SECRET_EDIT, changed.clone()).await["status"],
            "edited"
        );
        assert_eq!(requests(&rig).len(), 1);
        rig.store
            .secret_operator_delete_audited(SECRET, "fixture")
            .unwrap();
        let audit = audit_len(&rig.store);
        let descriptor = StorageDescriptor {
            module_id: credentials_core::MODULE_ID.into(),
            storage_namespace: credentials_core::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: rig.db.to_str().unwrap().into(),
            },
        };
        let Rig {
            db,
            _root,
            admin,
            surface,
            store,
            stand,
            epochs,
        } = rig;
        drop((admin, surface, store, stand, epochs));
        let key = MasterKey::from_bytes([SEED; MASTER_KEY_LEN]);
        let admin_key = AdminMacKey::derive(&key);
        let key_id = key.key_id();
        let store = Arc::new(EncryptedStore::open(open_sqlite(&descriptor).unwrap(), key).unwrap());
        let engine = Arc::new(RefreshEngine::new(
            store.clone(),
            Vec::new(),
            Arc::new(crate::test_support::NoHttp),
        ));
        let admin = AdminSurface::new(
            engine,
            admin_key,
            credentials_core::vault_id_for(db.parent().unwrap()).unwrap(),
            key_id,
        );
        let stand = StandIn::attach(&admin, Ok(confirmed()), None);
        let epochs = Arc::new(Mutex::new(std::collections::HashMap::from([(
            CHANNEL + 1,
            EPOCH + 1,
        )])));
        let route = Route {
            channel: CHANNEL + 1,
            epoch: EPOCH + 1,
            epochs: &epochs,
            class: ApproverClass::Phone,
        };
        let replay = |phone, roster, body| {
            serve_with_roster(
                &admin,
                phone,
                &route,
                (SECRET_EDIT, body),
                (
                    std::future::ready(Ok(roster)),
                    tokio::time::Instant::now() + crate::secret_phone::PHONE_OP_DEADLINE,
                ),
                (
                    std::future::ready(ComputerNames::default()),
                    std::future::ready(ModuleNames::default()),
                ),
            )
        };
        let original = phone();
        assert_eq!(
            replay(&original, roster(), &noop).await.unwrap(),
            json!({"status":"already_edited","incarnation":incarnation,"revision":1})
        );
        assert_eq!(
            replay(&original, roster(), &changed).await.unwrap(),
            json!({"status":"already_edited","incarnation":incarnation,"revision":2})
        );
        let mut mismatched = changed.clone();
        mismatched["scope"] = noop["scope"].clone();
        assert_eq!(
            code(&replay(&original, roster(), &mismatched).await.unwrap()),
            "invalid_params"
        );
        let mut other = phone();
        other.fingerprint = "2".repeat(32);
        let other_roster = json!({"devices":[{"class":"phone","fingerprint":other.fingerprint,"pairing_id":"other-fixture"}]});
        assert_eq!(
            code(&replay(&other, other_roster, &changed).await.unwrap()),
            "not_found"
        );
        assert!(stand.requests.lock().unwrap().is_empty());
        assert_eq!(audit_len(&store), audit);
    }
}

#[test]
fn phone_program_places_keep_paths_whole_and_only_shorten_the_computer_name() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../credentials-module/tests/fixtures/program-input-v1/phone-questions.json"
    ))
    .unwrap();
    let field = |key: &str| samples[key].as_str().unwrap();
    for (case, file) in [("confirm", Some(field("file"))), ("remove", None)] {
        let question =
            program_change_summary(field("name"), field("path"), file, Some(field("computer")))
                .unwrap();
        assert_eq!(question, field(case));
    }
    let path = format!("/{}", "p".repeat(131));
    let names =
        decode_computer_names(&json!({"self":{"name":format!("Work\n{}", "X".repeat(90))}}));
    let computer = names.this_computer(&Roster(None));
    assert_eq!(
        program_change_summary("deploy-key", &path, None, computer).unwrap(),
        format!(
            "Stop letting {path} use deploy-key on Work {}…?",
            "X".repeat(26)
        )
    );
    assert_eq!(
        program_change_summary("deploy-key", "/backup-tool", Some("/backup-v2"), None).unwrap(),
        "Let the changed /backup-tool (/backup-v2) use deploy-key on the computer it was sent to?"
    );
    assert_eq!(
        program_change_summary("deploy-key", &path, Some(&path), computer)
            .unwrap()
            .chars()
            .count(),
        MAX_MANAGE_SUMMARY_CHARS
    );
    let too_long = format!("{path}x");
    assert_eq!(
        program_change_summary("deploy-key", &too_long, Some(&too_long), computer),
        Err(ProgramPlaceOperationError::QuestionTooLong)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod phone_program_places {
    use super::*;
    use crate::secret_phone::{self, PhoneAnswer};
    use credentials_core::store::secret_program_places::{
        SecretProgramPlace, SecretProgramPlaceOwner,
    };
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };

    const MACHINE: &str = "fixture-program-machine";
    #[cfg(target_os = "linux")]
    const HEADER: &[u8] = b"\x7fELF synthetic program ";
    #[cfg(target_os = "macos")]
    const HEADER: &[u8] = b"\xcf\xfa\xed\xfe synthetic program ";

    // A list showing program places uses one background reader across all vaults.
    static LIST_REFRESH_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn write_program(file: &Path, revision: u8) {
        fs::write(file, [HEADER, &[revision]].concat()).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o700)).unwrap();
    }

    struct Fixture {
        incarnation: String,
        place: SecretProgramPlace,
        file: PathBuf,
    }

    impl Fixture {
        fn owner(&self) -> SecretProgramPlaceOwner<'_> {
            SecretProgramPlaceOwner {
                machine_id: Some(MACHINE),
                name: SECRET,
                incarnation: &self.incarnation,
            }
        }

        fn remove(&self) -> Value {
            json!({"name":SECRET,"incarnation":self.incarnation,"place_id":self.place.place_id})
        }

        async fn confirm(&self, store: &EncryptedStore) -> Value {
            let found = store.check_secret_program(&self.place.path).await.unwrap();
            let mut request = self.remove();
            request["file"] = json!(found.file);
            request["sha256"] = json!(found.sha256);
            request
        }

        fn check_unchanged(&self, rig: &Rig) {
            let places = rig.store.list_secret_program_places(self.owner()).unwrap();
            assert_eq!(places.len(), 1);
            assert_eq!(places[0].confirmation_id, self.place.confirmation_id);
            assert_eq!(places[0].confirmed, self.place.confirmed);
        }
    }

    async fn fixture(rig: &Rig) -> Fixture {
        rig.store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let incarnation = secret(&rig.store, SECRET);
        let owner = rig.admin.secret_program_owner(SECRET, &incarnation);
        let file = rig
            .db
            .parent()
            .unwrap()
            .canonicalize()
            .unwrap()
            .join("backup-tool");
        write_program(&file, b'A');
        let chosen = file.to_str().unwrap();
        let confirmed = rig.store.check_secret_program(chosen).await.unwrap();
        let place = rig
            .store
            .add_secret_program_place(owner, chosen, &confirmed, 1)
            .unwrap()
            .place;
        write_program(&file, b'B');
        Fixture {
            incarnation,
            place,
            file,
        }
    }

    async fn phone_list(rig: &Rig) -> Value {
        let answer = secret_phone::serve_with_lookup_and_page(
            Arc::clone(&rig.store),
            PHONE,
            Some("production"),
            secret_phone::LIST_OP,
            &json!({}),
            tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
            async { Some(roster()) },
            Some(Box::new(|| Box::pin(rig.admin.secret_page()))),
        )
        .await;
        let PhoneAnswer::Reply(reply) = answer else {
            panic!("expected a phone list")
        };
        reply
    }

    async fn register_listing_phone(rig: &Rig) {
        rig.store.record_secrets_sync(false).unwrap();
        let sender = credentials_core::kem::generate_key().unwrap();
        let (deposit, _) = credentials_core::kem::public_half(&sender).unwrap();
        let signer = p256::ecdsa::SigningKey::from_bytes((&[7; 32]).into()).unwrap();
        let register = json!({
            "deposit_pub": hex(&deposit),
            "approval_pub": hex(signer.verifying_key().to_encoded_point(false).as_bytes()),
        });
        assert!(matches!(
            secret_phone::serve_with_lookup(
                Arc::clone(&rig.store),
                PHONE,
                Some("production"),
                "secret.phone_keys_register",
                &register,
                tokio::time::Instant::now() + secret_phone::PHONE_OP_DEADLINE,
                async { Some(roster()) },
            ).await,
            PhoneAnswer::Reply(reply) if reply == json!({"status":"stored"})
        ));
    }

    async fn finish_list_refresh() {
        // On this test's current-thread runtime, the refresh is the only task
        // that can outlive the list handler. If none started, there is nothing to join.
        let metrics = tokio::runtime::Handle::current().metrics();
        while metrics.num_alive_tasks() != 0 {
            tokio::task::yield_now().await;
        }
    }

    async fn assert_list_saw_cache_and_refreshed(rig: &Rig, fixture: &Fixture, reply: Value) {
        let listed = &reply["secrets"][0]["programs"][0];
        assert_eq!(listed["place_id"], fixture.place.place_id, "{reply}");
        assert_eq!(listed["state"], "ok", "the list replies from the cache");
        finish_list_refresh().await;
        let page = rig.admin.secret_page().await;
        let next = rig
            .store
            .secret_desktop_list_with(page.inputs(), || 0)
            .unwrap();
        assert_eq!(next["secrets"][0]["programs"][0]["state"], "missing");
    }

    #[tokio::test]
    async fn desktop_list_refreshes_the_program_state_for_the_next_list() {
        let _serial = LIST_REFRESH_TEST.lock().await;
        let rig = rig_with_machine(175, None, |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        fs::remove_file(&fixture.file).unwrap();
        let PhoneAnswer::Reply(reply) = rig
            .admin
            .serve_trusted_desktop_secrets(secret_phone::LIST_OP, &json!({}))
            .await
        else {
            panic!("expected a desktop list");
        };
        assert_list_saw_cache_and_refreshed(&rig, &fixture, reply).await;
    }

    #[tokio::test]
    async fn phone_list_refreshes_the_program_state_for_the_next_list() {
        let _serial = LIST_REFRESH_TEST.lock().await;
        let rig = rig_with_machine(176, None, |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        register_listing_phone(&rig).await;
        fs::remove_file(&fixture.file).unwrap();
        let reply = phone_list(&rig).await;
        assert_list_saw_cache_and_refreshed(&rig, &fixture, reply).await;
    }

    #[tokio::test]
    async fn terminal_list_refreshes_the_program_state_for_the_next_list() {
        use crate::admin_surface::AdminOutcome;
        use credentials_core::admin_auth::{TranscriptParts, ADMIN_NONCE_LEN};

        let _serial = LIST_REFRESH_TEST.lock().await;
        let seed = 177;
        let rig = rig_with_machine(seed, None, |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        fs::remove_file(&fixture.file).unwrap();
        let body = r#"{"op":"secret.list","v":1}"#;
        rig.admin
            .record_bind(CHANNEL, subc_protocol::Principal::Direct);
        let AdminOutcome::Challenge { nonce_hex, .. } = rig.admin.challenge(CHANNEL) else {
            panic!("expected a terminal challenge");
        };
        assert_eq!(nonce_hex.len(), 2 * ADMIN_NONCE_LEN);
        let nonce =
            std::array::from_fn(|i| u8::from_str_radix(&nonce_hex[2 * i..2 * i + 2], 16).unwrap());
        let key = MasterKey::from_bytes([seed; MASTER_KEY_LEN]);
        let tag = AdminMacKey::derive(&key).sign(&TranscriptParts {
            vault_id: &credentials_core::vault_id_for(rig.db.parent().unwrap()).unwrap(),
            key_id: key.key_id(),
            nonce: &nonce,
            op_body: body.as_bytes(),
        });
        let AdminOutcome::Ok(reply) = rig
            .admin
            .execute(CHANNEL, body.as_bytes(), &hex(&tag))
            .await
        else {
            panic!("expected a terminal list");
        };
        assert_list_saw_cache_and_refreshed(&rig, &fixture, reply).await;
    }

    #[tokio::test]
    async fn confirms_the_file_shown_in_the_phone_list_and_retries_without_asking() {
        let _serial = LIST_REFRESH_TEST.lock().await;
        let rig = rig_with_machine(173, Some(Ok(confirmed())), |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        register_listing_phone(&rig).await;
        let ticket = rig
            .store
            .begin_secret_program_reading(fixture.owner(), &fixture.place.place_id)
            .unwrap();
        let observed = ticket.read(false).await.unwrap();
        rig.store
            .complete_secret_program_reading(ticket, &observed)
            .unwrap();
        let page = phone_list(&rig).await;
        finish_list_refresh().await;
        let listed = &page["secrets"][0]["programs"][0];
        assert_eq!(listed["state"], "changed", "{page}");
        let mut confirm = fixture.remove();
        confirm["file"] = listed["found"]["file"].clone();
        confirm["sha256"] = listed["found"]["sha256"].clone();
        let before = audit_len(&rig.store);
        let reply = call(&rig, SECRET_PROGRAM_CONFIRM, confirm.clone()).await;
        assert_eq!(reply["program"]["state"], "ok", "{reply}");
        assert_eq!(reply["program"]["file"], confirm["file"]);
        assert_eq!(reply["program"]["sha256"], confirm["sha256"]);
        assert_eq!(
            call(&rig, SECRET_PROGRAM_CONFIRM, confirm.clone()).await,
            reply
        );
        confirm["incarnation"] = json!("0".repeat(32));
        assert_eq!(
            code(&call(&rig, SECRET_PROGRAM_CONFIRM, confirm).await),
            "row_changed"
        );
        let confirmations = requests(&rig);
        assert_eq!(confirmations.len(), 1);
        assert_one_phone_request(&confirmations[0], SECRET_PROGRAM_CONFIRM);
        assert_eq!(
            confirmations[0]["summary"],
            format!(
                "Let the changed {} use deploy-key on Work MacBook?",
                fixture.place.path
            )
        );
        assert_audit(&rig, before, "secret_program_confirm");
    }

    #[tokio::test]
    async fn removal_requires_a_yes_and_a_lost_reply_does_not_prompt_or_audit_again() {
        let rig = rig_with_machine(
            174,
            Some(Ok(refused(
                error_codes::OPERATOR_DECLINED,
                json!({"reason":"person"}),
            ))),
            |_, _| None,
            Some(MACHINE),
        );
        let fixture = fixture(&rig).await;
        rig.store.record_secrets_sync(false).unwrap();
        rig.store
            .set_secret_local_programs_audited(
                false,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        let remove = fixture.remove();
        let before = audit_len(&rig.store);
        assert_eq!(
            code(&call(&rig, SECRET_PROGRAM_REMOVE, remove.clone()).await),
            "approval_declined"
        );
        fixture.check_unchanged(&rig);
        assert_eq!(audit_len(&rig.store), before);
        set_reply(&rig, Ok(confirmed()));
        assert_eq!(
            call(&rig, SECRET_PROGRAM_REMOVE, remove.clone()).await,
            json!({"removed":true})
        );
        assert_eq!(
            call(&rig, SECRET_PROGRAM_REMOVE, remove.clone()).await,
            json!({"removed":false})
        );
        let mut stale = remove;
        stale["incarnation"] = json!("0".repeat(32));
        assert_eq!(
            code(&call(&rig, SECRET_PROGRAM_REMOVE, stale).await),
            "row_changed"
        );
        let confirmations = requests(&rig);
        assert_eq!(confirmations.len(), 2);
        for request in confirmations {
            assert_one_phone_request(&request, SECRET_PROGRAM_REMOVE);
            assert_eq!(
                request["summary"],
                format!(
                    "Stop letting {} use deploy-key on Work MacBook?",
                    fixture.place.path
                )
            );
        }
        assert_audit(&rig, before, "secret_program_remove");
    }

    #[tokio::test]
    async fn refuses_when_the_program_changes_again_before_or_during_the_question() {
        let path = Arc::new(Mutex::new(None::<PathBuf>));
        let rig = rig_with_machine(
            175,
            Some(Ok(confirmed())),
            |_, _| {
                let path = Arc::clone(&path);
                Some(Box::new(move || {
                    write_program(path.lock().unwrap().as_deref().unwrap(), b'D')
                }))
            },
            Some(MACHINE),
        );
        let fixture = fixture(&rig).await;
        *path.lock().unwrap() = Some(fixture.file.clone());
        let shown = fixture.confirm(&rig.store).await;
        let before = audit_len(&rig.store);
        write_program(&fixture.file, b'C');
        assert_eq!(
            code(&call(&rig, SECRET_PROGRAM_CONFIRM, shown).await),
            "program_changed"
        );
        assert!(requests(&rig).is_empty());
        let shown_again = fixture.confirm(&rig.store).await;
        assert_eq!(
            code(&call(&rig, SECRET_PROGRAM_CONFIRM, shown_again).await),
            "program_changed"
        );
        assert_eq!(requests(&rig).len(), 1);
        assert_eq!(audit_len(&rig.store), before);
        fixture.check_unchanged(&rig);
    }

    #[tokio::test]
    async fn neither_operation_applies_or_replies_after_the_route_is_rebound() {
        for method in [SECRET_PROGRAM_CONFIRM, SECRET_PROGRAM_REMOVE] {
            let rig = rig_with_machine(
                176,
                Some(Ok(confirmed())),
                |_, epochs| {
                    Some(Box::new(move || {
                        epochs.lock().unwrap().insert(CHANNEL, EPOCH + 1);
                    }))
                },
                Some(MACHINE),
            );
            let fixture = fixture(&rig).await;
            let request = if method == SECRET_PROGRAM_CONFIRM {
                fixture.confirm(&rig.store).await
            } else {
                fixture.remove()
            };
            let before = audit_len(&rig.store);
            assert_eq!(
                call_as(&rig, &phone(), Ok(roster()), method, request).await,
                None
            );
            assert_eq!(requests(&rig).len(), 1);
            assert_eq!(audit_len(&rig.store), before);
            fixture.check_unchanged(&rig);
        }
    }

    #[tokio::test]
    async fn requires_a_paired_production_phone_and_rejects_non_counterpart_fields() {
        let rig = rig_with_machine(177, Some(Ok(confirmed())), |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        let before = audit_len(&rig.store);
        for (method, body) in [
            (SECRET_PROGRAM_REMOVE, fixture.remove()),
            (SECRET_PROGRAM_CONFIRM, fixture.confirm(&rig.store).await),
        ] {
            let mut caller = phone();
            caller.peer_build = None;
            let reply = call_as(&rig, &caller, Ok(roster()), method, body.clone())
                .await
                .unwrap();
            assert_eq!(code(&reply), "phone_not_attested");
            let reply = call_as(
                &rig,
                &phone(),
                Ok(json!({"devices":[]})),
                method,
                body.clone(),
            )
            .await
            .unwrap();
            assert_eq!(code(&reply), "phone_not_registered");
            caller.class = ApproverClass::App;
            let reply = call_as(&rig, &caller, Ok(roster()), method, body.clone())
                .await
                .unwrap();
            assert_eq!(code(&reply), "not_found");
            for (field, extra) in [
                ("v", json!(1)),
                ("op", json!(method)),
                ("items", json!([])),
                ("enrollment_token", json!("not-a-token")),
            ] {
                let mut invalid = body.clone();
                invalid[field] = extra;
                assert_eq!(
                    code(&call(&rig, method, invalid).await),
                    "invalid_params",
                    "{method}: {field}"
                );
            }
        }
        assert_eq!(
            code(&call(&rig, "manage.secret_program_add", fixture.remove()).await),
            "not_found"
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);
        fixture.check_unchanged(&rig);
    }

    #[tokio::test]
    async fn a_vault_served_elsewhere_refuses_phone_removal_like_the_list() {
        let rig = rig_with_machine(178, Some(Ok(confirmed())), |_, _| None, Some(MACHINE));
        let fixture = fixture(&rig).await;
        rig.store
            .set_federation_self_member_audited(
                &this_computer(),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        // Model a local place left in a store whose secret home is now elsewhere. The
        // ordinary home setter intentionally refuses to move a vault with saved keys.
        rusqlite::Connection::open(&rig.db)
            .unwrap()
            .execute(
                "INSERT INTO settings(name,value,updated_at_ms) VALUES('secrets.home_member',?1,0)",
                [HOME],
            )
            .unwrap();
        let before = audit_len(&rig.store);
        let expected = json!({"error":{"code":"secret_home_elsewhere","class":"permanent","remedy_member":HOME}});
        assert_eq!(phone_list(&rig).await, expected);
        assert_eq!(
            call(&rig, SECRET_PROGRAM_REMOVE, fixture.remove()).await,
            expected
        );
        assert!(requests(&rig).is_empty());
        assert_eq!(audit_len(&rig.store), before);
        fixture.check_unchanged(&rig);
    }

    fn assert_audit(rig: &Rig, before: usize, op: &str) {
        let entries = rig.store.read_audit(None).unwrap();
        assert_eq!(entries.len(), before + 1);
        let entry = entries.iter().max_by_key(|entry| entry.seq).unwrap();
        assert_eq!(entry.op, op);
        assert_eq!(entry.actor, format!("operator_device:fed-phone:{PHONE}"));
        assert_eq!(entry.credential_id.as_deref(), Some("secret|deploy-key"));
    }
}

#[tokio::test]
async fn revoke_grant_refuses_anything_but_a_visible_grant_before_any_prompt() {
    let rig = rig(110);
    let _ = key(&rig.store);
    let live = grant(&rig.store);
    for grant_id in [
        format!("cg_{}", "0".repeat(64)),
        "fleet:0123456789abcdef".to_owned(),
        "sg_unknown".to_owned(),
    ] {
        let reply = call(&rig, REVOKE_GRANT, json!({"grant_id":grant_id})).await;
        assert_eq!(code(&reply), "not_found", "{grant_id}");
    }
    assert!(requests(&rig).is_empty());
    let reply = call(&rig, REVOKE_GRANT, json!({"grant_id":live})).await;
    assert_eq!(reply, json!({"outcome":"revoked"}));
    let reply = call(&rig, REVOKE_GRANT, json!({"grant_id":live})).await;
    assert_eq!(code(&reply), "not_found", "already revoked");
    assert_eq!(requests(&rig).len(), 1);
}

#[tokio::test]
async fn revoke_grant_revoked_during_the_prompt_is_not_found() {
    let grant_id = Arc::new(Mutex::new(String::new()));
    let named = Arc::clone(&grant_id);
    let rig = rig_with(111, Some(Ok(confirmed())), move |store, _| {
        Some(Box::new(move || {
            let id = named.lock().unwrap().clone();
            store.secret_permissions_revoke(&id, "fixture", 1).unwrap();
        }) as Hook)
    });
    let _ = key(&rig.store);
    *grant_id.lock().unwrap() = grant(&rig.store);
    let id = grant_id.lock().unwrap().clone();
    let reply = call(&rig, REVOKE_GRANT, json!({"grant_id":id})).await;
    assert_eq!(
        reply,
        json!({"error":{"code":"not_found","class":"permanent"}})
    );
}

/// A row held only on this computer is deleted there, named the way Connected
/// Devices names it, or by the fallback when it has no name.
#[tokio::test]
async fn removing_a_this_computer_only_row_names_only_this_computer() {
    let rig = rig(112);
    let (body, _) = prepare(&rig.store, REMOVE);
    let declined = Ok(refused(
        error_codes::OPERATOR_DECLINED,
        json!({"reason":"person"}),
    ));
    set_reply(&rig, declined);
    let unnamed = ComputerNames::default();
    call_named(
        &rig,
        (&phone(), Ok(roster())),
        unnamed,
        REMOVE,
        body.clone(),
    )
    .await;
    set_reply(&rig, Ok(confirmed()));
    call(&rig, REMOVE, body).await;
    let summaries: Vec<String> = requests(&rig)
        .iter()
        .map(|request| request["summary"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        summaries,
        [
            format!("Delete {ROW} on the computer it was sent to. This can't be undone."),
            format!("Delete {ROW} on {THIS_NAME}. This can't be undone."),
        ]
    );
}

/// Each row operation on a key held only here names this computer, by name and
/// without one, and never says "only".
#[tokio::test]
async fn row_summaries_name_the_row_and_this_computer() {
    let cases = [
        (LOGOUT, format!("Sign out of {ROW} on {THIS_NAME}.")),
        (REACTIVATE, format!("Turn on {ROW} again on {THIS_NAME}.")),
        (
            CLEAR_CONDITION,
            format!("Clear the problem reported for {ROW} on {THIS_NAME}."),
        ),
    ];
    for (index, (method, expected)) in cases.into_iter().enumerate() {
        let rig = rig(114 + index as u8);
        let (body, _) = prepare(&rig.store, method);
        call(&rig, method, body.clone()).await;
        let unnamed = ComputerNames::default();
        let (phone, roster) = (phone(), Ok(roster()));
        call_named(&rig, (&phone, roster), unnamed, method, body).await;
        let sent = requests(&rig);
        assert_eq!(sent[0]["summary"], expected, "{method}");
        let fallback = expected.replace(THIS_NAME, "the computer it was sent to");
        assert_eq!(sent[1]["summary"], fallback, "{method}");
    }
}

/// A charge-basis change says the cost setting in words, with its allowance.
#[test]
fn a_charge_basis_summary_says_the_cost_setting_in_words() {
    let summary = |setting: Value| {
        let mut op = json!({"op":"admin.set_charge_basis","v":3,"credential_id":ID});
        op.as_object_mut()
            .unwrap()
            .extend(setting.as_object().unwrap().clone());
        let op: AdminOpBody = serde_json::from_value(op).unwrap();
        row_summary(&op, ROW, None, &Reach::Here(Some(THIS_NAME.into())))
    };
    assert_eq!(
        summary(json!({"charge_basis":"subscription_included"})),
        format!("Count {ROW} as covered by your plan on {THIS_NAME}.")
    );
    assert_eq!(
        summary(json!({
            "charge_basis":"metered_api", "allowance":{"amount":"10","unit":"usd"},
        })),
        format!("Count {ROW} as paid per use with 10 usd free each month on {THIS_NAME}.")
    );
}

/// Signing out a login that paired computers hold as copies reaches every copy.
#[tokio::test]
async fn signing_out_a_shared_login_applies_on_all_your_computers() {
    const LOGIN: &str = "oauth:anthropic:manage-login";
    let rig = rig_with(
        119,
        Some(Ok(refused(
            error_codes::OPERATOR_DECLINED,
            json!({"reason":"person"}),
        ))),
        |_, _| None,
    );
    let oauth = credentials_core::OAuthCredential {
        access_token: "inert-access".to_string().into(),
        refresh_token: "inert-refresh".to_string().into(),
        expires_at_ms: Some(4_102_444_800_000),
        token_url: String::new(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let record = VaultRecord::new_oauth("login", "anthropic", oauth, b"inert-access".to_vec());
    rig.store.create(LOGIN, &record).unwrap();
    assert!(rig.store.credential_is_shared_login(LOGIN).unwrap());
    assert!(!rig.store.credential_is_shared_login(ID).unwrap());
    let incarnation = rig.store.credential_incarnation(LOGIN).unwrap();
    call(&rig, LOGOUT, json!({"id":LOGIN,"incarnation":incarnation})).await;
    let summary = requests(&rig)[0]["summary"].as_str().unwrap().to_owned();
    assert!(
        summary.starts_with("Sign out of ") && summary.ends_with(" on all your computers."),
        "{summary}"
    );
    assert!(!summary.contains(LOGIN), "{summary}");
}

/// Where each row change applies: through sync, through a login's copies, or on
/// this computer only.
#[test]
fn each_row_operation_reaches_what_its_mechanism_reaches() {
    for method in [LOGOUT, REACTIVATE, CLEAR_CONDITION] {
        assert_eq!(reach(method, false, true), Some(Reach::Copies), "{method}");
        assert_eq!(reach(method, true, false), None, "{method}");
        assert_eq!(reach(method, false, false), None, "{method}");
    }
    assert_eq!(reach(REMOVE, true, false), Some(Reach::Sync));
    assert_eq!(reach(REMOVE, false, true), Some(Reach::Copies));
    assert_eq!(reach(REMOVE, false, false), None);
    for method in [SET_PLAN, SET_CHARGE_BASIS] {
        assert_eq!(reach(method, true, false), Some(Reach::Sync), "{method}");
        assert_eq!(reach(method, false, true), None, "{method}");
    }
    let plan = |tier: Option<&str>| AdminOpBody::SetPlan {
        v: 2,
        credential_id: ID.into(),
        plan_tier: tier.map(str::to_owned),
        since_ms: None,
        items: None,
    };
    let words = RowWords {
        name: "OpenAI".into(),
        label: None,
        plan_name: Some("Pro"),
    };
    assert_eq!(
        row_summary(&plan(Some("pro_200")), "OpenAI", Some(&words), &Reach::Sync),
        "Set the plan for OpenAI to Pro on all your computers."
    );
    assert_eq!(
        row_summary(&plan(Some("pro_200")), "OpenAI", None, &Reach::Here(None)),
        "Set the plan for OpenAI to pro_200 on the computer it was sent to."
    );
    assert_eq!(
        row_summary(
            &plan(None),
            "OpenAI",
            None,
            &Reach::Here(Some("Den".into()))
        ),
        "Clear the plan for OpenAI on Den."
    );
}

/// A removed permission is named by its holder's label, as the permission list shows
/// it: an enrolled consumer's display name, else a module's display name from the
/// daemon's catalog. Without either it names the principal id and what it covers.
#[tokio::test]
async fn a_revoke_grant_summary_names_the_permission_by_its_label() {
    let declined = refused(error_codes::OPERATOR_DECLINED, json!({"reason":"person"}));
    let rig = rig_with(120, Some(Ok(declined)), |_, _| None);
    let _ = key(&rig.store);
    let body = json!({"grant_id":grant(&rig.store)});
    call(&rig, REVOKE_GRANT, body.clone()).await;
    let catalog = decode_module_names(&json!({"modules":[
        {"module_id":"plexus","display_name":"Plexus","ready":true},
        {"module_id":"engram"},
    ]}));
    let names = (decode_computer_names(&computers()), catalog);
    call_with(&rig, (&phone(), Ok(roster())), names, REVOKE_GRANT, body).await;
    let summaries: Vec<Value> = requests(&rig)
        .iter()
        .map(|request| request["summary"].clone())
        .collect();
    assert_eq!(
        summaries,
        [
            json!(format!(
                "Revoke a permission on {THIS_NAME}: plexus access to {ROW}."
            )),
            json!(format!("Revoke a permission on {THIS_NAME}: Plexus.")),
        ]
    );

    let grant = |kind: &str, selector_kind, selector: &str, operation| ReadGrant {
        principal_kind: kind.into(),
        principal_id: "openai-auth-pi".into(),
        selector_kind,
        selector: selector.into(),
        operation,
        created_at_ms: 0,
    };
    let category = grant(
        "enrolled",
        SelectorKind::Category,
        "llm-provider",
        GrantOperation::List,
    );
    assert_eq!(
        grant_summary(&category, Some("ChatGPT for Pi"), None, None),
        "Revoke a permission on the computer it was sent to: ChatGPT for Pi."
    );
    assert_eq!(
        grant_summary(&category, None, None, Some("Den")),
        "Revoke a permission on Den: openai-auth-pi access to every key in llm-provider."
    );
    let audience = grant(
        "enrolled",
        SelectorKind::Audience,
        "engram",
        GrantOperation::AccountToken,
    );
    assert_eq!(
        grant_summary(&audience, None, None, Some("Den")),
        "Revoke a permission on Den: openai-auth-pi access to engram."
    );
    let exact = grant("reserved", SelectorKind::Exact, ID, GrantOperation::Seal);
    assert_eq!(
        grant_summary(&exact, None, None, Some("Den")),
        format!("Revoke a permission on Den: openai-auth-pi access to {ID}.")
    );
    let account = grant(
        "reserved",
        SelectorKind::Exact,
        "cortexkit-account",
        GrantOperation::AccountIdentity,
    );
    assert_eq!(
        grant_summary(&account, None, None, Some("Den")),
        "Revoke a permission on Den: openai-auth-pi access to this computer's CortexKit \
         account."
    );
}

/// The phone's listing labels each permission the way its removal's confirmation
/// names the holder: an enrolled consumer's display name, else the module's catalog
/// name, else the principal id. The labels follow the order of `permissions`.
#[tokio::test]
async fn listed_permission_labels_name_the_holder_like_the_confirmation() {
    use credentials_core::admin_approval::ApprovalContext;
    use credentials_core::admin_ops::{apply, ADMIN_OP_SCHEMA_V2};
    let rig = rig(121);
    let _ = key(&rig.store);
    let module = grant(&rig.store);
    let name = "openai-auth-pi";
    let request = rig.store.propose_enrollment(name, &"a".repeat(64)).unwrap();
    rig.store
        .approve_enrollment(&request.request_id, name, "operator")
        .unwrap();
    rig.store
        .create_read_grant_audited(
            "enrolled",
            name,
            SelectorKind::Exact,
            ID,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let label = AdminOpBody::EnrollLabel {
        v: ADMIN_OP_SCHEMA_V2,
        name: name.into(),
        display_name: Some("My ChatGPT".into()),
    };
    apply(&rig.store, label, "operator", ApprovalContext::Exempt).unwrap();
    let labelled = |modules: &ModuleNames| {
        let (mut reply, _, holders) = crate::connectors::list_with_holders(&rig.store, 0).unwrap();
        crate::connectors::attach_permission_labels(&mut reply, &holders, modules);
        let row = reply["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == ID)
            .unwrap()
            .clone();
        let ids = row["permissions"].as_array().unwrap().clone();
        assert_eq!(ids.len(), 2, "{row}");
        let labels = &row["permission_labels"];
        for (index, id) in ids.iter().enumerate() {
            assert_eq!(labels[index]["id"], *id, "{row}");
        }
        let label = |id: &str| {
            let entry = labels.as_array().unwrap().iter().find(|e| e["id"] == id);
            entry.unwrap()["label"].clone()
        };
        let enrolled = ids.iter().find(|id| **id != module).unwrap();
        (label(&module), label(enrolled.as_str().unwrap()))
    };
    let catalog = decode_module_names(&json!({"modules":[
        {"module_id":"plexus","display_name":"Plexus"},
    ]}));
    assert_eq!(labelled(&catalog), (json!("Plexus"), json!("My ChatGPT")));
    assert_eq!(
        labelled(&ModuleNames::default()),
        (json!("plexus"), json!("My ChatGPT"))
    );
}

/// The daemon's catalog is read tolerantly: an entry without a module id or a usable
/// display name names nothing, a name is cleaned, and a refusal names nothing.
#[test]
fn module_names_decode_tolerantly() {
    let names = decode_module_names(&json!({"modules":[
        {"module_id":"plexus","display_name":"Plexus\nRouter"},
        {"module_id":"engram","display_name":"\u{202e}"},
        {"module_id":"aft","display_name":7},
        {"display_name":"Orphan"},
        "not an object",
    ]}));
    assert_eq!(names.name("plexus"), Some("Plexus Router"));
    for module in ["engram", "aft", "Orphan"] {
        assert_eq!(names.name(module), None, "{module}");
    }
    let refused = json!({"error":{"code":"not_authorized","class":"permanent"}});
    assert_eq!(decode_module_names(&refused), ModuleNames::default());
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[test]
fn computers_read_v1_5_files_match_published_sha256sums() {
    assert_eq!(
        sha256_hex(COMPUTERS_READ_SUMS),
        "d62ee147672a9f16d4302e8adf3f0ecc496a3a1be0569db921adb078f4ee5b2e"
    );
    let sums = std::str::from_utf8(COMPUTERS_READ_SUMS).expect("SHA256SUMS is UTF-8");
    let listed: BTreeMap<&str, &str> = sums
        .lines()
        .map(|line| {
            let (digest, file) = line.split_once("  ").expect("checksum row has two spaces");
            (file, digest)
        })
        .collect();
    assert_eq!(
        listed.keys().copied().collect::<Vec<_>>(),
        ["README.md", "cases.json"]
    );
    for (file, bytes) in [
        ("README.md", COMPUTERS_READ_README),
        ("cases.json", COMPUTERS_READ_CASES),
    ] {
        let actual = sha256_hex(bytes);
        assert_eq!(listed.get(file).copied(), Some(actual.as_str()), "{file}");
    }
}

fn expected_computer_names(own: Option<&str>, named: &[(&str, &str)]) -> ComputerNames {
    ComputerNames {
        own: own.map(str::to_owned),
        by_member: named
            .iter()
            .map(|(fingerprint, name)| {
                (
                    format!("{MEMBER_ID_PREFIX}{fingerprint}"),
                    (*name).to_owned(),
                )
            })
            .collect(),
    }
}

#[test]
fn recorded_computer_replies_decode_to_exact_names() {
    let populated = expected_computer_names(
        Some("Home Desk"),
        &[
            ("8faeadd8c23bc1ef227b41daafb525ba", "Home Desk"),
            ("75877bb41d393b5fb8455ce60ecd8dda", "Work Desk"),
        ],
    );
    for name in ["all", "cerebellum", "claustrum", "filtered"] {
        assert_eq!(
            decode_computer_names(&recorded_computer_reply(name)),
            populated,
            "{name}"
        );
    }
    assert_eq!(
        decode_computer_names(&recorded_computer_reply("empty_filter")),
        expected_computer_names(
            Some("Home Desk"),
            &[("8faeadd8c23bc1ef227b41daafb525ba", "Home Desk")],
        )
    );
}

#[test]
fn recorded_computer_refusal_yields_no_names() {
    let reply = recorded_computer_reply("refused");
    assert_eq!(reply["code"], "fed_not_authorized");
    assert_eq!(decode_computer_names(&reply), ComputerNames::default());
}

/// Connected Devices' reply is read tolerantly: entries without a usable name or
/// fingerprint name nothing, a name is cleaned of characters a summary can't hold,
/// and a refusal names nothing at all.
#[test]
fn computer_names_decode_tolerantly() {
    let names = decode_computer_names(&json!({
        "self":{"machine_id":"m0","fingerprint":"0".repeat(32),"name":"Work MacBook"},
        "computers":[
            {"machine_id":"m1","fingerprint":"1".repeat(32),"name":"Home iMac"},
            {"machine_id":"m2","fingerprint":"2".repeat(32)},
            {"machine_id":"m3","fingerprint":"3".repeat(32),"name":7},
            {"machine_id":"m4","fingerprint":"4".repeat(32),"name":"Den\u{202e}"},
            {"machine_id":"m5","fingerprint":"NOT-HEX","name":"Loft"},
            {"machine_id":"m6","name":"Attic"},
            "not an object",
        ],
        "extra":true,
    }));
    let member = |digit: &str| format!("{MEMBER_ID_PREFIX}{}", digit.repeat(32));
    assert_eq!(names.name(&member("0")), Some("Work MacBook"));
    assert_eq!(names.name(&member("1")), Some("Home iMac"));
    // A character the daemon refuses is cleaned out of a name, not a reason to drop it.
    assert_eq!(names.name(&member("4")), Some("Den"));
    for digit in ["2", "3", "5"] {
        assert_eq!(names.name(&member(digit)), None, "{digit}");
    }
    assert_eq!(names.this_computer(&Roster(None)), Some("Work MacBook"));
    assert_eq!(
        names.this_computer(&Roster(Some(roster()))),
        Some("Work MacBook"),
        "the roster's member id is not in the reply, so the self entry names it"
    );
    let named = decode_computer_names(&computers());
    assert_eq!(
        named.this_computer(&Roster(Some(roster()))),
        Some(THIS_NAME)
    );
    let refused = json!({"error":{"code":"fed_not_ready","class":"transient"}});
    assert_eq!(decode_computer_names(&refused), ComputerNames::default());
    assert_eq!(decode_computer_names(&json!([])), ComputerNames::default());
}

/// A version is named by its UTC date only: the vault doesn't know the person's time
/// zone, so it shows no time of day.
#[test]
fn dates_read_as_day_month_year_from_the_utc_date() {
    // 22:13 UTC on 18 Dec 2026, and two hours later, past midnight UTC.
    assert_eq!(shown_date(1_797_631_980_000), "18 Dec 2026");
    assert_eq!(shown_date(1_797_631_980_000 + 2 * 3_600_000), "19 Dec 2026");
}

fn versions(count: usize) -> Vec<Version> {
    (0..count)
        .map(|index| Version {
            computer: format!("Computer {index}"),
            saved_at_ms: 1_700_000_000_000 + index as i64,
            kept: index == 0,
        })
        .collect()
}

#[test]
fn a_sync_resolve_summary_names_the_kept_copy_and_counts_the_others() {
    let mut two = versions(2);
    two[1].computer = ANOTHER_COMPUTER.into();
    assert_eq!(
        resolve_summary("OpenAI (work)", &two),
        "Keep the copy of OpenAI (work) saved on Computer 0 on 14 Nov 2023 and replace the \
         copy saved on another computer."
    );
    assert_eq!(
        resolve_summary("OpenAI (work)", &versions(3)),
        "Keep the copy of OpenAI (work) saved on Computer 0 on 14 Nov 2023 and replace 2 \
         other copies."
    );
}

/// At the 256-candidate maximum the summary is still one sentence: it counts the
/// replaced copies and lists none of them.
#[test]
fn a_full_sync_resolve_summary_counts_the_replaced_copies() {
    let summary = resolve_summary("credential:apikey:many", &versions(256));
    assert_eq!(
        summary,
        "Keep the copy of credential:apikey:many saved on Computer 0 on 14 Nov 2023 and \
         replace 255 other copies."
    );
}

fn clear_plan() -> AdminOpBody {
    AdminOpBody::SetPlan {
        v: 2,
        credential_id: ID.into(),
        plan_tier: None,
        since_ms: None,
        items: None,
    }
}

fn logout() -> AdminOpBody {
    AdminOpBody::Logout {
        v: 1,
        id: ID.into(),
    }
}

/// A summary of exactly `MAX_MANAGE_SUMMARY_CHARS` characters is kept whole; one more
/// character cuts the row. Characters are counted, not bytes: each "é" is two bytes.
#[test]
fn manage_summary_keeps_200_chars_and_shortens_201() {
    // "Clear the plan for " and " on all your computers." are 42 characters.
    let exact = "é".repeat(MAX_MANAGE_SUMMARY_CHARS - 42);
    let whole = row_summary(&clear_plan(), &exact, None, &Reach::Sync);
    assert_eq!(
        whole,
        format!("Clear the plan for {exact} on all your computers.")
    );
    assert_eq!(whole.chars().count(), 200);
    assert!(daemon_accepts(&whole));
    let over = row_summary(&clear_plan(), &format!("{exact}é"), None, &Reach::Sync);
    assert_eq!(
        over,
        format!(
            "Clear the plan for {}… on all your computers.",
            "é".repeat(47)
        )
    );
    assert!(daemon_accepts(&over));
}

/// Every operation's summary passes the daemon's rule with each name at its
/// longest: an 80-character row name with a 64-byte label, a 40-character computer
/// name, a holder longer than the whole summary, a long audience, the longest plan
/// tier and allowance, and a 256-candidate same-name choice. Names use characters
/// wider than one byte where their grammar allows it.
#[test]
fn every_summary_from_the_longest_names_passes_the_daemons_rule() {
    let label = "l".repeat(64);
    let words = RowWords {
        name: "名".repeat(80),
        label: Some(label.clone()),
        plan_name: None,
    };
    let id = format!("apikey:openai:{label}");
    let row = row_text(Some(&words), &id);
    assert_eq!(row.chars().count(), 80 + 64 + 3);
    let computer = "電".repeat(40);
    let tier = format!("t{}", "0".repeat(31));
    let row_ops = [
        logout(),
        AdminOpBody::Reactivate {
            v: 1,
            id: id.clone(),
        },
        AdminOpBody::ClearCondition {
            v: 1,
            credential_id: id.clone(),
        },
        AdminOpBody::Remove {
            v: 1,
            id: id.clone(),
            items: None,
        },
        AdminOpBody::SetPlan {
            v: 2,
            credential_id: id.clone(),
            plan_tier: Some(tier),
            since_ms: None,
            items: None,
        },
        clear_plan(),
        AdminOpBody::SetChargeBasis {
            v: 3,
            credential_id: id.clone(),
            incarnation: None,
            charge_basis: Some(ChargeBasis::MeteredApi),
            allowance: Some(json!({"amount":"12345678901234567.99","unit":"u".repeat(32)})),
            items: None,
        },
        AdminOpBody::SetChargeBasis {
            v: 3,
            credential_id: id.clone(),
            incarnation: None,
            charge_basis: None,
            allowance: None,
            items: None,
        },
    ];
    let reaches = [
        Reach::Sync,
        Reach::Copies,
        Reach::Here(Some(computer.clone())),
        Reach::Here(None),
    ];
    let mut summaries = Vec::new();
    for op in &row_ops {
        for reach in &reaches {
            summaries.push(row_summary(op, &row, Some(&words), reach));
        }
    }
    let operations = [
        GrantOperation::Read,
        GrantOperation::List,
        GrantOperation::Sign,
        GrantOperation::Open,
        GrantOperation::Seal,
        GrantOperation::Deposit,
        GrantOperation::AccountToken,
        GrantOperation::PolicyToken,
        GrantOperation::InstallationToken,
        GrantOperation::AccountIdentity,
    ];
    let audience = "a".repeat(300);
    let selectors = [
        (SelectorKind::Exact, id.as_str()),
        (SelectorKind::Category, "llm-provider-with-a-long-name-xy"),
        (SelectorKind::Audience, audience.as_str()),
    ];
    // A reserved module id has no length bound; a display name holds up to 40
    // characters, and a catalog name is not bounded here.
    let holder = "m".repeat(300);
    for operation in operations {
        for (selector_kind, selector) in selectors {
            let grant = ReadGrant {
                principal_kind: "reserved".into(),
                principal_id: holder.clone(),
                selector_kind,
                selector: selector.into(),
                operation,
                created_at_ms: 0,
            };
            for label in [None, Some("名".repeat(300))] {
                summaries.push(grant_summary(
                    &grant,
                    label.as_deref(),
                    Some(&words),
                    Some(&computer),
                ));
            }
        }
    }
    for count in [2, 256] {
        let named: Vec<Version> = versions(count)
            .into_iter()
            .map(|version| Version {
                computer: computer.clone(),
                ..version
            })
            .collect();
        summaries.push(resolve_summary(&row, &named));
    }
    for reach in [
        KeepHereReach::NothingSynced,
        KeepHereReach::DeletesCopies,
        KeepHereReach::OthersKeepTheirs,
    ] {
        for computer in [None, Some(computer.as_str())] {
            summaries.push(keep_summary(&row, computer, reach));
        }
    }
    summaries.push(share_summary(&"名".repeat(300)));
    for summary in &summaries {
        assert!(daemon_accepts(summary), "{summary}");
    }
}

/// A newline, a tab or a right-to-left override inside a row name, label, computer
/// name or holder name becomes a space, and each run of spaces becomes one.
#[test]
fn names_are_cleaned_of_characters_the_daemon_refuses() {
    let words = RowWords {
        name: "Open\nAI".into(),
        label: Some("work\t \u{202e}team".into()),
        plan_name: None,
    };
    let row = row_text(Some(&words), "apikey:openai:x");
    assert_eq!(row, "Open AI (work team)");
    let names = decode_computer_names(&json!({
        "self":{"machine_id":"m","fingerprint":"0".repeat(32),"name":"\tWork\nMac\u{202e}Book "},
    }));
    let computer = names.this_computer(&Roster(None)).map(str::to_owned);
    assert_eq!(computer.as_deref(), Some("Work Mac Book"));
    let summary = row_summary(&logout(), &row, Some(&words), &Reach::Here(computer));
    assert_eq!(summary, "Sign out of Open AI (work team) on Work Mac Book.");
    assert!(daemon_accepts(&summary));
    let grant = ReadGrant {
        principal_kind: "enrolled".into(),
        principal_id: "anthropic-auth-pi".into(),
        selector_kind: SelectorKind::Exact,
        selector: ID.into(),
        operation: GrantOperation::Read,
        created_at_ms: 0,
    };
    let summary = grant_summary(&grant, Some("My\nClaude\t\u{202e}"), None, Some("Den"));
    assert_eq!(summary, "Revoke a permission on Den: My Claude.");
    // A name with nothing printable left falls back as if it had none.
    let summary = grant_summary(&grant, Some("\u{202e}\n"), None, Some("Den"));
    assert_eq!(
        summary,
        format!("Revoke a permission on Den: anthropic-auth-pi access to {ID}.")
    );
}

/// Shortening cuts the row to 48 characters and each computer to 32 first, the holder
/// to 32 only if that is not enough, and the row further only as the last resort.
/// Each cut name ends in "…"; the words around the names are never cut.
#[test]
fn shortening_cuts_names_in_order_and_keeps_the_fixed_words() {
    let (r, c, h) = ("R".repeat(150), "C".repeat(40), "H".repeat(60));
    let summary = row_summary(&logout(), &r, None, &Reach::Here(Some(c.clone())));
    assert_eq!(
        summary,
        format!("Sign out of {}… on {}….", "R".repeat(47), "C".repeat(31))
    );
    let grant = ReadGrant {
        principal_kind: "reserved".into(),
        principal_id: h.clone(),
        selector_kind: SelectorKind::Exact,
        selector: r.clone(),
        operation: GrantOperation::Read,
        created_at_ms: 0,
    };
    // The row and computer cuts are enough, so the holder stays whole.
    assert_eq!(
        grant_summary(&grant, None, None, Some(&c)),
        format!(
            "Revoke a permission on {}…: {h} access to {}….",
            "C".repeat(31),
            "R".repeat(47)
        )
    );
    // With no row to cut, the holder is cut next.
    let long_holder = "H".repeat(170);
    assert_eq!(
        grant_summary(&grant, Some(&long_holder), None, Some(&c)),
        format!(
            "Revoke a permission on {}…: {}….",
            "C".repeat(31),
            "H".repeat(31)
        )
    );
    // Past every fixed cut, the row is cut as far as it takes and the words stay.
    let words = "w".repeat(180);
    let fitted = Sentence::default()
        .words(&words)
        .name(Fill::Row, &"r".repeat(60))
        .words(".")
        .fit();
    assert_eq!(fitted, format!("{words}{}….", "r".repeat(18)));
    assert_eq!(fitted.chars().count(), 200);
}

/// A company gateway row is named the way Sign-ins & keys titles it: by the
/// `gateway.name` that `connectors.list` shows, never by its credential id.
#[tokio::test]
async fn a_gateway_row_is_named_by_its_gateway_name() {
    const GATEWAY: &str = "apikey:openai-gw-acme:team";
    let rig = rig(121);
    let record = VaultRecord::new_static(CredentialKind::ApiKey, "test", b"inert".to_vec(), None);
    rig.store
        .gateway_create_audited(
            GATEWAY,
            &record,
            &credentials_core::GatewaySettings {
                base_url: "https://gateway.example.com/v1".into(),
                auth: credentials_core::GatewayAuth {
                    header: "authorization".into(),
                    scheme: "bearer".into(),
                },
                headers: vec![],
            },
            &["openai-gw-acme".into()],
            AuditCtx::admin(AuditOp::Put),
            credentials_core::admin_approval::ApprovalGuard::EXEMPT,
        )
        .unwrap();
    let (list, _) = crate::connectors::list(&rig.store, 0).unwrap();
    let listed = list["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == GATEWAY)
        .unwrap();
    assert_eq!(listed["gateway"]["name"], "acme");
    let incarnation = rig.store.credential_incarnation(GATEWAY).unwrap();
    call(
        &rig,
        LOGOUT,
        json!({"id":GATEWAY,"incarnation":incarnation}),
    )
    .await;
    assert_eq!(
        requests(&rig)[0]["summary"],
        format!("Sign out of acme (team) on {THIS_NAME}.")
    );
}

/// A phone sends the versions in its row's order, which is by age and not by id.
#[tokio::test]
async fn a_choice_counts_in_whatever_order_the_versions_are_sent() {
    let rig = rig(114);
    let (mut body, success) = prepare(&rig.store, SYNC_RESOLVE);
    let twice = json!([
        body["candidates"][0],
        body["candidates"][1],
        body["candidates"][0]
    ]);
    let mut repeated = body.clone();
    repeated["candidates"] = twice;
    let refused = call(&rig, SYNC_RESOLVE, repeated).await;
    assert_eq!(code(&refused), "invalid_params");

    body["candidates"].as_array_mut().unwrap().reverse();
    let reply = call(&rig, SYNC_RESOLVE, body).await;
    assert_eq!(reply, success.unwrap());
}

/// The same for a change of a key of which two computers hold a version.
#[tokio::test]
async fn a_removal_counts_in_whatever_order_the_versions_are_sent() {
    use sync_fixture::{apply_copy, KEY_ID};
    let rig = rig(115);
    apply_copy(&rig.store, 0);
    apply_copy(&rig.store, 1);
    let Ok(ManageTarget::Local { incarnation }) = rig.store.manage_target(KEY_ID) else {
        panic!("the synced key is held here");
    };
    let mut items = rig
        .store
        .sync_items_for("credential", KEY_ID)
        .unwrap()
        .unwrap();
    assert!(items.len() > 1);
    items.reverse();
    let body = json!({"id":KEY_ID,"incarnation":incarnation,"items":items});
    let reply = call(&rig, REMOVE, body).await;
    assert_ne!(code(&reply), "invalid_params", "{reply}");
}

/// No value, payload or digest of a stored key reaches a reply, refusal or summary.
#[tokio::test]
async fn no_secret_bytes_reach_a_reply_a_refusal_or_a_summary() {
    use sync_fixture::{apply_copy, assert_no_material, KEY_ID};
    let rig = rig(113);
    let (resolve, _) = prepare(&rig.store, SYNC_RESOLVE);
    apply_copy(&rig.store, 2);
    let mut seen = vec![call(&rig, SYNC_RESOLVE, resolve.clone()).await];
    let resolve_after = {
        let conflict = rig.store.sync_conflict_for("credential", KEY_ID).unwrap();
        let candidates: Vec<Value> = conflict
            .map(|c| c.candidates)
            .unwrap_or_default()
            .iter()
            .map(|c| json!({"item_id":c.item_id,"version":c.version}))
            .collect();
        json!({"id":resolve["id"],"keep":candidates.first().map(|c| c["item_id"].clone()),"candidates":candidates})
    };
    seen.push(call(&rig, SYNC_RESOLVE, resolve_after).await);
    let Ok(ManageTarget::Local { incarnation }) = rig.store.manage_target(KEY_ID) else {
        panic!("the synced key is held here");
    };
    let items = rig.store.sync_items_for("credential", KEY_ID).unwrap();
    for (op, body) in [
        (
            SET_PLAN,
            json!({"credential_id":KEY_ID,"plan_tier":"pro","incarnation":incarnation,"items":items}),
        ),
        (LOGOUT, json!({"id":KEY_ID,"incarnation":"0".repeat(32)})),
        (
            REMOVE,
            json!({"id":KEY_ID,"incarnation":incarnation,"items":items}),
        ),
    ] {
        seen.push(call(&rig, op, body).await);
    }
    let local = key(&rig.store);
    seen.push(call(&rig, REMOVE, json!({"id":ID,"incarnation":local})).await);
    let summaries: Vec<String> = requests(&rig)
        .iter()
        .map(|request| request["summary"].as_str().unwrap().to_owned())
        .collect();
    assert!(!summaries.is_empty());
    for text in seen
        .iter()
        .map(Value::to_string)
        .chain(summaries.iter().cloned())
    {
        assert_no_material(&text);
        assert!(
            !text.contains(std::str::from_utf8(KEY_CANARY).unwrap()),
            "{text}"
        );
    }
}
