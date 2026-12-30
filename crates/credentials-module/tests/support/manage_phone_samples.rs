//! Producer for the `manage-phone-v1` sample set: for each of [`SET_OPS`], the
//! request, its success reply, each refusal the phone can get and the confirmation the
//! phone is asked, all recorded from the real handler. The README beside the samples
//! says who reads them and how to regenerate them.

use std::path::Path;

use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use tokio::sync::mpsc;

use super::sync_fixture::{apply_copy, apply_copy_generation, assert_no_material, KEY_ID};
use super::*;

#[path = "manage_desktop_samples.rs"]
mod desktop;
#[path = "manage_resolve_after_samples.rs"]
mod resolve_after;
#[path = "this_computer_only_phone.rs"]
mod this_computer_only;

const SET: &str = "manage-phone-v1";
/// Recorded in place of every real row incarnation, which a fresh vault draws at random.
const INCARNATION: &str = "<incarnation>";
/// An incarnation no row in the fixture has.
const STALE: &str = "00000000000000000000000000000000";
const ABSENT: &str = "apikey:manage-absent";
/// Recorded in place of the `connectors.list` version, a digest over rows that hold
/// real incarnations.
const VERSION: &str = "<version>";
/// Recorded in place of each sync item id the vault draws at random for its own rows.
const ITEM_ID: &str = "<item_id>";
const LIST: &str = "connectors.list";
/// The operations this published set records. The two this-computer-only operations have
/// their own set, `manage-this-computer-only-v1`.
const SET_OPS: std::ops::Range<usize> = 0..8;
const ROW_OPS: [&str; 6] = [
    LOGOUT,
    REMOVE,
    REACTIVATE,
    SET_PLAN,
    SET_CHARGE_BASIS,
    CLEAR_CONDITION,
];

/// Cases recorded so far, by operation or in order, and the random values that
/// will be replaced by placeholders.
#[derive(Default)]
struct Recorder {
    ops: Map<String, Value>,
    /// Cases of a set that are ordered steps rather than per-operation results.
    cases: Vec<Value>,
    incarnations: Vec<String>,
    /// The sync item ids this vault minted for its own rows, recorded as [`ITEM_ID`].
    item_ids: Vec<String>,
}

impl Recorder {
    /// Append one ordered case under `name`.
    fn case(&mut self, name: &str, mut case: Value) {
        assert!(
            self.cases.iter().all(|recorded| recorded["name"] != name),
            "{name} recorded twice"
        );
        case["name"] = json!(name);
        self.cases.push(case);
    }

    /// File `case` under `op`'s `success` or `refusals` map as `name`.
    fn put(&mut self, op: &str, section: &str, name: &str, case: Value) {
        let entry = self
            .ops
            .entry(op)
            .or_insert_with(|| json!({"success":{}, "refusals":{}}));
        let previous = entry[section]
            .as_object_mut()
            .unwrap()
            .insert(name.into(), case);
        assert!(previous.is_none(), "{op} {section} {name} recorded twice");
    }

    fn success(&mut self, op: &str, name: &str, case: Value) {
        assert!(
            case["reply"]["body"]["result"].get("error").is_none(),
            "{op} {name}: {case}"
        );
        self.put(op, "success", name, case);
    }

    /// File a refusal after checking its code, so the samples can't record a different
    /// refusal from the one their name promises.
    fn refusal(&mut self, op: &str, name: &str, code: &str, case: Value) {
        assert_eq!(
            case["reply"]["body"]["result"]["error"]["code"], code,
            "{op} {name}: {case}"
        );
        self.put(op, "refusals", name, case);
    }

    fn remember(&mut self, incarnation: &str) -> String {
        self.incarnations.push(incarnation.to_owned());
        incarnation.to_owned()
    }
}

/// Send one request as `caller` and record it with the reply and, when the phone was
/// asked, the one `operator.confirm` request the vault sent.
async fn exchange(
    rig: &Rig,
    (caller, roster): (&PhoneCaller, RosterReply),
    given: &str,
    method: &str,
    params: Value,
) -> Value {
    let sent = requests(rig).len();
    let reply = call_as(rig, caller, roster, method, params.clone())
        .await
        .expect("the phone route stays live");
    let asked = requests(rig).split_off(sent);
    // The route dispatcher sends the handler's answer as a Response result.
    let mut case = json!({
        "given": given,
        "request": {"method":method, "params":params},
        "reply": {"frame":"Response", "body":crate::wrap_result(reply)},
    });
    match asked.as_slice() {
        [] => {}
        [request] => case["confirm"] = request.clone(),
        more => panic!("{method}: {} confirmations for one request", more.len()),
    }
    case
}

/// A request from the paired production phone.
async fn from_phone(rig: &Rig, given: &str, method: &str, params: Value) -> Value {
    exchange(rig, (&phone(), Ok(roster())), given, method, params).await
}

/// What a paired computer's vault gets for `method`: the whole frame from the daemon's
/// dispatcher, which never hands such a route to the `manage.*` layer.
async fn from_computer(rig: &Rig, given: &str, method: &str, params: Value) -> Value {
    let caller = federation::RouteCaller::Member(HOME.into());
    let routes = (&rig.surface, &rig.admin);
    let reply = dispatch(routes, caller, (CHANNEL, EPOCH), method, &params).await;
    json!({
        "given": given,
        "request": {"method":method, "params":params},
        "reply": reply,
    })
}

/// The refusals the caller gets before the vault reads the body (steps 2 to 4 in
/// `manage_phone.rs`): a caller that is no phone or desktop app, the pairing roster unread or
/// missing the phone, and a build mark other than production. `body` is a request the
/// phone would otherwise be served.
async fn record_admission(record: &mut Recorder, rig: &Rig, op: &str, body: &Value) {
    let paired = phone();
    let development = PhoneCaller {
        peer_build: Some("development".into()),
        ..phone()
    };
    let mut unpaired = roster();
    unpaired["devices"] = json!([]);
    let given = "A paired computer's vault (fed-computer:) asks, not a phone or desktop app.";
    let case = from_computer(rig, given, op, body.clone()).await;
    record.refusal(op, "not_found.caller", "not_found", case);
    let cases: [(&str, &str, &PhoneCaller, RosterReply, &str); 3] = [
        (
            "pairing_unavailable",
            "Callosum's pairing roster can't be read before the deadline.",
            &paired,
            Err(federation::OutboundError::Unavailable("fixture".into())),
            "pairing_unavailable",
        ),
        (
            "phone_not_registered",
            "The phone is absent from Callosum's pairing roster.",
            &paired,
            Ok(unpaired),
            "phone_not_registered",
        ),
        (
            "phone_not_attested",
            "The phone route's build mark is development, not production.",
            &development,
            Ok(roster()),
            "phone_not_attested",
        ),
    ];
    for (name, given, caller, roster, code) in cases {
        let case = exchange(rig, (caller, roster), given, op, body.clone()).await;
        record.refusal(op, name, code, case);
    }
}

/// The refusal of a change that would have to reach the other computers. `body` is a
/// request the phone would otherwise be served.
async fn record_sync_not_ready(record: &mut Recorder, rig: &Rig, op: &str, body: &Value) {
    rig.store.record_secrets_sync(false).unwrap();
    let given = "This computer's secrets_sync is off, and the change would travel by sync.";
    let case = from_phone(rig, given, op, body.clone()).await;
    record.refusal(op, "sync_not_ready", "sync_not_ready", case);
    rig.store.record_secrets_sync(true).unwrap();
}

/// The phone's answers to the vault's `operator.confirm` request, other than
/// `confirmed`, and the refusal each one gives. The stand-in is left confirming.
async fn record_confirm_refusals(record: &mut Recorder, rig: &Rig, op: &str, body: &Value) {
    let answers: [(&str, &str, Result<Value, &'static str>, &str); 3] = [
        (
            "approval_declined",
            "The person declines the confirmation on the phone.",
            Ok(refused(
                error_codes::OPERATOR_DECLINED,
                json!({"reason":"person"}),
            )),
            "approval_declined",
        ),
        (
            "approval_unavailable",
            "The confirmation times out.",
            Err("timeout"),
            "approval_unavailable",
        ),
        (
            "store_error",
            "The confirmation service refuses the vault's request as not permitted.",
            Ok(refused(
                error_codes::OPERATOR_REQUEST_NOT_PERMITTED,
                json!({}),
            )),
            "store_error",
        ),
    ];
    for (name, given, answer, code) in answers {
        set_reply(rig, answer);
        let case = from_phone(rig, given, op, body.clone()).await;
        record.refusal(op, name, code, case);
    }
    set_reply(rig, Ok(confirmed()));
}

/// The body of a row operation naming `id` at `incarnation`.
fn row_body(op: &str, id: &str, incarnation: &str) -> Value {
    match op {
        LOGOUT | REMOVE | REACTIVATE => json!({"id":id, "incarnation":incarnation}),
        CLEAR_CONDITION => json!({"credential_id":id, "incarnation":incarnation}),
        SET_PLAN => json!({"credential_id":id, "plan_tier":"pro", "incarnation":incarnation}),
        SET_CHARGE_BASIS => json!({
            "credential_id":id, "charge_basis":"subscription_included", "incarnation":incarnation,
        }),
        other => panic!("{other} is not a row operation"),
    }
}

/// A row operation on a key held only on this computer, and on a sign-in copy. The
/// charge-basis vault is at Careful, where `ck auth` would ask for the same change.
async fn record_row(record: &mut Recorder, op: &'static str, seed: u8) {
    let rig = rig(seed);
    if op == SET_CHARGE_BASIS {
        Level::Careful.apply(&rig.store);
    }
    let incarnation = record.remember(&local_key(&rig.store));
    let copied = record.remember(&copy(&rig.store));
    if op == REACTIVATE {
        rig.store
            .retire_and_revoke_all_audited(ID, AuditCtx::admin(AuditOp::Invalidate))
            .unwrap();
    }
    let body = row_body(op, ID, &incarnation);
    record_admission(record, &rig, op, &body).await;
    let before = audit_len(&rig.store);

    let mut missing = body.clone();
    missing.as_object_mut().unwrap().remove("incarnation");
    let case = from_phone(&rig, "The body has no incarnation.", op, missing).await;
    record.refusal(op, "invalid_params", "invalid_params", case);
    if matches!(op, LOGOUT | REACTIVATE | CLEAR_CONDITION) {
        let mut reviewed = body.clone();
        reviewed["items"] = json!([]);
        let given = "The body carries items, which this operation never takes.";
        let case = from_phone(&rig, given, op, reviewed).await;
        record.refusal(op, "invalid_params.items", "invalid_params", case);
    }
    let given = "No row or copy with this id is held on this computer.";
    let case = from_phone(&rig, given, op, row_body(op, ABSENT, STALE)).await;
    record.refusal(op, "not_found.target", "not_found", case);
    let given = "The id is a sign-in copy; the reply names the computer holding the sign-in \
                 by its member id only.";
    let case = from_phone(&rig, given, op, row_body(op, COPY, &copied)).await;
    let detail = &case["reply"]["body"]["result"]["error"]["detail"];
    assert_eq!(*detail, json!({"home_computer":HOME}), "{op}");
    record.refusal(op, "manage_home_elsewhere", "manage_home_elsewhere", case);
    let given = "The row's incarnation differs from the one in the request.";
    let case = from_phone(&rig, given, op, row_body(op, ID, STALE)).await;
    record.refusal(op, "row_changed", "row_changed", case);
    if !matches!(op, SET_PLAN | SET_CHARGE_BASIS) {
        record_confirm_refusals(record, &rig, op, &body).await;
    }
    assert_eq!(
        audit_len(&rig.store),
        before,
        "{op}: no refusal changed anything"
    );

    let (name, given) = if op == SET_CHARGE_BASIS {
        (
            "success.careful",
            "At Careful, subscription_included applies without asking the phone, too.",
        )
    } else if op == SET_PLAN {
        (
            "success",
            "A this-computer-only key, so the body has no items; no level asks the phone.",
        )
    } else {
        (
            "success",
            "A this-computer-only key, so the body has no items; the phone confirms.",
        )
    };
    let case = from_phone(&rig, given, op, body).await;
    record.success(op, name, case);
}

/// The incarnation of a row this vault holds itself.
fn local_incarnation(store: &EncryptedStore, id: &str) -> String {
    match store.manage_target(id).unwrap() {
        ManageTarget::Local { incarnation } => incarnation,
        other => panic!("{id} is not held here: {other:?}"),
    }
}

/// Store the fixture key marked this-computer-only, so sync never shares it: its
/// `connectors.list` row has no `sync` member and the phone sends no `items` for it.
/// The listing's vault and every vault the plain cases run on hold it this way.
fn local_key(store: &EncryptedStore) -> String {
    use credentials_core::admin_approval::ApprovalContext;
    use credentials_core::admin_ops::{apply, AdminOpBody, ADMIN_OP_SCHEMA_V1};
    key(store);
    let mark = AdminOpBody::SetThisComputerOnly {
        v: ADMIN_OP_SCHEMA_V1,
        credential_id: ID.into(),
        this_computer_only: true,
        incarnation: None,
        items: None,
    };
    apply(store, mark, "manage-fixture", ApprovalContext::Exempt).unwrap();
    local_incarnation(store, ID)
}

/// Store [`SYNCED`] as sync brings it from one other computer: a single version, so
/// its `connectors.list` row's `sync.items` is exactly the reviewed set the phone
/// sends for it. The listing's vault and every vault a `success.synced` case runs on
/// hold it this way.
fn synced_key(store: &EncryptedStore) -> String {
    apply_copy_generation(store, SYNCED, 2, 1);
    local_incarnation(store, SYNCED)
}

/// The reviewed set the phone read for the synced key `id`.
fn reviewed(store: &EncryptedStore, id: &str) -> Value {
    serde_json::to_value(store.sync_items_for("credential", id).unwrap()).unwrap()
}

/// An operation that takes a reviewed set, on a key that sync shares with other
/// computers: the set missing and as listed on [`SYNCED`], then stale and naming an
/// unresolved same-name choice on the sync fixture's [`KEY_ID`].
async fn record_reviewed_set(record: &mut Recorder, op: &'static str, seed: u8) {
    let synced = rig(seed);
    let incarnation = record.remember(&synced_key(&synced.store));
    let body = row_body(op, SYNCED, &incarnation);
    let given = "The key is synced and the body has no items.";
    let case = from_phone(&synced, given, op, body.clone()).await;
    record.refusal(op, "invalid_params.items", "invalid_params", case);
    let mut reviewed_body = body;
    reviewed_body["items"] = reviewed(&synced.store, SYNCED);
    record_sync_not_ready(record, &synced, op, &reviewed_body).await;
    let given = if op == REMOVE {
        "A synced key with the reviewed set the phone read; the phone confirms."
    } else {
        "A synced key with the reviewed set the phone read."
    };
    let case = from_phone(&synced, given, op, reviewed_body).await;
    record.success(op, "success.synced", case);

    let stale = rig(seed + 1);
    apply_copy(&stale.store, 0);
    let items = reviewed(&stale.store, KEY_ID);
    apply_copy_generation(&stale.store, KEY_ID, 0, 2);
    let incarnation = record.remember(&local_incarnation(&stale.store, KEY_ID));
    let mut body = row_body(op, KEY_ID, &incarnation);
    body["items"] = items;
    let given = "The items name a version that sync has since replaced.";
    let case = from_phone(&stale, given, op, body).await;
    // The Desktop counterpart's code for a reviewed set that no longer matches.
    record.refusal(op, "reviewed_set.stale", "not_found", case);

    let conflict = rig(seed + 2);
    apply_copy(&conflict.store, 0);
    apply_copy(&conflict.store, 1);
    let incarnation = record.remember(&local_incarnation(&conflict.store, KEY_ID));
    let mut body = row_body(op, KEY_ID, &incarnation);
    body["items"] = reviewed(&conflict.store, KEY_ID);
    let given = "Two computers saved different values under this name and neither is chosen yet.";
    let case = from_phone(&conflict, given, op, body).await;
    record.refusal(
        op,
        "reviewed_set.conflict",
        "sync_conflict_unresolved",
        case,
    );
}

async fn record_charge_basis_without_prompt(record: &mut Recorder, seed: u8) {
    let rig = rig(seed);
    let incarnation = record.remember(&local_key(&rig.store));
    let given = "At Open, a charge-basis change applies without asking the phone.";
    let body = row_body(SET_CHARGE_BASIS, ID, &incarnation);
    let case = from_phone(&rig, given, SET_CHARGE_BASIS, body).await;
    record.success(SET_CHARGE_BASIS, "success", case);
}

/// The other charge-basis choices, in turn on one vault at Careful: paid per use, an
/// allowance added, and back to the catalog's value. None asks the phone.
async fn record_charge_basis_choices(record: &mut Recorder, seed: u8) {
    let rig = rig(seed);
    Level::Careful.apply(&rig.store);
    let incarnation = record.remember(&local_key(&rig.store));
    let allowance = json!({"amount":"10", "unit":"usd"});
    let cases = [
        (
            "success.metered",
            "At Careful, metered_api without an allowance applies without asking the phone.",
            json!("metered_api"),
            None,
        ),
        (
            "success.allowance",
            "At Careful, metered_api with an allowance added applies without asking the phone.",
            json!("metered_api"),
            Some(allowance),
        ),
        (
            "success.cleared",
            "At Careful, a null charge_basis drops the person's choice and its allowance, so \
             the catalog's value applies again, without asking the phone.",
            Value::Null,
            None,
        ),
    ];
    for (name, given, basis, allowance) in cases {
        let mut body = json!({"credential_id":ID, "charge_basis":basis, "incarnation":incarnation});
        if let Some(allowance) = allowance {
            body["allowance"] = allowance;
        }
        let case = from_phone(&rig, given, SET_CHARGE_BASIS, body).await;
        assert!(case.get("confirm").is_none(), "{name}: {case}");
        record.success(SET_CHARGE_BASIS, name, case);
    }
}

async fn record_revoke_grant(record: &mut Recorder, seed: u8) {
    let rig = rig(seed);
    record.remember(&key(&rig.store));
    let body = json!({"grant_id":grant(&rig.store)});
    record_admission(record, &rig, REVOKE_GRANT, &body).await;
    let case = from_phone(&rig, "The body has no grant_id.", REVOKE_GRANT, json!({})).await;
    record.refusal(REVOKE_GRANT, "invalid_params", "invalid_params", case);
    let unknown = json!({"grant_id":format!("cg_{}", "0".repeat(64))});
    let given = "No permission with this id reaches a row on this computer.";
    let case = from_phone(&rig, given, REVOKE_GRANT, unknown).await;
    record.refusal(REVOKE_GRANT, "not_found.target", "not_found", case);
    let fleet = json!({"grant_id":"fleet:0123456789abcdef"});
    let given = "A fleet: id is never a phone-revocable permission.";
    let case = from_phone(&rig, given, REVOKE_GRANT, fleet).await;
    record.refusal(REVOKE_GRANT, "not_found.fleet", "not_found", case);
    record_confirm_refusals(record, &rig, REVOKE_GRANT, &body).await;
    let given = "A permission the phone read from the row's permissions; the phone confirms.";
    let case = from_phone(&rig, given, REVOKE_GRANT, body.clone()).await;
    record.success(REVOKE_GRANT, "success", case);
    let given = "The same permission again, already removed.";
    let case = from_phone(&rig, given, REVOKE_GRANT, body).await;
    record.refusal(REVOKE_GRANT, "not_found.revoked", "not_found", case);
}

async fn record_sync_resolve(record: &mut Recorder, seed: u8) {
    let rig = rig(seed);
    let (body, _) = prepare(&rig.store, SYNC_RESOLVE);
    record_admission(record, &rig, SYNC_RESOLVE, &body).await;
    record_sync_not_ready(record, &rig, SYNC_RESOLVE, &body).await;
    let mut missing = body.clone();
    missing.as_object_mut().unwrap().remove("candidates");
    let given = "The body has no candidates.";
    let case = from_phone(&rig, given, SYNC_RESOLVE, missing).await;
    record.refusal(SYNC_RESOLVE, "invalid_params", "invalid_params", case);
    let mut absent = body.clone();
    absent["id"] = json!(format!("credential:{ABSENT}"));
    let given = "No same-name choice is open for this name on this computer.";
    let case = from_phone(&rig, given, SYNC_RESOLVE, absent).await;
    record.refusal(SYNC_RESOLVE, "not_found.target", "not_found", case);
    let mut stale = body.clone();
    stale["candidates"][1]["version"] = json!(2);
    let given = "The candidates name a version that is no longer one of the choices.";
    let case = from_phone(&rig, given, SYNC_RESOLVE, stale).await;
    record.refusal(SYNC_RESOLVE, "reviewed_set.stale", "not_found", case);
    record_confirm_refusals(record, &rig, SYNC_RESOLVE, &body).await;
    let given = "Keep the first version; the phone confirms.";
    let case = from_phone(&rig, given, SYNC_RESOLVE, body).await;
    record.success(SYNC_RESOLVE, "success", case);
}

/// One request through the daemon's route dispatcher for an explicit caller.
async fn through_route(
    rig: &crate::operator_op_tests::Rig,
    caller: federation::RouteCaller,
    method: &str,
    params: &Value,
) -> Value {
    dispatch((&rig.surface, &rig.admin), caller, (1, 1), method, params).await
}

/// One request through the daemon's route dispatcher on `channel` at `epoch`, recorded
/// as the whole frame the dispatcher sends back.
async fn dispatch(
    (surface, admin): (&Arc<crate::ReadSurface>, &Arc<AdminSurface>),
    caller: federation::RouteCaller,
    (channel, epoch): (u16, u32),
    method: &str,
    params: &Value,
) -> Value {
    let (writer, mut replies) = mpsc::channel(1);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        channel,
        epoch,
        1,
        serde_json::to_vec(&json!({"method":method, "params":params})).unwrap(),
    )
    .unwrap();
    crate::dispatch_route_request(frame, &writer, surface, admin, caller)
        .await
        .unwrap();
    crate::operator_op_tests::desktop_samples::sample(&replies.recv().await.unwrap())
}

/// The whole frame each kind of route gets for a `manage.*` name from the daemon's
/// dispatcher, before any vault state matters.
async fn record_routes() -> Value {
    let rig = crate::operator_op_tests::Rig::new(vec![]);
    let body = json!({"id":ABSENT, "incarnation":STALE});
    let request = json!({"method":LOGOUT, "params":body});
    rig.bind_desktop().await;
    let desktop =
        crate::operator_op_tests::desktop_samples::sample(&rig.request(LOGOUT, body.clone()).await);
    let app = PhoneCaller {
        class: ApproverClass::App,
        ..phone()
    };
    let app = through_route(&rig, federation::RouteCaller::Phone(app), LOGOUT, &body).await;
    let phone_route =
        through_route(&rig, federation::RouteCaller::Phone(phone()), LOGOUT, &body).await;
    let computer = federation::RouteCaller::Member(HOME.into());
    let computer = through_route(&rig, computer, LOGOUT, &body).await;
    let not_found = json!({"frame":"Response", "body":crate::uniform_not_found()});
    assert_eq!(desktop, not_found);
    assert_eq!(computer, not_found);
    assert_eq!(
        phone_route["body"]["result"]["error"]["code"],
        "pairing_unavailable"
    );
    assert_eq!(app, phone_route);
    json!({
        "desktop": {
            "given": "Desktop's own route, bound as the trusted desktop app.",
            "request": request,
            "reply": desktop,
        },
        "fed_app": {
            "given": "A paired desktop app's route (fed-app:) on a daemon with no Callosum client.",
            "request": request,
            "reply": app,
        },
        "fed_computer": {
            "given": "A paired computer's vault route (fed-computer:).",
            "request": request,
            "reply": computer,
        },
        "phone": {
            "given": "A production phone route on a daemon with no Callosum client.",
            "request": request,
            "reply": phone_route,
        },
    })
}

/// A login copy whose home is the `aaaa…` computer, which Connected Devices names
/// "Home iMac". [`COPY`]'s home, [`HOME`], is on no list the phone reads.
const NAMED_COPY: &str = "oauth:anthropic:manage-imac";
/// A key with a plan the catalog copy has no rate for, so the vault can't price it.
const UNPRICED: &str = "apikey:anthropic:manage-unpriced";
/// A login with a reported provider problem that `manage.clear_condition` clears,
/// under a real Antigravity catalog id so its row is named like a live one.
const CONDITION: &str = "antigravity:google:manage-condition";
/// The id a live Antigravity sign-in is saved under, before any `:<label>`.
const LIVE_ANTIGRAVITY: &str = "antigravity:google";
/// A key sync shares with one other computer, in one version, which the
/// `success.synced` cases act on.
const SYNCED: &str = "apikey:openai:manage-synced";
/// Rows from fixtures the manage producer shares rather than seeds: the base test
/// vault's two keys and the sync fixture's key. Nothing names them, so their `name`
/// falls back to the id, which readers must handle.
const NAMED_BY_ID: [&str; 3] = ["apikey:active", "apikey:dead", KEY_ID];
/// Written in place of each wall-clock time the vault stamps while the fixture is built:
/// when a row was added and since when its problem has stood. 2024-01-01T00:00:00Z.
const FIXED_MS: i64 = 1_704_067_200_000;
const TOKEN_CANARY: &str = "manage-fixture-token-canary";

/// The store state behind the `connectors_list` sample, on the manage samples' fixture
/// vault: the fixture key, this-computer-only, with a plan and a permission, two login
/// copies held on other computers, a key the vault can't price, a login with a reported
/// problem, the fixture's `needs_reauth` key, a key sync shares in one version, and the
/// sync fixture's same-name choice.
fn seed_inventory(rig: &Rig) {
    use credentials_core::charge_basis::{CatalogClaim, CatalogCopy, CatalogTimelines};
    use credentials_core::store::{AuthEventPrincipal, ConditionReport};
    local_key(&rig.store);
    copy(&rig.store);
    rig.store
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: NAMED_COPY.into(),
            home_member: format!("{MEMBER_ID_PREFIX}{}", "a".repeat(32)),
            refresh_adapter: Some("anthropic".into()),
            detected_plan: None,
            identity: RecordIdentity::default(),
            home_version: 1,
            categories: vec![],
        })
        .unwrap();
    grant(&rig.store);
    rig.store
        .set_plan_audited(ID, Some("plus"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    let unpriced =
        VaultRecord::new_static(CredentialKind::ApiKey, "test", KEY_CANARY.to_vec(), None);
    rig.store.create(UNPRICED, &unpriced).unwrap();
    rig.store
        .set_plan_audited(UNPRICED, Some("max"), AuditCtx::admin(AuditOp::SetPlan))
        .unwrap();
    // The catalog copy rates OpenAI's `plus` plan and nothing for Anthropic keys.
    let claim = |key: &str, basis: &str| CatalogClaim {
        provider_id: "openai".into(),
        key: key.into(),
        basis: basis.into(),
        established_at_ms: 25,
        until_ms: None,
    };
    rig.store
        .save_catalog_copy(&CatalogCopy {
            rates_version: 1,
            trust_id: None,
            fetched_at_ms: 25,
            timelines: CatalogTimelines::new(
                vec![claim("plus", "subscription_included")],
                vec![claim("apikey", "metered_api")],
            )
            .unwrap(),
        })
        .unwrap();
    let login = credentials_core::OAuthCredential {
        access_token: TOKEN_CANARY.to_owned().into(),
        refresh_token: TOKEN_CANARY.to_owned().into(),
        expires_at_ms: None,
        token_url: "https://example.invalid/token".into(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let login = VaultRecord::new_oauth("test", "antigravity", login, KEY_CANARY.to_vec());
    rig.store.create(CONDITION, &login).unwrap();
    let incarnation = rig.store.credential_incarnation(CONDITION).unwrap();
    let reported = rig
        .store
        .report_condition_in_incarnation(
            CONDITION,
            1,
            &incarnation,
            ConditionReport {
                reason: "provider_verification_required",
                provider_status: 403,
                action_url: None,
            },
            AuditCtx::route_admin(AuditOp::ReportCondition, "manage-fixture"),
            AuthEventPrincipal::Reserved("manage-fixture"),
        )
        .unwrap();
    assert!(reported);
    apply_copy(&rig.store, 0);
    apply_copy(&rig.store, 1);
    synced_key(&rig.store);
    rig.store
        .set_federation_self_member_audited(
            &this_computer(),
            AuditCtx::admin(AuditOp::FederationSelfSet),
        )
        .unwrap();
    let db = rusqlite::Connection::open(&rig.db).unwrap();
    // Rows, the versions this computer saved for sync, and the reported problem carry
    // the time the fixture ran; the sync fixture's other computers give their own.
    for table in [
        "UPDATE credentials SET created_at_ms = ?1",
        "UPDATE remote_records SET created_at_ms = ?1",
        "UPDATE sync_owned_items SET created_at_ms = ?1",
        "UPDATE credential_conditions SET since_ms = ?1",
    ] {
        db.execute(table, [FIXED_MS]).unwrap();
    }
}

/// `connectors.list` from the paired production phone, through the daemon's route
/// dispatcher, on the vault [`seed_inventory`] builds. Every row incarnation it names
/// is remembered so it is recorded as [`INCARNATION`], and the list's `version` (a
/// digest over rows that hold those incarnations) as [`VERSION`].
async fn record_connectors_list(record: &mut Recorder, seed: u8) -> Value {
    let rig = rig(seed);
    seed_inventory(&rig);
    let caller = bind_phone_route(&rig);
    let params = json!({});
    let mut reply = dispatch(
        (&rig.surface, &rig.admin),
        caller,
        (CHANNEL, EPOCH),
        LIST,
        &params,
    )
    .await;
    assert_eq!(reply["frame"], "Response", "{reply}");
    let result = &mut reply["body"]["result"];
    assert!(result.get("error").is_none(), "{result}");
    assert_inventory(result);
    let version = result["version"].as_str().unwrap();
    assert!(version.len() == 64 && version.bytes().all(|b| b.is_ascii_hexdigit()));
    result["version"] = json!(VERSION);
    for row in result["rows"].as_array().unwrap() {
        record.remember(row["incarnation"].as_str().unwrap());
    }
    let db = rusqlite::Connection::open(&rig.db).unwrap();
    let mut minted = db.prepare("SELECT item_id FROM sync_owned_items").unwrap();
    record.item_ids = minted
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    json!({
        "given": "The manage samples' fixture vault, asked by the paired production phone.",
        "request": {"method":LIST, "params":params},
        "reply": reply,
    })
}

/// Bind the paired production phone's route on [`CHANNEL`] at [`EPOCH`], with the
/// phone setting on, and return the caller the daemon's dispatcher sees there.
fn bind_phone_route(rig: &Rig) -> federation::RouteCaller {
    bind_paired_route(rig, CHANNEL, &phone())
}

/// [`bind_phone_route`] for `device` on `channel`.
fn bind_paired_route(rig: &Rig, channel: u16, device: &PhoneCaller) -> federation::RouteCaller {
    rig.store
        .set_secret_phone_mapping_audited(true, AuditCtx::admin(AuditOp::SecretPhoneGateSet))
        .unwrap();
    rig.admin.record_connector_bind(
        channel,
        EPOCH,
        subc_protocol::Principal::Reserved {
            module_id: "callosum".into(),
        },
        &device.device().route_id(),
        None,
        None,
        None,
        device.peer_build.clone(),
    );
    let caller = rig.admin.route_caller(channel);
    let federation::RouteCaller::Phone(bound) = &caller else {
        panic!("the bind is not a paired device's route");
    };
    assert_eq!(bound, device);
    caller
}

/// The `connectors.list` rows of a paired phone and of a paired desktop app carry
/// `permission_labels`; another route reading the same vault gets the same rows without it.
#[tokio::test]
async fn only_a_paired_devices_route_lists_permission_labels() {
    const OTHER_CHANNEL: u16 = CHANNEL + 1;
    const APP_CHANNEL: u16 = CHANNEL + 2;
    let rig = rig(175);
    key(&rig.store);
    let id = grant(&rig.store);
    let phone = bind_phone_route(&rig);
    let app = bind_paired_route(&rig, APP_CHANNEL, &super::desktop::desktop());
    rig.admin.record_bind(
        OTHER_CHANNEL,
        subc_protocol::Principal::Reserved {
            module_id: "cingulate".into(),
        },
    );
    let other = rig.admin.route_caller(OTHER_CHANNEL);
    assert!(matches!(other, federation::RouteCaller::Principal(_)));
    let routes = (&rig.surface, &rig.admin);
    let phone = dispatch(routes, phone, (CHANNEL, EPOCH), LIST, &json!({})).await;
    let app = dispatch(routes, app, (APP_CHANNEL, EPOCH), LIST, &json!({})).await;
    let other = dispatch(routes, other, (OTHER_CHANNEL, 0), LIST, &json!({})).await;
    let rows = |reply: &Value| reply["body"]["result"]["rows"].as_array().unwrap().clone();
    let mut phone_rows = rows(&phone);
    assert_eq!(rows(&app), phone_rows);
    let row = phone_rows.iter().find(|row| row["id"] == ID).unwrap();
    assert_eq!(row["permissions"], json!([id]));
    assert_eq!(
        row["permission_labels"],
        json!([{"id":id, "label":"plexus"}])
    );
    for row in &mut phone_rows {
        let labels = row.as_object_mut().unwrap().remove("permission_labels");
        assert!(labels.is_some(), "{row}");
    }
    assert_eq!(rows(&other), phone_rows);
}

/// The listing shows each kind of row the phone draws, so a fixture change can't drop
/// one without this check naming it.
fn assert_inventory(result: &Value) {
    let rows = result["rows"].as_array().unwrap();
    let row = |id: &str| {
        rows.iter()
            .find(|row| row["id"] == id)
            .unwrap_or_else(|| panic!("no {id} row in {result}"))
    };
    assert_eq!(result["computer"], this_computer());
    // A copy's home that Connected Devices names, and one that no list the phone reads has.
    assert_eq!(
        row(NAMED_COPY)["home_computer"],
        format!("{MEMBER_ID_PREFIX}{}", "a".repeat(32))
    );
    assert_eq!(row(COPY)["home_computer"], HOME);
    assert!(rows.iter().all(|row| row["incarnation"].is_string()));
    // A priced plan, and a plan the vault can't price: unknown omits the charge basis.
    assert_eq!(row(ID)["plan"]["tier"], "plus");
    assert_eq!(row(ID)["charge_basis"], "subscription_included");
    assert_eq!(row(UNPRICED)["plan"]["tier"], "max");
    assert!(row(UNPRICED).get("charge_basis").is_none());
    assert_eq!(
        row(CONDITION)["condition"]["reason"],
        "provider_verification_required"
    );
    // Every row this producer seeds has a name other than its id.
    for row in rows {
        let id = row["id"].as_str().unwrap();
        assert!(
            NAMED_BY_ID.contains(&id) || row["name"] != id,
            "the row {id} is named by its id: {row}"
        );
    }
    // The problem login is named and mapped as a live Antigravity sign-in is.
    let (live_name, _) = crate::connectors::row_name(LIVE_ANTIGRAVITY, "account", None, &[]);
    assert_eq!(row(CONDITION)["name"], live_name);
    assert_eq!(row(CONDITION)["fusiform_provider_id"], "google");
    // The fixture vault's invalidated key is in needs_reauth.
    assert_eq!(row("apikey:dead")["status"]["state"], "key_refused");
    assert_eq!(row(ID)["permissions"].as_array().unwrap().len(), 1);
    // The phone route names each permission beside its id, in the same order.
    for row in rows {
        let ids: Vec<&Value> = row["permission_labels"]
            .as_array()
            .unwrap_or_else(|| panic!("no permission_labels in {row}"))
            .iter()
            .map(|entry| &entry["id"])
            .collect();
        let listed: Vec<&Value> = row["permissions"].as_array().unwrap().iter().collect();
        assert_eq!(ids, listed, "{row}");
    }
    assert_eq!(
        row(ID)["permission_labels"][0]["label"],
        "plexus",
        "a module the catalog doesn't name is labelled by its id"
    );
    // The key the plain cases act on is this-computer-only; the synced keys are shared,
    // the one the successes act on in one version with no same-name choice.
    assert!(row(ID).get("sync").is_none(), "{}", row(ID));
    assert_eq!(
        row(SYNCED)["sync"]["items"].as_array().unwrap().len(),
        1,
        "{}",
        row(SYNCED)
    );
    assert!(
        row(SYNCED).get("sync_conflict").is_none(),
        "{}",
        row(SYNCED)
    );
    assert!(row(KEY_ID).get("sync").is_some(), "{}", row(KEY_ID));
    assert_eq!(
        row(KEY_ID)["sync_conflict"]["candidates"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
}

/// The manifest entry and title of `ops`, as Connected Devices lists them.
fn manifest_entries(ops: std::ops::Range<usize>) -> Value {
    let declared = with_operations(Vec::new());
    assert_eq!(declared.len(), TITLES.len());
    declared[ops.clone()]
        .iter()
        .zip(&TITLES[ops])
        .map(|(operation, (name, title))| {
            assert_eq!(operation.name, *name);
            let mut entry = serde_json::to_value(operation).unwrap();
            entry["title"] = json!(title);
            entry
        })
        .collect()
}

/// Replace every string in `real`, wherever it appears, with `placeholder`.
fn scrub(value: &mut Value, real: &[String], placeholder: &str) {
    match value {
        Value::String(text) if real.contains(text) => *text = placeholder.into(),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| scrub(item, real, placeholder)),
        Value::Object(members) => members
            .values_mut()
            .for_each(|member| scrub(member, real, placeholder)),
        _ => {}
    }
}

/// The phone sends `items` exactly when the row it acts on carries a `sync` member in
/// `connectors.list`, and then sends that row's `sync.items` as `{item_id, version}`.
/// Every recorded request naming a credential follows that rule, except the cases
/// named in `BREAKS_THE_RULE`, which break it on purpose.
fn assert_items_follow_the_listing(corpus: &Value) {
    // `invalid_params.items` sends items for a row without `sync`, or none for a row
    // with it. `reviewed_set.stale` sends a version that sync has since replaced on
    // that case's own vault, so its set differs from the listing's.
    const BREAKS_THE_RULE: [&str; 2] = ["invalid_params.items", "reviewed_set.stale"];
    // A reviewed set as sorted `(item_id, version)` pairs, so order doesn't matter.
    fn pairs(items: &Value) -> Vec<(String, u64)> {
        let mut pairs: Vec<_> = items
            .as_array()
            .unwrap()
            .iter()
            .map(|item| {
                let id = item["item_id"].as_str().unwrap().to_owned();
                (id, item["version"].as_u64().unwrap())
            })
            .collect();
        pairs.sort();
        pairs
    }
    let rows = corpus["connectors_list"]["reply"]["body"]["result"]["rows"]
        .as_array()
        .unwrap();
    let listed = |id: &str| {
        rows.iter()
            .find(|row| row["id"] == id)
            .and_then(|row| row.get("sync"))
            .map(|sync| pairs(&sync["items"]))
    };
    let mut checked = 0;
    for (op, sections) in corpus["ops"].as_object().unwrap() {
        for section in ["success", "refusals"] {
            for (name, case) in sections[section].as_object().unwrap() {
                let params = &case["request"]["params"];
                let named = params.get("id").or_else(|| params.get("credential_id"));
                let Some(id) = named.and_then(Value::as_str) else {
                    continue;
                };
                if BREAKS_THE_RULE.contains(&name.as_str()) {
                    continue;
                }
                let sent = params.get("items");
                assert_eq!(
                    sent.is_some(),
                    listed(id).is_some(),
                    "{op} {section} {name}: items must be sent exactly when the listing \
                     row for {id} has sync"
                );
                if let Some(sent) = sent {
                    for item in sent.as_array().unwrap() {
                        assert_eq!(
                            item.as_object().unwrap().len(),
                            2,
                            "{op} {section} {name}: each item is only item_id and version: \
                             {item}"
                        );
                    }
                    assert_eq!(
                        Some(pairs(sent)),
                        listed(id),
                        "{op} {section} {name}: items must be the listing row's sync.items \
                         for {id}"
                    );
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

/// Compare `files` with the sample directory, or write them when
/// `CK_EMIT_SECRET_VECTORS=1`, and the same for their `SHA256SUMS`.
fn pin(files: &[(&str, &[u8])]) {
    pin_set(SET, files);
}

/// [`pin`] for another sample set directory under `tests/fixtures`.
fn pin_set(set: &str, files: &[(&str, &[u8])]) {
    let directory = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures")
    .join(set);
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    let mut sums = String::new();
    for (filename, bytes) in files {
        let digest = hex(ring::digest::digest(&ring::digest::SHA256, bytes).as_ref());
        sums.push_str(&format!("{digest}  {filename}\n"));
        let path = directory.join(filename);
        let current = std::fs::read(&path).unwrap_or_default();
        if emit && current != *bytes {
            std::fs::write(&path, bytes).unwrap();
        } else {
            assert!(current == *bytes, "sample {} changed", path.display());
        }
    }
    let sums_path = directory.join("SHA256SUMS");
    if emit {
        std::fs::write(sums_path, &sums).unwrap();
    } else {
        assert_eq!(std::fs::read_to_string(sums_path).unwrap(), sums);
    }
}

#[tokio::test]
async fn manage_phone_samples_are_producer_generated_and_pinned() {
    let mut record = Recorder::default();
    for (index, op) in ROW_OPS.into_iter().enumerate() {
        record_row(&mut record, op, 150 + index as u8).await;
    }
    for (index, op) in [REMOVE, SET_PLAN, SET_CHARGE_BASIS].into_iter().enumerate() {
        record_reviewed_set(&mut record, op, 160 + 3 * index as u8).await;
    }
    record_charge_basis_without_prompt(&mut record, 170).await;
    record_charge_basis_choices(&mut record, 174).await;
    record_revoke_grant(&mut record, 171).await;
    record_sync_resolve(&mut record, 172).await;
    assert_eq!(record.ops.len(), SET_OPS.len());
    let connectors_list = record_connectors_list(&mut record, 173).await;

    let mut corpus = json!({
        "v": "ck-manage-phone-samples/v1",
        "connectors_list": connectors_list,
        "manifest": manifest_entries(SET_OPS),
        "routes": record_routes().await,
        "ops": record.ops,
    });
    scrub(&mut corpus, &record.incarnations, INCARNATION);
    scrub(&mut corpus, &record.item_ids, ITEM_ID);
    assert_items_follow_the_listing(&corpus);
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert_no_material(&bytes);
    assert!(!bytes.contains(std::str::from_utf8(KEY_CANARY).unwrap()));
    assert!(!bytes.contains(TOKEN_CANARY));
    assert!(!bytes.contains("home_computer_name"));
    pin(&[
        (
            "README.md",
            include_bytes!("../fixtures/manage-phone-v1/README.md"),
        ),
        ("cases.json", bytes.as_bytes()),
    ]);
}

/// Every recorded summary passes the daemon's own rule and names things the way a
/// person sees them: no member id, permission id or charge-basis wire value, and a
/// row's id only when nothing else names the row.
#[test]
fn recorded_summaries_carry_no_raw_ids() {
    fn summaries(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(members) => {
                if let Some(summary) = members
                    .get("confirm")
                    .and_then(|confirm| confirm["summary"].as_str())
                {
                    found.push(summary.to_owned());
                }
                members.values().for_each(|member| summaries(member, found));
            }
            Value::Array(items) => items.iter().for_each(|item| summaries(item, found)),
            _ => {}
        }
    }
    let corpus: Value =
        serde_json::from_str(include_str!("../fixtures/manage-phone-v1/cases.json")).unwrap();
    let mut found = Vec::new();
    summaries(&corpus, &mut found);
    assert!(found.len() >= 8, "{}", found.len());
    for summary in &found {
        assert!(daemon_accepts(summary), "the daemon refuses {summary}");
        for raw in [
            "fed-computer:",
            "cg_",
            "subscription_included",
            "metered_api",
        ] {
            assert!(!summary.contains(raw), "{raw} in {summary}");
        }
        for word in summary.split_whitespace() {
            let id = word.trim_matches(|c: char| matches!(c, '(' | ')' | '.' | ',' | ';' | ':'));
            let kind = if id.starts_with("apikey:") {
                "api_key"
            } else if id.starts_with("oauth:") {
                "account"
            } else {
                continue;
            };
            let (name, _) = crate::connectors::row_name(id, kind, None, &[]);
            assert_eq!(name, id, "{id} has the name {name} in {summary}");
        }
    }
}
