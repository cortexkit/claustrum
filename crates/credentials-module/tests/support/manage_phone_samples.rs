//! Producer for the `manage-phone-v1` sample set: for every `manage.*` operation, the
//! request, its success reply, each refusal the phone can get and the confirmation the
//! phone is asked, all recorded from the real handler. The README beside the samples
//! says who reads them and how to regenerate them.

use std::path::Path;

use subc_protocol::{Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use tokio::sync::mpsc;

use super::sync_fixture::{apply_copy, apply_copy_generation, assert_no_material, KEY_ID};
use super::*;

const SET: &str = "manage-phone-v1";
/// Recorded in place of every real row incarnation, which a fresh vault draws at random.
const INCARNATION: &str = "<incarnation>";
/// An incarnation no row in the fixture has.
const STALE: &str = "00000000000000000000000000000000";
const ABSENT: &str = "apikey:manage-absent";
const ROW_OPS: [&str; 6] = [
    LOGOUT,
    REMOVE,
    REACTIVATE,
    SET_PLAN,
    SET_CHARGE_BASIS,
    CLEAR_CONDITION,
];

/// Every case recorded so far, by operation, and the real incarnations to replace.
#[derive(Default)]
struct Recorder {
    ops: Map<String, Value>,
    incarnations: Vec<String>,
}

impl Recorder {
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

/// The refusals the handler gives before it reads the body (steps 2 to 5 in
/// `manage_phone.rs`): a caller that is not a phone, the pairing roster unread or
/// missing the phone, a build mark other than production, and sync not ready. `body`
/// is a request the phone would otherwise be served.
async fn record_admission(record: &mut Recorder, rig: &Rig, op: &str, body: &Value) {
    let paired = phone();
    let app = PhoneCaller {
        class: ApproverClass::App,
        ..phone()
    };
    let development = PhoneCaller {
        peer_build: Some("development".into()),
        ..phone()
    };
    let mut unpaired = roster();
    unpaired["devices"] = json!([]);
    let cases: [(&str, &str, &PhoneCaller, RosterReply, &str); 4] = [
        (
            "not_found.caller",
            "A fed-app: approver is paired like a phone but is not a phone.",
            &app,
            Ok(roster()),
            "not_found",
        ),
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
    rig.store.record_secrets_sync(false).unwrap();
    let given = "This computer's secrets_sync is off.";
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
/// charge-basis vault is at Careful, where its change asks the phone.
async fn record_row(record: &mut Recorder, op: &'static str, seed: u8) {
    let rig = rig(seed);
    if op == SET_CHARGE_BASIS {
        Level::Careful.apply(&rig.store);
    }
    let incarnation = record.remember(&key(&rig.store));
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
    if op != SET_PLAN {
        record_confirm_refusals(record, &rig, op, &body).await;
    }
    assert_eq!(
        audit_len(&rig.store),
        before,
        "{op}: no refusal changed anything"
    );

    let (name, given) = if op == SET_CHARGE_BASIS {
        (
            "success.confirmed",
            "At Careful, subscription_included asks the phone, which confirms.",
        )
    } else if op == SET_PLAN {
        (
            "success",
            "A key held on this computer; no level asks the phone.",
        )
    } else {
        (
            "success",
            "A key held on this computer; the phone confirms.",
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

/// The reviewed set the phone read for the synced key.
fn reviewed(store: &EncryptedStore) -> Value {
    serde_json::to_value(store.sync_items_for("credential", KEY_ID).unwrap()).unwrap()
}

/// An operation that takes a reviewed set, on a key that sync shares with other
/// computers: the set missing, stale and naming an unresolved same-name choice.
async fn record_reviewed_set(record: &mut Recorder, op: &'static str, seed: u8) {
    let synced = rig(seed);
    apply_copy(&synced.store, 0);
    let incarnation = record.remember(&local_incarnation(&synced.store, KEY_ID));
    let body = row_body(op, KEY_ID, &incarnation);
    let given = "The key is synced and the body has no items.";
    let case = from_phone(&synced, given, op, body.clone()).await;
    record.refusal(op, "invalid_params.items", "invalid_params", case);
    let mut reviewed_body = body;
    reviewed_body["items"] = reviewed(&synced.store);
    let given = if op == REMOVE {
        "A synced key with the reviewed set the phone read; the phone confirms."
    } else {
        "A synced key with the reviewed set the phone read."
    };
    let case = from_phone(&synced, given, op, reviewed_body).await;
    record.success(op, "success.synced", case);

    let stale = rig(seed + 1);
    apply_copy(&stale.store, 0);
    let items = reviewed(&stale.store);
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
    body["items"] = reviewed(&conflict.store);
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
    let incarnation = record.remember(&key(&rig.store));
    let given = "At Open, a charge-basis change applies without asking the phone.";
    let body = row_body(SET_CHARGE_BASIS, ID, &incarnation);
    let case = from_phone(&rig, given, SET_CHARGE_BASIS, body).await;
    record.success(SET_CHARGE_BASIS, "success", case);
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
    let (writer, mut replies) = mpsc::channel(1);
    let frame = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        1,
        1,
        1,
        serde_json::to_vec(&json!({"method":method, "params":params})).unwrap(),
    )
    .unwrap();
    crate::dispatch_route_request(frame, &writer, &rig.surface, &rig.admin, caller, None)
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
    let not_found = json!({"frame":"Response", "body":crate::uniform_not_found()});
    assert_eq!(desktop, not_found);
    assert_eq!(app, not_found);
    assert_eq!(
        phone_route["body"]["result"]["error"]["code"],
        "pairing_unavailable"
    );
    json!({
        "desktop": {
            "given": "Desktop's own route, bound as the trusted desktop app.",
            "request": request,
            "reply": desktop,
        },
        "fed_app": {
            "given": "A fed-app: approver route.",
            "request": request,
            "reply": app,
        },
        "phone": {
            "given": "A production phone route on a daemon with no Callosum client.",
            "request": request,
            "reply": phone_route,
        },
    })
}

/// The manifest entry and title of each operation, as Connected Devices lists them.
fn manifest_entries() -> Value {
    let declared = with_operations(Vec::new());
    assert_eq!(declared.len(), TITLES.len());
    declared
        .iter()
        .zip(TITLES)
        .map(|(operation, (name, title))| {
            assert_eq!(operation.name, name);
            let mut entry = serde_json::to_value(operation).unwrap();
            entry["title"] = json!(title);
            entry
        })
        .collect()
}

/// Replace every real incarnation, wherever it appears, with [`INCARNATION`].
fn scrub(value: &mut Value, incarnations: &[String]) {
    match value {
        Value::String(text) if incarnations.contains(text) => *text = INCARNATION.into(),
        Value::Array(items) => items.iter_mut().for_each(|item| scrub(item, incarnations)),
        Value::Object(members) => members
            .values_mut()
            .for_each(|member| scrub(member, incarnations)),
        _ => {}
    }
}

/// Compare `files` with the sample directory, or write them when
/// `CK_EMIT_SECRET_VECTORS=1`, and the same for their `SHA256SUMS`.
fn pin(files: &[(&str, &[u8])]) {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(SET);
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
    record_revoke_grant(&mut record, 171).await;
    record_sync_resolve(&mut record, 172).await;
    assert_eq!(record.ops.len(), OPS.len());

    let mut corpus = json!({
        "v": "ck-manage-phone-samples/v1",
        "manifest": manifest_entries(),
        "routes": record_routes().await,
        "ops": record.ops,
    });
    scrub(&mut corpus, &record.incarnations);
    let bytes = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    assert_no_material(&bytes);
    assert!(!bytes.contains(std::str::from_utf8(KEY_CANARY).unwrap()));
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
