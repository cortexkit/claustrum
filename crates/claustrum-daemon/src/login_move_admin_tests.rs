//! The person's operation, from the desktop's frame or the signed admin route to the other
//! vault and back.

use super::*;
use crate::federation::login_move::tests::{
    hold_vault, login, member, serve, Fault, Net, StubAdapter, Vault, ID,
};
use crate::federation::login_move::RouteStub;
use crate::operator_confirmation::{confirmed, refused as declined, StandIn};
use crate::operator_op_tests::Rig;
use credentials_core::audit::{AuditCtx, AuditOp};
use credentials_core::settings::SafetySettings;
use credentials_core::store::{
    mint_handle, EncryptedStore, GrantOperation, LoginMoveBody, SelectorKind,
};
use credentials_core::test_support::TestTempDir;

const READY: &str = "federation.login_move_ready";
const TAKE: &str = "federation.login_move_take";
const CANCEL: &str = "federation.login_move_cancel";

/// The desktop app of vault `a`, over the same store as in `net`.
async fn desktop(net: &Net) -> Rig {
    desktop_with_routes(net, net.routes(&member('a'))).await
}

async fn desktop_with_routes(net: &Net, routes: RouteStub) -> Rig {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let root = TestTempDir::new(format!(
        "login-move-admin-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let vault = net.vault('a');
    let rig = Rig::from_store(
        Arc::clone(vault.store()),
        net.root.join("a").join("store.db"),
        root,
        vec![Arc::new(StubAdapter(Arc::clone(&net.provider)))],
    );
    assert!(rig.admin.login_moves.attach_route_stub(routes));
    rig.bind_desktop().await;
    rig
}

fn body(frame: &crate::Frame) -> Value {
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    reply["result"].clone()
}

async fn ask(rig: &Rig, op: Value) -> Value {
    body(&rig.request("operator.op", op).await)
}

fn move_to(to: &str) -> Value {
    json!({ "op": "admin.login_move", "v": 2, "credential_id": ID, "to": to })
}

fn cancel() -> Value {
    json!({ "op": "admin.login_move_cancel", "v": 2, "credential_id": ID })
}

fn careful(store: &EncryptedStore) {
    store.record_safety_raises(SafetySettings::STRICT).unwrap();
}

fn row(rig: &Rig) -> Value {
    let (listed, _) = crate::connectors::list(&rig.store, 0).unwrap();
    let rows = listed["rows"].as_array().unwrap();
    rows.iter().find(|row| row["id"] == ID).unwrap().clone()
}

#[tokio::test]
async fn the_app_moves_a_login_by_the_computers_name_and_the_list_follows() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    let asked = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    assert!(row(&rig).get("moving").is_none());

    net.fail_next(TAKE, [Fault::LoseCall]);
    let reply = ask(&rig, move_to("mac studio")).await;
    assert_eq!(reply["state"], "moving");
    assert_eq!(reply["code"], "home_unreachable");
    assert_eq!(reply["to"], member('b'));
    let listed = row(&rig)["moving"].clone();
    assert_eq!(listed["to"], member('b'));
    assert!(listed["since_ms"].as_i64().unwrap() > 0);

    // The same request goes on with the same move.
    let again = ask(&rig, move_to(&member('b'))).await;
    assert_eq!(again["state"], "moved");
    assert_eq!(again["move_id"], reply["move_id"]);
    let copy = row(&rig);
    assert!(copy.get("moving").is_none());
    assert_eq!(copy["home_computer"], member('b'));
    assert!(asked.requests.lock().unwrap().is_empty(), "nobody is asked");
    let audit = rig.store.read_audit(None).unwrap();
    let begun = audit.iter().find(|entry| entry.op == "login_move_out");
    assert_eq!(begun.unwrap().actor, "operator_app:alfonso-desktop");
}

#[tokio::test]
async fn careful_asks_with_the_computers_name_and_a_no_changes_nothing() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    careful(&rig.store);
    let asked = StandIn::attach(
        &rig.admin,
        Ok(declined("operator_declined", json!({"reason":"person"}))),
        None,
    );
    let reply = ask(&rig, move_to("Mac Studio")).await;
    assert_eq!(reply["error"]["class"], "permanent", "{reply}");
    assert!(rig.store.open_login_moves().unwrap().is_empty());
    assert_eq!(net.count(TAKE), 0);

    asked.set_reply(Ok(confirmed()));
    assert_eq!(ask(&rig, move_to("Mac Studio")).await["state"], "moved");
    let summaries: Vec<_> = asked
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|request| request.summary.clone())
        .collect();
    let question = "Let Mac Studio renew the sign-in work from now on?";
    assert_eq!(summaries, [question, question]);
    crate::operator_admission::assert_portable_summary(question);
}

#[test]
fn the_question_stays_readable_with_long_and_missing_names() {
    assert_eq!(
        question("oauth:claude-work", None, true),
        "Let another computer renew the sign-in claude-work from now on?"
    );
    let long = question(
        &format!("oauth:{}", "x".repeat(400)),
        Some(&"n".repeat(400)),
        false,
    );
    crate::operator_admission::assert_portable_summary(&long);
    assert!(long.ends_with(" from now on?"));
}

/// Everything that stands in the way is said before the person is asked, and nothing has
/// started then.
#[tokio::test]
async fn an_impossible_move_is_refused_before_the_question() {
    let net = Net::with_login(&['a', 'b', 'c']);
    let rig = desktop(&net).await;
    careful(&rig.store);
    let asked = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let code = async |op: Value| ask(&rig, op).await["error"]["code"].clone();

    assert_eq!(code(move_to("Tower")).await, "computer_not_found");
    net.names
        .lock()
        .unwrap()
        .insert(member('c'), "MAC STUDIO".into());
    assert_eq!(code(move_to("Mac Studio")).await, "computer_name_ambiguous");
    let off = (member('a'), member('b'));
    net.switched_off.lock().unwrap().push(off);
    let refused = ask(&rig, move_to(&member('b'))).await;
    assert_eq!(refused["error"]["code"], "login_move_own_sharing_off");
    assert_eq!(
        refused["error"]["message"],
        "This computer doesn't share its sign-ins with that one. Turn that on first."
    );
    net.switched_off.lock().unwrap().clear();
    net.fail_next(READY, [Fault::Refuse("fed_not_exposed")]);
    assert_eq!(code(move_to(&member('b'))).await, "vault_update_needed");
    assert_eq!(code(cancel()).await, "login_move_not_found");

    let handle = mint_handle().unwrap();
    rig.store
        .put_handle_hash(&handle.hash, ID, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    let asked_before = net.count(READY);
    assert_eq!(
        code(move_to(&member('b'))).await,
        "login_move_handles_exist"
    );
    assert_eq!(net.count(READY), asked_before);

    assert!(asked.requests.lock().unwrap().is_empty());
    assert!(rig.store.open_login_moves().unwrap().is_empty());
    let mut op = move_to(&member('b'));
    op["drop_handles"] = json!(true);
    assert_eq!(ask(&rig, op).await["state"], "moved");
    assert_eq!(asked.requests.lock().unwrap().len(), 1);
}

/// No vault can renew a one-year token, so the question doesn't say "renew".
#[tokio::test]
async fn a_sign_in_that_cannot_be_renewed_moves_and_the_question_says_hold() {
    let net = Net::with_token(&['a', 'b']);
    let rig = desktop(&net).await;
    careful(&rig.store);
    let asked = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    assert_eq!(ask(&rig, move_to("Mac Studio")).await["state"], "moved");
    let question = asked.requests.lock().unwrap()[0].summary.clone();
    assert_eq!(
        question,
        "Let Mac Studio hold the sign-in work from now on?"
    );
    crate::operator_admission::assert_portable_summary(&question);
    assert_eq!(row(&rig)["home_computer"], member('b'));
}

/// The person learns why, before any question and before the other computer is asked.
#[tokio::test]
async fn a_sign_in_that_has_ended_is_refused_with_the_reason() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    careful(&rig.store);
    let asked = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let mut devin = login("", crate::federation::transfer::wall_now_ms() - 1);
    devin.refresh_adapter = Some("devin".into());
    rig.store.create("oauth:devin", &devin).unwrap();
    let mut op = move_to("Mac Studio");
    op["credential_id"] = json!("oauth:devin");
    let why = "Sign in again before you move this sign-in.";
    assert_eq!(
        ask(&rig, op.clone()).await,
        json!({ "error": {
            "code": "needs_reauth", "class": "auth_required", "message": why,
        }})
    );
    let params = rig.signed_admin_params(&op).await;
    let frame = rig.request(crate::OP_ADMIN_OP, params).await;
    let refused = String::from_utf8(frame.body.to_vec()).unwrap();
    assert!(
        refused.contains(&format!("needs_reauth/auth_required: {why}")),
        "{refused}"
    );
    assert!(asked.requests.lock().unwrap().is_empty());
    assert_eq!(net.count(READY), 0);
}

#[tokio::test]
async fn replacement_ready_refusal_names_the_other_computer() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    hold_vault(&net, 'b');

    let op = move_to("Mac Studio");
    let why = "The other computer can't take this sign-in now.";
    assert_eq!(
        ask(&rig, op.clone()).await,
        json!({ "error": {
            "code": "needs_reauth", "class": "auth_required", "message": why,
        }})
    );
    let params = rig.signed_admin_params(&op).await;
    let frame = rig.request(crate::OP_ADMIN_OP, params).await;
    let refused = String::from_utf8(frame.body.to_vec()).unwrap();
    assert!(
        refused.contains(&format!("needs_reauth/auth_required: {why}")),
        "{refused}"
    );
    assert_eq!(net.count(TAKE), 0);
}

#[tokio::test]
async fn replacement_at_begin_and_at_prepare_both_explain_the_local_refusal() {
    for (state, why) in [
        (
            "replaced",
            "This computer was replaced. Keep it as a new computer before signing in again.",
        ),
        ("kept", "Sign in again on this computer."),
    ] {
        let net = Net::with_login(&['a', 'b']);
        let routes = net.routes(&member('a'));
        let file = net.root.join("a").join("store.db");
        let ready = AtomicU64::new(0);
        let rig = desktop_with_routes(
            &net,
            Arc::new(move |route, request| {
                // The second ready checks the destination again just before the move begins.
                let before_begin =
                    request["method"] == READY && ready.fetch_add(1, Ordering::Relaxed) == 1;
                let reply = routes(route, request);
                let file = file.clone();
                Box::pin(async move {
                    let reply = reply.await;
                    if before_begin {
                        assert_eq!(reply.as_ref().unwrap()["ready"], true);
                        let db = rusqlite::Connection::open(file).unwrap();
                        db.execute(
                            "INSERT INTO replacement_ledger (id, at_ms, original_state, state) \
                         VALUES ('dddddddddddddddddddddddddddddddd', 10, 'replaced', ?1)",
                            [state],
                        )
                        .unwrap();
                        db.execute(
                            "INSERT INTO replacement_sign_in_fence (sign_in_id) \
                         SELECT COALESCE(sign_in_id, incarnation) FROM credentials \
                         WHERE credential_id = ?1",
                            [ID],
                        )
                        .unwrap();
                    }
                    reply
                })
            }),
        )
        .await;
        let expected = json!({ "error": {
            "code": "needs_reauth", "class": "auth_required", "message": why,
        }});
        assert_eq!(ask(&rig, move_to("Mac Studio")).await, expected);
        assert_eq!(net.count(READY), 2);
        assert!(rig.store.open_login_moves().unwrap().is_empty());
        assert_eq!(ask(&rig, move_to("Mac Studio")).await, expected);
        assert_eq!(net.count(READY), 2, "prepare already has the local answer");
        assert_eq!(net.count(TAKE), 0);
    }
}

/// The login leaves for good between the moment a program's read found it here and the
/// moment the token is read. The login isn't gone, and the next read asks its new home.
#[tokio::test]
async fn a_local_read_that_the_move_overtakes_is_told_to_come_back() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    rig.store
        .create_read_grant_audited(
            "reserved",
            "entorhinal",
            SelectorKind::Exact,
            ID,
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let store = Arc::clone(&rig.store);
    rig.surface.set_incarnation_hook("admitted", move || {
        let move_id = "a".repeat(32);
        let new = NewLoginMove {
            move_id: &move_id,
            credential_id: ID,
            to: &member('b'),
            drop_handles: false,
        };
        store.begin_login_move_audited(&new, "operator").unwrap();
        assert!(store.finish_login_move_audited(&move_id, "pair:1").unwrap());
    });
    let caller = crate::federation::ingress::ScopedCaller::hand_only(Some(Principal::Reserved {
        module_id: "entorhinal".into(),
    }));
    let params = serde_json::from_value(json!({ "credential_id": ID })).unwrap();
    let answer = serde_json::to_value(rig.surface.get_scoped(&caller, &params).await).unwrap();
    assert_eq!(answer["error"]["code"], "credential_moving", "{answer}");
    assert_eq!(answer["error"]["class"], "transient");
}

#[tokio::test]
async fn edits_from_an_open_page_wait_for_the_end_of_the_move() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    let plan = json!({"op":"admin.set_plan", "v":2,"credential_id":ID,"plan_tier":"pro"});
    let clear = json!({"op":"admin.clear_condition", "v":1,"credential_id":ID});
    assert!(row(&rig).get("moving").is_none());
    net.fail_next(TAKE, [Fault::LoseCall]);
    assert_eq!(ask(&rig, move_to("Mac Studio")).await["state"], "moving");
    for edit in [plan.clone(), clear.clone()] {
        let reply = ask(&rig, edit).await;
        assert_eq!(reply["error"]["code"], "credential_moving", "{reply}");
        assert_eq!(reply["error"]["class"], "transient");
    }
    assert_eq!(ask(&rig, cancel()).await["state"], "cancelled");
    assert_eq!(ask(&rig, plan).await["plan_tier"], "pro");
    assert_eq!(ask(&rig, clear).await["cleared"], false);
}

#[tokio::test]
async fn the_app_stops_a_move_and_hears_when_it_is_too_late() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    net.fail_next(TAKE, [Fault::LoseCall]);
    ask(&rig, move_to("Mac Studio")).await;
    net.fail_next(CANCEL, [Fault::LoseCall]);
    assert_eq!(ask(&rig, cancel()).await["state"], "moving");
    assert_eq!(ask(&rig, cancel()).await["state"], "cancelled");
    net.fail_next(TAKE, [Fault::LoseAnswer]);
    ask(&rig, move_to("Mac Studio")).await;
    assert_eq!(ask(&rig, cancel()).await["state"], "moved");
}

/// `ck auth move` comes in here, signed with the key that only the vault's owner has.
#[tokio::test]
async fn the_signed_route_moves_a_login_too_and_names_a_refusal_in_words() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    let run = async |op: Value| {
        let params = rig.signed_admin_params(&op).await;
        let frame = rig.request(crate::OP_ADMIN_OP, params).await;
        serde_json::from_slice::<Value>(&frame.body).unwrap()
    };
    let refused = run(move_to("Tower")).await.to_string();
    assert!(
        refused.contains("computer_not_found/permanent: None of your computers has that name."),
        "{refused}"
    );
    let moved = run(move_to("Mac Studio")).await;
    assert_eq!(moved["result"]["state"], "moved", "{moved}");
}

/// Sending a saved key gives another computer the key itself, so it asks as a move does.
#[tokio::test]
async fn careful_asks_before_a_key_is_sent_to_another_computer() {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    let send = json!({ "op": "admin.transfer_send", "v": 2, "credential_id": "apikey:groq",
        "to": member('b') });
    let run = async || {
        let params = rig.signed_admin_params(&send).await;
        let frame = rig.request(crate::OP_ADMIN_OP, params).await;
        String::from_utf8(frame.body.to_vec()).unwrap()
    };
    let person = StandIn::attach(
        &rig.admin,
        Ok(declined("operator_declined", json!({"reason":"person"}))),
        None,
    );
    let reply = run().await;
    assert!(!reply.contains("approval_declined"), "{reply}");
    assert!(person.requests.lock().unwrap().is_empty());

    careful(&rig.store);
    let reply = run().await;
    assert!(reply.contains("approval_declined/permanent"), "{reply}");
    let question = person.requests.lock().unwrap()[0].summary.clone();
    assert_eq!(question, "Give Mac Studio its own copy of apikey:groq?");
    crate::operator_admission::assert_portable_summary(&question);

    person.set_reply(Ok(confirmed()));
    let reply = run().await;
    assert!(!reply.contains("approval_"), "{reply}");
    assert_eq!(person.requests.lock().unwrap().len(), 2);
}

// ---- recorded samples ---------------------------------------------------------------------

/// Replace what differs from run to run, so that the file shows the shape and stays the same.
fn settle(value: &mut Value, ids: &mut Vec<String>) {
    match value {
        Value::Object(fields) => {
            for (name, field) in fields {
                match name.as_str() {
                    "since_ms" | "added_at_ms" | "expires_at_ms" | "token_ends_at_ms"
                        if field.is_i64() || field.is_u64() =>
                    {
                        *field = json!(1_800_000_000_000_i64)
                    }
                    "enc" | "ciphertext" => *field = json!("<base64>"),
                    "recipient_key_id" => *field = json!("<key id>"),
                    "move_id" | "sign_in_id" | "incarnation" => {
                        let id = field.as_str().unwrap().to_owned();
                        let known = ids.iter().position(|known| *known == id);
                        let index = known.unwrap_or_else(|| {
                            ids.push(id);
                            ids.len() - 1
                        });
                        *field = json!(format!("{:032x}", index + 1));
                    }
                    "aad" if field.is_string() => {
                        let mut aad = serde_json::from_str(field.as_str().unwrap()).unwrap();
                        settle(&mut aad, ids);
                        *field = json!(aad.to_string());
                    }
                    _ => settle(field, ids),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|item| settle(item, ids)),
        _ => {}
    }
}

fn seal(from: &Vault, to: &Vault, body: &LoginMoveBody, aad: &str) -> (String, String) {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use credentials_core::kem;
    let pem = |vault: &Vault| {
        let key = vault.store().get(VAULT_TRANSFER_ID).unwrap();
        String::from_utf8(key.payload.expose().to_vec()).unwrap()
    };
    let (receiver, _) = kem::public_half(&pem(to)).unwrap();
    let (enc, ciphertext) = kem::seal_auth(
        &pem(from),
        &receiver,
        &serde_json::to_vec(body).unwrap(),
        crate::federation::login_move::LOGIN_MOVE_INFO,
        aad.as_bytes(),
    )
    .unwrap();
    (STANDARD.encode(enc), STANDARD.encode(ciphertext))
}

async fn call_samples() -> Vec<Value> {
    let mut samples = Vec::new();
    let mut add = |name: &str, method: &str, params: &Value, reply: Value| {
        samples.push(json!({
            "name": name, "method": method, "params": params, "reply": reply,
        }));
    };
    let ready = json!({ "credential_id": ID, "refresh_adapter": "stub" });
    let from = member('a');

    let net = Net::with_login(&['a', 'b']);
    let b = net.vault('b');
    add(
        "ready",
        READY,
        &ready,
        serve(&b, &from, READY, &ready).await,
    );
    let stranger = serve(&b, &member('c'), READY, &ready).await;
    add("ready_not_paired_or_not_shared", READY, &ready, stranger);
    let unknown = json!({ "credential_id": ID, "refresh_adapter": "newer" });
    let reply = serve(&b, &from, READY, &unknown).await;
    add("ready_unknown_provider", READY, &unknown, reply);
    let missing = json!({ "credential_id": "oauth:other", "refresh_adapter": "stub" });
    let reply = serve(&b, &from, READY, &missing).await;
    add("ready_no_copy", READY, &missing, reply);
    b.store()
        .create("oauth:own", &login("own", 1_800_000_000_000))
        .unwrap();
    let own = json!({ "credential_id": "oauth:own", "refresh_adapter": "stub" });
    let reply = serve(&b, &from, READY, &own).await;
    add("ready_own_sign_in", READY, &own, reply);

    net.fail_next(TAKE, [Fault::LoseCall]);
    let rig = desktop(&net).await;
    ask(&rig, move_to(&member('b'))).await;
    let take = net.last_params(TAKE);
    let mut damaged = take.clone();
    let mut aad: Value = serde_json::from_str(take["aad"].as_str().unwrap()).unwrap();
    aad["receiver"] = json!(member('c'));
    damaged["aad"] = json!(aad.to_string());
    let reply = serve(&b, &from, TAKE, &damaged).await;
    add("take_not_for_this_vault", TAKE, &damaged, reply);
    add("take", TAKE, &take, serve(&b, &from, TAKE, &take).await);
    add(
        "take_again",
        TAKE,
        &take,
        serve(&b, &from, TAKE, &take).await,
    );
    let stop = json!({ "move_id": aad["move_id"] });
    let reply = serve(&b, &from, CANCEL, &stop).await;
    add("cancel_too_late", CANCEL, &stop, reply);

    let net = Net::with_login(&['a', 'b']);
    let (a, b) = (net.vault('a'), net.vault('b'));
    net.fail_next(TAKE, [Fault::LoseCall]);
    let rig = desktop(&net).await;
    let reply = ask(&rig, move_to(&member('b'))).await;
    let mut newer = a
        .store()
        .login_move_body(reply["move_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    newer.v += 1;
    let mut take = net.last_params(TAKE);
    let (enc, ciphertext) = seal(&a, &b, &newer, take["aad"].as_str().unwrap());
    take["enc"] = json!(enc);
    take["ciphertext"] = json!(ciphertext);
    let reply = serve(&b, &from, TAKE, &take).await;
    add("take_of_a_newer_format", TAKE, &take, reply);
    net.sql('b', "DELETE FROM remote_record_categories");
    let reply = serve(&b, &from, READY, &ready).await;
    add("ready_sharing_leaves_this_one_out", READY, &ready, reply);
    net.sql('b', "UPDATE credentials SET state = 'corrupt'");
    let reply = serve(&b, &from, READY, &ready).await;
    add("ready_without_a_key", READY, &ready, reply);

    let net = Net::with_login(&['a', 'b']);
    let b = net.vault('b');
    net.fail_next(TAKE, [Fault::LoseCall]);
    let rig = desktop(&net).await;
    ask(&rig, move_to(&member('b'))).await;
    let take = net.last_params(TAKE);
    let aad: Value = serde_json::from_str(take["aad"].as_str().unwrap()).unwrap();
    let stop = json!({ "move_id": aad["move_id"] });
    add(
        "cancel",
        CANCEL,
        &stop,
        serve(&b, &from, CANCEL, &stop).await,
    );
    let reply = serve(&b, &from, TAKE, &take).await;
    add("take_after_cancel", TAKE, &take, reply);
    b.store().reconcile_vault_sharing_audited(&[]).unwrap();
    let reply = serve(&b, &from, CANCEL, &stop).await;
    add("cancel_not_paired_or_not_shared", CANCEL, &stop, reply);
    samples
}

async fn operator_samples() -> (Vec<Value>, Value, Value) {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    careful(&rig.store);
    let asked = StandIn::attach(&rig.admin, Ok(confirmed()), None);
    let mut samples = Vec::new();
    let mut run = async |name: &str, op: Value| {
        asked.requests.lock().unwrap().clear();
        let reply = ask(&rig, op.clone()).await;
        let mut sample = json!({ "name": name, "params": op, "reply": reply });
        if let Some(request) = asked.requests.lock().unwrap().first() {
            sample["question"] = json!(request.summary);
        }
        samples.push(sample);
    };
    run("unknown_computer", move_to("Tower")).await;
    net.fail_next(READY, [Fault::Refuse("fed_not_exposed")]);
    run("older_vault", move_to("Mac Studio")).await;
    net.fail_next(READY, [Fault::Refuse("fed_partition")]);
    run("computer_away", move_to("Mac Studio")).await;
    asked.set_reply(Ok(declined(
        "operator_declined",
        json!({"reason":"person"}),
    )));
    run("declined", move_to("Mac Studio")).await;
    asked.set_reply(Ok(confirmed()));
    net.fail_next(TAKE, [Fault::LoseCall]);
    run("on_its_way", move_to("Mac Studio")).await;
    let moving = row(&rig);
    run("stopped", cancel()).await;
    run("nothing_to_stop", cancel()).await;
    run("moved", move_to(&member('b'))).await;
    run("moved_already", move_to(&member('b'))).await;

    let published = net.published('b', 'a');
    assert_eq!(published.len(), 1);
    (samples, moving, published[0].clone())
}

/// What the other computer opens. The tokens are made up.
async fn sealed_sample() -> Value {
    let net = Net::with_login(&['a', 'b']);
    let rig = desktop(&net).await;
    net.fail_next(TAKE, [Fault::LoseCall]);
    let reply = ask(&rig, move_to(&member('b'))).await;
    let move_id = reply["move_id"].as_str().unwrap();
    let body = rig.store.login_move_body(move_id).unwrap().unwrap();
    json!({
        "info": std::str::from_utf8(crate::federation::login_move::LOGIN_MOVE_INFO).unwrap(),
        "body": body,
    })
}

#[tokio::test]
async fn login_move_samples_match_the_recorded_file() {
    let (operator, connectors_row, list_row) = operator_samples().await;
    let mut samples = json!({
        "v": "login-move-v1",
        "calls": call_samples().await,
        "sealed_login": sealed_sample().await,
        "operator_op": operator,
        "connectors_list_row": connectors_row,
        "published_login_row": list_row,
    });
    settle(&mut samples, &mut Vec::new());
    let mut text = serde_json::to_string_pretty(&samples).unwrap();
    text.push('\n');
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../credentials-module/tests/vectors/login-move-v1/vectors.json");
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &text).unwrap();
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}
