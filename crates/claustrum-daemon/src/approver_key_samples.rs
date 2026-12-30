//! The recorded calls that the desktop app builds its client from.

use std::{fs, path::Path};

use super::*;

const DIR: &str = "tests/fixtures/approver-key-v1";
const LIFT_DIR: &str = "tests/fixtures/approver-sign-lift-v1";
const TAP_DIR: &str = "tests/fixtures/approver-tap-key-v1.1";
const TRANSFER_DIR: &str = "tests/fixtures/recovery-transfer-allow-v1";

#[derive(Default)]
struct Recorder(Vec<Value>);

impl Recorder {
    async fn call(&mut self, rig: &mut Rig, case: &str, method: &str, params: Value) -> Value {
        self.call_on(rig, case, "alfonso-desktop", DESKTOP, method, params)
            .await
    }

    async fn call_on(
        &mut self,
        rig: &mut Rig,
        case: &str,
        caller: &str,
        channel: u16,
        method: &str,
        params: Value,
    ) -> Value {
        rig.devices.lock().unwrap().calls.clear();
        let (kind, body) = rig.call_on(channel, method, params.clone()).await;
        let mut asked = rig.asked();
        assert!(asked.len() <= 1, "{case}");
        let question = asked.pop();
        self.0.push(json!({
            "case": case,
            "caller": caller,
            "request": {"method": method, "params": params},
            "question": question.as_ref().map(|question| &question["summary"]),
            "answer": question.is_some().then(|| rig.service.reply.lock().unwrap().clone()),
            "connected_devices_calls": rig.devices.lock().unwrap().calls,
            "frame": match kind {
                FrameType::Response => "Response",
                FrameType::Error => "Error",
                other => panic!("unexpected frame {other:?}"),
            },
            "body": body,
        }));
        body
    }
}

#[tokio::test]
async fn recovery_transfer_allow_pins_producer_samples() {
    use crate::recovery_transfer::approval_replay::check_readers;

    let mut record = Recorder::default();
    let mut f = TransferRig::new().await;
    let params = f.allow_params();
    let other = texts::recovery_transfer(&fingerprint(&f.public_key), "Another receiver");
    let other = json!({"statement_b64url": URL_SAFE_NO_PAD.encode(&other.statements[0])});
    let refused = record
        .call(&mut f.rig, "another-statement", TRANSFER_ALLOW, other)
        .await;
    assert_eq!(refused["result"], not_signable(Value::Null));
    let mut padded = params.clone();
    padded["statement_b64url"] =
        json!(format!("{}=", params["statement_b64url"].as_str().unwrap()));
    let refused = record
        .call(&mut f.rig, "noncanonical-base64url", TRANSFER_ALLOW, padded)
        .await;
    assert_eq!(refused["result"], not_signable(Value::Null));
    f.rig
        .answer_with(no_answer(error_codes::OPERATOR_DECLINED, "person"));
    let refused = record
        .call(&mut f.rig, "declined", TRANSFER_ALLOW, params.clone())
        .await;
    assert_eq!(refused["result"], error("operator_declined", "permanent"));
    f.rig.answer_with(no_answer(
        error_codes::OPERATOR_PRESENCE_UNAVAILABLE,
        "person",
    ));
    let refused = record
        .call(
            &mut f.rig,
            "presence-unavailable",
            TRANSFER_ALLOW,
            params.clone(),
        )
        .await;
    assert_eq!(
        refused["result"],
        error("operator_presence_unavailable", "transient")
    );
    f.rig.answer_with(yes_here());
    f.answer(Reply::RouteRefusal("elicitation_not_owner".into()));
    let refused = record
        .call(
            &mut f.rig,
            "approvals-unavailable",
            TRANSFER_ALLOW,
            params.clone(),
        )
        .await;
    assert_eq!(
        refused["result"],
        error("transfer_approvals_unavailable", "transient")
    );
    let mut ended = f.pending.clone();
    ended["state"] = json!("withdrawn");
    f.answer(Reply::Ok(ended));
    let refused = record
        .call(&mut f.rig, "ended-card", TRANSFER_ALLOW, params.clone())
        .await;
    assert_eq!(refused["result"], not_signable(Value::Null));
    f.answer(Reply::Ok(f.pending.clone()));
    let signed = record
        .call(&mut f.rig, "allowed", TRANSFER_ALLOW, params)
        .await;
    f.verified_allow(&signed["result"], NOW as u64);

    let desktop = f
        .rig
        .surface
        .recovery_transfer_peers
        .set_test_transfer_key(&TRANSFER_SCALAR);
    let roster = json!({"devices":[{"fingerprint":"34".repeat(16),"class":"phone",
        "approval_key_source":"self","direct_pairing":true,"pairing_id":"synthetic-pairing",
        "attested_by":"app_attest","approval_public_key_b64url":URL_SAFE_NO_PAD.encode(&f.public_key),
        "approval_key_fingerprint":desktop.fingerprint} ]});
    f.stand
        .set_catalog_modules(vec![json!({"module_id":"cingulate", "state":"running",
        "capabilities":{"provides":["vault-recovery-transfer/v1","served-time/v1"]}})]);
    f.stand.answer(
        support::TARGET_MODULE,
        "consent.app_features",
        Reply::Ok(json!({"apps":[{"kind":"phone","lacks":[]},{"kind":"desktop","lacks":[]}]})),
    );
    let outbound = f.rig.admin.home().outbound().unwrap();
    assert_eq!(
        wait_for_signal(check_readers(outbound, &roster, Some(desktop))).await,
        Ok(json!({"phone":true,"local_desktop":true}))
    );
    let mut feature_questions: Vec<_> = f
        .stand
        .ledger()
        .into_iter()
        .filter_map(|row| match row {
            support::Ledger::Request {
                target,
                method,
                params,
            } if method == "consent.app_features" => {
                assert_eq!(target, "cingulate");
                Some(json!({"method": method, "params": params}))
            }
            _ => None,
        })
        .collect();
    feature_questions
        .sort_by_key(|question| question["params"]["local_desktop"].as_bool().unwrap());
    assert_eq!(feature_questions.len(), 2);
    let cases = json!({
        "format": "recovery-transfer-allow-v1",
        "public_key_b64url": URL_SAFE_NO_PAD.encode(&f.public_key),
        "key_fingerprint": fingerprint(&f.public_key),
        "cases": record.0,
        "feature_questions": feature_questions,
    });
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(TRANSFER_DIR);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
    let sums = format!("{}  cases.json\n", fingerprint(bytes.as_bytes()));
    for (name, bytes) in [("cases.json", bytes), ("SHA256SUMS", sums)] {
        if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
            fs::write(dir.join(name), bytes).unwrap();
        } else {
            assert_eq!(fs::read_to_string(dir.join(name)).unwrap(), bytes);
        }
    }
}

#[tokio::test]
async fn approver_key_pins_producer_samples() {
    let mut record = Recorder::default();
    let mut rig = Rig::new(140);
    let empty = || json!({});
    record
        .call(&mut rig, "status-without-a-key", STATUS, empty())
        .await;
    let early = params(&texts::permission(&"cd".repeat(32), texts::one_bot()));
    record
        .call(&mut rig, "refused-sign-without-a-key", SIGN, early)
        .await;

    // Connected Devices can't list the key: there is none yet, as far as Alfonso can tell.
    rig.devices.lock().unwrap().refuse = Some(("fed_not_ready", Value::Null));
    record
        .call(&mut rig, "refused-create-not-ready", CREATE, empty())
        .await;
    rig.devices.lock().unwrap().refuse = None;
    rig.devices.lock().unwrap().listed = Some("ef".repeat(32));
    record
        .call(
            &mut rig,
            "refused-create-another-key-is-registered",
            CREATE,
            empty(),
        )
        .await;
    rig.devices.lock().unwrap().listed = None;
    rig.devices.lock().unwrap().refuse = Some(("fed_not_authorized", Value::Null));
    record
        .call(&mut rig, "refused-create-not-authorized", CREATE, empty())
        .await;
    rig.devices.lock().unwrap().refuse = None;
    record
        .call(&mut rig, "status-after-a-refused-create", STATUS, empty())
        .await;

    let created = record.call(&mut rig, "create", CREATE, empty()).await;
    record.call(&mut rig, "create-again", CREATE, empty()).await;
    record
        .call(&mut rig, "status-with-a-key", STATUS, empty())
        .await;
    let public_key = created["result"]["public_key_b64url"].as_str().unwrap();
    let public_key = URL_SAFE_NO_PAD.decode(public_key).unwrap();
    let fp = fingerprint(&public_key);

    let kinds = texts::every_kind(&fp);
    // Neither the vault nor Agents and Projects knows a name yet.
    let known = rig.fonsos.lock().unwrap().reply.clone();
    rig.fonsos.lock().unwrap().reply = Ok(fonso_list(&[]));
    record
        .call(
            &mut rig,
            "sign-permission-bot-without-names",
            SIGN,
            params(&kinds[0].1),
        )
        .await;
    rig.fonsos.lock().unwrap().reply = known;
    rig.add_bot();
    for (name, text) in &kinds {
        let body = record
            .call(&mut rig, &format!("sign-{name}"), SIGN, params(text))
            .await;
        verified(&body["result"], &text.input, &public_key);
    }
    record_sign_refusals(&mut record, &mut rig, &fp, &kinds).await;

    for (caller, channel) in [
        ("fed-phone", PHONE),
        ("fed-app", PAIRED_APP),
        ("direct-without-the-mark", UNMARKED),
    ] {
        for method in [STATUS, CREATE, SIGN, DELETE] {
            let params = if method == SIGN {
                params(&kinds[0].1)
            } else {
                empty()
            };
            let case = format!("not-found-{caller}-{method}");
            record
                .call_on(&mut rig, &case, caller, channel, method, params)
                .await;
        }
    }

    record.call(&mut rig, "delete", DELETE, empty()).await;
    record.call(&mut rig, "delete-again", DELETE, empty()).await;
    rig.create().await;
    rig.devices.lock().unwrap().down = true;
    record
        .call(
            &mut rig,
            "delete-while-connected-devices-is-away",
            DELETE,
            empty(),
        )
        .await;
    record
        .call(&mut rig, "status-after-delete", STATUS, empty())
        .await;

    pin(
        DIR,
        &json!({
            "format": "approver-key-v1",
            "public_key_b64url": URL_SAFE_NO_PAD.encode(&public_key),
            "key_fingerprint": fp,
            "computer": MEMBER,
            "machine_id": MACHINE,
            "cases": record.0,
        }),
    );
}

/// A lift of one deny, of several, and every refusal that a lift adds to `approver.sign`.
#[tokio::test]
async fn approver_sign_lift_pins_producer_samples() {
    let mut record = Recorder::default();
    let mut rig = Rig::new(141);
    let public_key = rig.create().await;
    let tap = rig.create_tap_key().await;
    let fp = fingerprint(&public_key);
    let at = NOW as u64;
    let three = || texts::three_denies();
    let one = || three().drain(..1).collect::<Vec<_>>();
    let mut here = texts::deny_of(4, vec![texts::no_email_to("press@example.com")]);
    here.computers = texts::DenyComputers::Listed(vec![MACHINE.into()]);
    let here = texts::denied(here, at);

    for (case, denies) in [
        ("sign-lift-one", one()),
        ("sign-lift-several", three()),
        ("sign-lift-this-computer", vec![here.clone()]),
    ] {
        let text = texts::lift(&fp, denies);
        let signed = rig.signatures().len();
        let body = record.call(&mut rig, case, SIGN, params(&text)).await;
        verified(&body["result"], &text.input, &public_key);
        assert_eq!(body["result"].as_object().unwrap().len(), 1);
        let rows = rig.signatures().split_off(signed);
        assert_eq!(rows.len(), 1, "{case}");
        assert_eq!(rows[0].payload_hash, Some(fingerprint(&text.input)));
        assert!(record.0.last().unwrap()["question"].is_string(), "{case}");
    }

    let several = texts::lift(&fp, three());
    let with = |change: &dyn Fn(&mut Vec<LiftedDocuments>)| {
        let mut text = several.clone();
        change(text.denies.as_mut().unwrap());
        text
    };
    let mut without_denies = several.clone();
    without_denies.denies = None;
    let other = texts::deny_of(2, vec![texts::no_email_to("sales@example.com")]);
    let other = texts::denied(other, at);
    let dated = |at: u64| texts::changed_lift(&fp, three(), |lift| lift.issued_at_ms = at);
    let mut with_payloads = several.clone();
    with_payloads.payloads = Some(vec![three().remove(0).payload]);
    let mut with_statement = several.clone();
    with_statement.tap_statement = Some(credentials_core::store::approver_key::tap_key_statement(
        &fp, &tap,
    ));
    let mut with_envelope = several.clone();
    with_envelope.envelope = texts::keys_and_connection(&fp).envelope;
    let mut listed = several.clone();
    texts::relist(&fp, &mut listed);
    let mut permission = texts::permission(&fp, texts::one_bot());
    permission.denies = several.denies.clone();
    let everywhere = texts::changed_lift(&fp, vec![here], |lift| {
        lift.computers = texts::Computers::Fleet;
    });
    let entry = |index: usize| json!({ "index": index });
    let nobody = || Value::Null;
    for (case, text, detail) in [
        ("denies-missing", without_denies, nobody()),
        (
            "denies-too-short",
            with(&|denies| drop(denies.pop())),
            nobody(),
        ),
        (
            "denies-too-long",
            with(&|denies| denies.push(other.clone())),
            nobody(),
        ),
        (
            "denies-in-another-order",
            with(&|denies| denies.swap(1, 2)),
            entry(1),
        ),
        (
            "another-deny-with-the-same-id",
            with(&|denies| denies[1] = other.clone()),
            entry(1),
        ),
        (
            "payload-of-another-deny",
            with(&|denies| denies[2].payload = denies[0].payload.clone()),
            entry(2),
        ),
        (
            "record-not-canonical",
            with(&|denies| denies[0].record.push(b' ')),
            entry(0),
        ),
        (
            "payload-not-canonical",
            with(&|denies| denies[0].payload.push(b' ')),
            entry(0),
        ),
        // The denies are dated one, two and three milliseconds after this moment.
        ("dated-before-a-deny", dated(at - 86_400_000 + 1), entry(1)),
        // The year 2100, which is ahead of every clock that runs this test.
        ("dated-ahead", dated(4_102_444_800_000), nobody()),
        ("other-computers-than-a-deny", everywhere, entry(0)),
        ("beside-payloads", with_payloads, nobody()),
        ("beside-an-envelope", with_envelope, nobody()),
        ("beside-a-second-key-statement", with_statement, nobody()),
        ("in-a-list", listed, nobody()),
        ("denies-beside-a-permission", permission, nobody()),
        (
            "for-another-key",
            texts::lift(&"cd".repeat(32), three()),
            nobody(),
        ),
    ] {
        let case = format!("refused-lift-{case}");
        let body = record.call(&mut rig, &case, SIGN, params(&text)).await;
        assert_eq!(body["result"], not_signable(detail), "{case}");
        assert!(record.0.last().unwrap()["question"].is_null(), "{case}");
    }
    let mut unread = params(&several);
    unread["denies"][0]
        .as_object_mut()
        .unwrap()
        .remove("payload_b64url");
    record
        .call(&mut rig, "refused-lift-invalid-params", SIGN, unread)
        .await;
    rig.answer_with(no_answer(error_codes::OPERATOR_DECLINED, "person"));
    record
        .call(&mut rig, "refused-lift-declined", SIGN, params(&several))
        .await;
    assert_eq!(rig.signatures().len(), 3);

    pin(
        LIFT_DIR,
        &json!({
            "format": "approver-sign-lift-v1",
            "public_key_b64url": URL_SAFE_NO_PAD.encode(&public_key),
            "key_fingerprint": fp,
            "computer": MEMBER,
            "machine_id": MACHINE,
            "cases": record.0,
        }),
    );
    digest_is_in_the_contract(LIFT_DIR);
}

/// Whoever copies the samples compares them with the digest in the contract.
fn digest_is_in_the_contract(dir: &str) {
    let sums = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(dir);
    let sums = fingerprint(&fs::read(sums.join("SHA256SUMS")).unwrap());
    let contract = include_str!("../../../docs/wire-contract-v1.md");
    assert!(contract.contains(&format!("`{sums}`")), "{sums}");
}

/// The second key from its making to its end, the first key's word for it, and what it signs.
#[tokio::test]
async fn approver_tap_key_pins_producer_samples() {
    let mut record = Recorder::default();
    let mut rig = Rig::new(142);
    let empty = || json!({});
    let at = NOW as u64;
    let connection = texts::one_connection;
    record
        .call(&mut rig, "status-without-a-key", TAP_STATUS, empty())
        .await;
    let early = tap_params(&"cd".repeat(32), connection(), at);
    record
        .call(&mut rig, "refused-sign-without-a-key", TAP_SIGN, early)
        .await;
    let body = record
        .call(&mut rig, "create-before-the-first-key", TAP_CREATE, empty())
        .await;
    assert!(body["result"].get("statement_b64url").is_none());

    let public_key = rig.create().await;
    let fp = fingerprint(&public_key);
    let held = record
        .call(&mut rig, "status-with-both-keys", TAP_STATUS, empty())
        .await["result"]
        .clone();
    let again = record
        .call(&mut rig, "create-again", TAP_CREATE, empty())
        .await;
    assert_eq!(again["result"], held);
    let bytes = |member: &str| {
        URL_SAFE_NO_PAD
            .decode(held[member].as_str().unwrap())
            .unwrap()
    };
    let tap_key = bytes("public_key_b64url");
    let tap = fingerprint(&tap_key);
    let statement = bytes("statement_b64url");

    let alone = ApproverText {
        input: statement.clone(),
        statements: vec![statement.clone()],
        ..ApproverText::default()
    };
    let body = record
        .call(
            &mut rig,
            "first-key-signs-the-statement",
            SIGN,
            params(&alone),
        )
        .await;
    verified(&body["result"], &statement, &public_key);
    let mut card = texts::permission(&fp, connection());
    card.tap_statement = Some(statement);
    let body = record
        .call(
            &mut rig,
            "first-key-signs-a-card-and-the-statement",
            SIGN,
            params(&card),
        )
        .await;
    assert_eq!(body["result"].as_object().unwrap().len(), 2, "{body}");

    let with_rows = |rows| {
        let mut input = connection();
        input.rows = rows;
        input
    };
    for (case, input) in [
        ("sign-a-connection", connection()),
        (
            "sign-a-website",
            with_rows(vec![texts::website_row("domain:x.test")]),
        ),
        (
            "sign-all-websites",
            with_rows(vec![texts::website_row("public")]),
        ),
    ] {
        let params = tap_params(&tap, input, at);
        let input = URL_SAFE_NO_PAD
            .decode(params["input_b64url"].as_str().unwrap())
            .unwrap();
        let body = record.call(&mut rig, case, TAP_SIGN, params).await;
        verified(&body["result"], &input, &tap_key);
        assert!(record.0.last().unwrap()["question"].is_null(), "{case}");
    }

    let mut bot = texts::one_bot();
    bot.issuer = "plexus".into();
    let mut own = connection();
    own.issuer = "claustrum".into();
    let mut keep = connection();
    keep.decision = texts::GrantDecision::KeepExisting;
    let beside = vec![connection().rows.remove(0), bot.rows[0].clone()];
    let mut spaced = tap_params(&tap, connection(), at);
    spaced["statement_b64url"] = tap_params(&tap, own.clone(), at)["statement_b64url"].clone();
    for (case, params, code) in [
        ("a-bot", tap_params(&tap, bot, at), "not_everyday"),
        (
            "one-row-of-two",
            tap_params(&tap, with_rows(beside), at),
            "not_everyday",
        ),
        (
            "for-the-vault-itself",
            tap_params(&tap, own, at),
            "not_everyday",
        ),
        (
            "for-the-first-key",
            tap_params(&fp, connection(), at),
            "text_not_signable",
        ),
        (
            "another-decision",
            tap_params(&tap, keep, at),
            "text_not_signable",
        ),
        ("another-record", spaced, "text_not_signable"),
        // The year 2100, which is ahead of every clock that runs this test.
        (
            "dated-ahead",
            tap_params(&tap, connection(), 4_102_444_800_000),
            "text_not_signable",
        ),
    ] {
        let case = format!("refused-sign-{case}");
        let body = record.call(&mut rig, &case, TAP_SIGN, params).await;
        assert_eq!(body["result"]["error"]["code"], code, "{case}");
        assert!(record.0.last().unwrap()["question"].is_null(), "{case}");
    }
    record
        .call(
            &mut rig,
            "refused-sign-invalid-params",
            TAP_SIGN,
            json!({"input_b64url":"AA"}),
        )
        .await;
    let sign = tap_params(&tap, connection(), at);
    for (caller, channel) in [
        ("fed-phone", PHONE),
        ("fed-app", PAIRED_APP),
        ("direct-without-the-mark", UNMARKED),
    ] {
        for (method, params) in [
            (TAP_STATUS, empty()),
            (TAP_CREATE, empty()),
            (TAP_SIGN, sign.clone()),
            (TAP_DELETE, empty()),
        ] {
            let case = format!("not-found-{caller}-{method}");
            record
                .call_on(&mut rig, &case, caller, channel, method, params)
                .await;
        }
    }

    record
        .call(&mut rig, "delete-the-first-key", DELETE, empty())
        .await;
    let body = record
        .call(
            &mut rig,
            "status-after-the-first-key-went",
            TAP_STATUS,
            empty(),
        )
        .await;
    assert_eq!(body["result"]["state"], "none");
    rig.create().await;
    rig.create_tap_key().await;
    record.call(&mut rig, "delete", TAP_DELETE, empty()).await;

    pin(
        TAP_DIR,
        &json!({
            "format": "approver-tap-key-v1.1",
            "approval_public_key_b64url": URL_SAFE_NO_PAD.encode(&public_key),
            "approval_key_fingerprint": fp,
            "tap_public_key_b64url": URL_SAFE_NO_PAD.encode(&tap_key),
            "tap_key_fingerprint": tap,
            "computer": MEMBER,
            "machine_id": MACHINE,
            "cases": record.0,
        }),
    );
    digest_is_in_the_contract(TAP_DIR);
}

async fn record_sign_refusals(
    record: &mut Recorder,
    rig: &mut Rig,
    fp: &str,
    kinds: &[(&str, ApproverText)],
) {
    let find = |name: &str| {
        let found = kinds.iter().find(|(kind, _)| *kind == name);
        found.unwrap().1.clone()
    };
    let one = find("permission-bot");

    let mut consent = one.clone();
    consent.input = br#"{"v":"ck-config-consent-local/v1"}"#.to_vec();
    consent.payloads = None;
    let mut wrong_digest = find("secret-once");
    wrong_digest.statements = vec![texts::delete_statement(1, false)];
    let mut missing = find("automation-three-items");
    missing.statements.pop();
    let mut swapped = find("automation-three-items");
    swapped.statements.swap(0, 1);
    let mut without_payload = one.clone();
    without_payload.payloads = None;
    for (case, text) in [
        ("refused-sign-unknown-kind", consent),
        (
            "refused-sign-for-another-key",
            texts::permission(&"cd".repeat(32), texts::one_bot()),
        ),
        ("refused-sign-wrong-digest", wrong_digest),
        ("refused-sign-missing-statement", missing),
        ("refused-sign-swapped-statements", swapped),
        ("refused-sign-without-the-payload", without_payload),
        (
            "refused-sign-statement-of-another-envelope",
            texts::envelope(
                fp,
                "ck-vault-access-envelope/v1",
                "request_id",
                texts::fleet_use_statement(
                    1,
                    &texts::web_call(Some(texts::AGENT)),
                    &texts::api_scope("api.hetzner.cloud"),
                ),
            ),
        ),
    ] {
        record.call(rig, case, SIGN, params(&text)).await;
    }
    record_card_refusals(record, rig, fp).await;
    record
        .call(
            rig,
            "refused-sign-invalid-params",
            SIGN,
            json!({"input_b64url":"AA"}),
        )
        .await;

    let placeless = {
        let mut reply = yes_here();
        reply.as_object_mut().unwrap().remove("answered_at");
        reply
    };
    let nobody = {
        let mut reply = yes_here();
        reply["interactive"] = json!(false);
        reply
    };
    let presence = error_codes::OPERATOR_PRESENCE_UNAVAILABLE;
    for (case, answer) in [
        (
            "refused-sign-declined",
            no_answer(error_codes::OPERATOR_DECLINED, "person"),
        ),
        (
            "refused-sign-account-without-password",
            no_answer(presence, "account_without_password"),
        ),
        ("refused-sign-no-answer", no_answer(presence, "timeout")),
        ("refused-sign-answer-without-its-place", placeless),
        ("refused-sign-confirmed-without-a-person", nobody),
    ] {
        rig.answer_with(answer);
        record.call(rig, case, SIGN, params(&one)).await;
    }
    rig.answer_with(yes_here());

    // The vault can't commit the audit row, so the signature doesn't leave it either.
    let sql = |sql: &str| {
        rusqlite::Connection::open(&rig.db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    };
    sql(
        "CREATE TRIGGER cut BEFORE INSERT ON audit_log WHEN NEW.op = 'approver_key_sign' \
         BEGIN SELECT RAISE(ABORT, 'cut'); END;",
    );
    record
        .call(rig, "refused-sign-store-error", SIGN, params(&one))
        .await;
    rusqlite::Connection::open(&rig.db)
        .unwrap()
        .execute_batch("DROP TRIGGER cut")
        .unwrap();
}

async fn record_card_refusals(record: &mut Recorder, rig: &mut Rig, fp: &str) {
    let card = texts::card(fp, texts::six_grants(), None);
    let list: Value = serde_json::from_slice(&card.input).unwrap();
    let digests: Vec<String> = serde_json::from_value(list["digests"].clone()).unwrap();
    let with_list = |list: &[String]| ApproverText {
        input: texts::list_text(fp, list),
        ..card.clone()
    };
    let mut twice = digests.clone();
    twice[1] = twice[0].clone();
    let mut descending = digests;
    descending.reverse();
    let mut bad_record = card.clone();
    bad_record.payloads.as_mut().unwrap().swap(2, 3);
    let mut missing_payload = card.clone();
    missing_payload.payloads.as_mut().unwrap().pop();
    let mut one = texts::permission(fp, texts::one_bot());
    texts::relist(fp, &mut one);
    let mut denied = texts::keys_and_connection(fp);
    let part = denied.envelope.as_mut().unwrap();
    let mut envelope: Value = serde_json::from_slice(&part.envelope).unwrap();
    envelope["decision"] = json!("deny");
    part.envelope = texts::jcs(&envelope);
    texts::relist(fp, &mut denied);
    let too_many = texts::card(fp, texts::automation_grants(65), None);
    for (case, text) in [
        ("refused-sign-card-one-bad-record", bad_record),
        ("refused-sign-card-digest-twice", with_list(&twice)),
        ("refused-sign-card-not-ascending", with_list(&descending)),
        ("refused-sign-card-payload-missing", missing_payload),
        ("refused-sign-card-list-of-one", one),
        ("refused-sign-card-envelope-denies", denied),
        ("refused-sign-card-65-records", too_many),
    ] {
        record.call(rig, case, SIGN, params(&text)).await;
    }
}

fn pin(dir: &str, samples: &Value) {
    let dir = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join(dir);
    let bytes = format!("{}\n", serde_json::to_string_pretty(samples).unwrap());
    let readme = fs::read(dir.join("README.md")).unwrap();
    let sums = format!(
        "{}  README.md\n{}  samples.json\n",
        fingerprint(&readme),
        fingerprint(bytes.as_bytes())
    );
    if std::env::var_os("CK_EMIT_SECRET_VECTORS").is_some() {
        fs::write(dir.join("samples.json"), bytes).unwrap();
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        assert_eq!(fs::read_to_string(dir.join("samples.json")).unwrap(), bytes);
        assert_eq!(fs::read_to_string(dir.join("SHA256SUMS")).unwrap(), sums);
    }
}
