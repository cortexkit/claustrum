//! The recorded calls that the desktop app builds its client from.

use std::{fs, path::Path};

use super::*;

const DIR: &str = "tests/fixtures/approver-key-v1";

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

    pin(&json!({
        "format": "approver-key-v1",
        "public_key_b64url": URL_SAFE_NO_PAD.encode(&public_key),
        "key_fingerprint": fp,
        "computer": MEMBER,
        "machine_id": MACHINE,
        "cases": record.0,
    }));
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
    let too_many = texts::card(fp, texts::automation_grants(33), None);
    for (case, text) in [
        ("refused-sign-card-one-bad-record", bad_record),
        ("refused-sign-card-digest-twice", with_list(&twice)),
        ("refused-sign-card-not-ascending", with_list(&descending)),
        ("refused-sign-card-payload-missing", missing_payload),
        ("refused-sign-card-list-of-one", one),
        ("refused-sign-card-envelope-denies", denied),
        ("refused-sign-card-33-records", too_many),
    ] {
        record.call(rig, case, SIGN, params(&text)).await;
    }
}

fn pin(samples: &Value) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR);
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
