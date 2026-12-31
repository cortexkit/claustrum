use super::*;

use crate::recovery_import_route::IMPORT;
use std::time::Duration;

const KEY_VECTOR: &str =
    include_str!("../../../credentials-core/tests/vectors/recovery-key-v1/vectors.json");
const PASSKEY_VECTOR: &str =
    include_str!("../../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json");
const JOIN: &str = "Use the recovery key from your other computers";
const REPLACE: &str = "Replace the recovery key with the one from your other computers";
const REPLACE_UNREADABLE: &str =
    "Replace the unreadable recovery key with the one from your other computers";

struct Inputs {
    key: Value,
    passkey: Value,
}

impl Inputs {
    fn new() -> Self {
        Self {
            key: serde_json::from_str(KEY_VECTOR).unwrap(),
            passkey: serde_json::from_str(PASSKEY_VECTOR).unwrap(),
        }
    }

    fn id(&self) -> &str {
        self.key["outputs"]["recovery_key_id"].as_str().unwrap()
    }

    fn words(&self) -> Value {
        json!({"expect_id": self.id(), "words": self.key["outputs"]["words"]})
    }

    fn password(&self) -> Value {
        json!({
            "expect_id": self.id(),
            "password_file_b64url": URL_SAFE_NO_PAD.encode(hex(&self.key["outputs"]["export_file_hex"])),
            "password": String::from_utf8(hex(&self.key["inputs"]["password_utf8_hex"])).unwrap(),
        })
    }

    fn passkey(&self) -> Value {
        assert_eq!(self.passkey["outputs"]["recovery_key_id"], self.id());
        json!({
            "expect_id": self.id(),
            "passkey_file_b64url": URL_SAFE_NO_PAD.encode(hex(&self.passkey["outputs"]["file_hex"])),
            "prf_output_b64url": URL_SAFE_NO_PAD.encode(hex(&self.passkey["inputs"]["prf_output_hex"])),
        })
    }
}

fn hex(value: &Value) -> Vec<u8> {
    let hex = value.as_str().unwrap();
    assert!(hex.is_ascii() && hex.len().is_multiple_of(2));
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

async fn send(rig: &Rig, params: &Value) -> mpsc::Receiver<Frame> {
    rig.dispatch(IMPORT, DESKTOP, 1, params.clone()).await
}

async fn without_prompt(
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    replies: mpsc::Receiver<Frame>,
    channel: u16,
) -> Frame {
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::select! {
            frame = reply(replies, channel, 1) => frame,
            _ = prompts.recv() => panic!("the import asked for confirmation"),
        }
    })
    .await
    .expect("the import did not reply")
}

#[derive(Default)]
struct ImportSamples(BTreeMap<String, Vec<u8>>);

impl ImportSamples {
    fn exchange(&mut self, case: &str, params: &Value, response: Vec<u8>) {
        let body = serde_json::to_vec(&json!({"method": IMPORT, "params": params})).unwrap();
        assert!(self
            .0
            .insert(format!("{case}.request.json"), body)
            .is_none());
        assert!(self
            .0
            .insert(format!("{case}.reply.json"), response)
            .is_none());
    }

    fn refusal(&mut self, case: &str, params: &Value, error: Value, frame: Frame) {
        assert_eq!(frame.header.ty, FrameType::Response, "{case}");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body, json!({"result": {"error": error}}), "{case}");
        self.exchange(case, params, frame.body);
    }

    fn success(&mut self, case: &str, params: &Value, rig: &Rig, frame: Frame, kept_at: i64) {
        assert_eq!(frame.header.ty, FrameType::Response, "{case}");
        let mut body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body,
            json!({"result": {
                "recovery_key_id": params["expect_id"],
                "recovery_change_pending": false,
                "recovery_key_unreadable": false,
                "recovery_opens_with": [params["expect_id"]],
                "kept_at_ms": kept_at,
                "password_file_made_at_ms": null,
                "passkey_file_made_at_ms": null,
                "passkey_file_older_key": false,
                "fleet_recovery_key_id": params["expect_id"],
                "fleet_recovery_key_conflict": false,
                "vault_opened_at_ms": rig.store.opened_at_ms(),
            }}),
            "{case}"
        );
        // The published v1 reply predates the recovery_opens_with field.
        body["result"]
            .as_object_mut()
            .unwrap()
            .remove("recovery_opens_with");
        body["result"]["kept_at_ms"] = json!(FIXED_KEPT);
        body["result"]["vault_opened_at_ms"] = json!(FIXED_OPENED);
        self.exchange(case, params, serde_json::to_vec(&body).unwrap());
    }

    fn pin(self) {
        let dir = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module"))
            .join("tests/fixtures/recovery-import-desktop-v1");
        let emit = std::env::var("CK_EMIT_RECOVERY_IMPORT_FIXTURES").as_deref() == Ok("1");
        let compare_or_emit = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if emit {
                if fs::read(&path).ok().as_deref() != Some(bytes) {
                    fs::write(path, bytes).unwrap();
                }
            } else {
                let pinned = fs::read(path).unwrap_or_else(|error| panic!("read {name}: {error}"));
                assert!(pinned == bytes, "fixture bytes changed: {name}");
            }
        };
        let mut sums = String::new();
        for (name, bytes) in self.0 {
            writeln!(sums, "{:x}  {name}", Sha256::digest(&bytes)).unwrap();
            compare_or_emit(&name, &bytes);
        }
        compare_or_emit("SHA256SUMS", sums.as_bytes());
    }
}

async fn capture_early_refusals(samples: &mut ImportSamples, rig: &Rig, inputs: &Inputs) {
    let mut prompts = rig.prompts();
    let invalid = json!({"expect_id": inputs.id()});
    rig.bind(2, 1, None);
    let unstamped = rig.dispatch(IMPORT, 2, 1, invalid.clone()).await;
    let denied = without_prompt(&mut prompts, unstamped, 2).await;
    assert_operator_carrier_required(denied.header.ty, &denied.body, IMPORT);
    samples.exchange("operator_carrier_required", &invalid, denied.body);

    let mut not_recovery_file = inputs.password();
    not_recovery_file["password_file_b64url"] =
        json!(URL_SAFE_NO_PAD.encode(b"hello, this is not a recovery file\n"));
    let mut bad_password = inputs.password();
    bad_password["password"] = json!("wrong test password");
    let mut bad_prf = inputs.passkey();
    bad_prf["prf_output_b64url"] = json!(URL_SAFE_NO_PAD.encode(hex(
        &inputs.passkey["reader_cases"]["wrong_prf_output"]["prf_output_hex"]
    )));
    for (case, code, params) in [
        ("invalid_params", "invalid_params", invalid),
        ("not_found", "not_found", json!({"enrollment_token": null})),
        (
            "recovery_file_invalid.truncated",
            "recovery_file_invalid",
            json!({"expect_id": inputs.id(), "password_file_b64url": "AA", "password": ""}),
        ),
        (
            "recovery_file_invalid.not-a-recovery-file",
            "recovery_file_invalid",
            not_recovery_file,
        ),
        (
            "recovery_input_invalid.bad-words",
            "recovery_input_invalid",
            json!({"expect_id": inputs.id(), "words": "not a recovery phrase"}),
        ),
        (
            "recovery_input_invalid.bad-password",
            "recovery_input_invalid",
            bad_password,
        ),
        (
            "recovery_input_invalid.bad-prf",
            "recovery_input_invalid",
            bad_prf,
        ),
        (
            "recovery_key_mismatch",
            "recovery_key_mismatch",
            json!({"expect_id": "00000000000000000000000000000000", "words": inputs.words()["words"]}),
        ),
    ] {
        let frame = without_prompt(&mut prompts, send(rig, &params).await, DESKTOP).await;
        let mut error = json!({"code": code, "class": "permanent"});
        if matches!(code, "recovery_input_invalid" | "recovery_file_invalid") {
            error["detail"] = json!({"causes":[{"code":code,"group":"input","started":"no"}]});
        }
        samples.refusal(case, &params, error, frame);
    }

    // Reserve the same permit the handler uses so the sample does not depend on KDF timing.
    let permit = rig.routes.try_acquire_kdf_permit().unwrap();
    let password = inputs.password();
    let busy = without_prompt(&mut prompts, send(rig, &password).await, DESKTOP).await;
    samples.refusal(
        "recovery_busy",
        &password,
        json!({"code": "recovery_busy", "class": "transient", "detail": {"causes": [
            {"code": "recovery_busy", "group": "wait", "started": "no"}
        ]}}),
        busy,
    );
    drop(permit);

    // Stage without publishing so the handler sees a pending change on the open vault.
    rig.store
        .stage_recovery_key(RecoveryChange::Imported, &RecoveryKey::new([10; 32]))
        .unwrap();
    let words = inputs.words();
    let pending = without_prompt(&mut prompts, send(rig, &words).await, DESKTOP).await;
    samples.refusal(
        "recovery_change_unfinished",
        &words,
        json!({"code": "recovery_change_unfinished", "class": "transient"}),
        pending,
    );
}

async fn capture_confirmation_refusals(samples: &mut ImportSamples, inputs: &Inputs) {
    let rig = Rig::new(ConfirmHooks::default());
    let mut prompts = rig.prompts();
    let params = inputs.words();
    let tip = rig.store.audit_tip().unwrap();
    for (code, supervisor, expected) in [
        (
            "approval_declined",
            json!({"code": "operator_declined", "detail": {"reason": "person"}}),
            json!({"code": "approval_declined", "class": "permanent", "reason": "person", "detail": {"causes": [
                {"code": "approval_declined", "group": "permission", "started": "no"}
            ]}}),
        ),
        (
            "approval_unavailable",
            json!({"code": "operator_presence_unavailable", "detail": {"reason": "no_presence"}}),
            json!({"code": "approval_unavailable", "class": "transient", "reason": "no_presence", "detail": {"causes": [
                {"code": "approval_unavailable", "group": "wait", "started": "no"}
            ]}}),
        ),
        (
            "store_error",
            json!({"code": "operator_request_not_permitted"}),
            json!({"code": "store_error", "class": "transient"}),
        ),
    ] {
        let mut replies = send(&rig, &params).await;
        let answer = expect_prompt(&mut prompts, &mut replies, JOIN, 1).await;
        let mut supervisor = supervisor;
        supervisor["message"] = json!("test confirmation refusal");
        let refusal = serde_json::from_value(supervisor).unwrap();
        assert!(answer
            .send(Err(desktop_confirm::ConfirmFailure::Refused(refusal)))
            .is_ok());
        samples.refusal(code, &params, expected, reply(replies, DESKTOP, 1).await);
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        rig.assert_status(None, false);
    }

    rig.seed_key();
    let mut stale = send(&rig, &params).await;
    let answer = expect_prompt(&mut prompts, &mut stale, REPLACE, 1).await;
    confirm_replacement(&rig);
    let tip = rig.store.audit_tip().unwrap();
    approve(answer);
    samples.refusal(
        "recovery_key_changed",
        &params,
        json!({"code": "recovery_key_changed", "class": "permanent"}),
        reply(stale, DESKTOP, 1).await,
    );
    assert_eq!(rig.store.audit_tip().unwrap(), tip);
}

enum PreviousKey {
    None,
    Readable,
    Unreadable,
}

async fn capture_success(
    samples: &mut ImportSamples,
    case: &str,
    params: &Value,
    previous: PreviousKey,
) {
    let rig = Rig::new(ConfirmHooks::default());
    let mut prompts = rig.prompts();
    let id = params["expect_id"].as_str().unwrap();
    rig.admin.fleet_recovery().set_for_test(Some(id), false);
    let (summary, op) = match previous {
        PreviousKey::None => (JOIN, "recovery_key_imported"),
        PreviousKey::Readable => {
            assert_ne!(rig.seed_key(), id);
            (REPLACE, "recovery_key_replaced")
        }
        PreviousKey::Unreadable => {
            assert_ne!(rig.seed_key(), id);
            damage_confirmed_row(rig.dir());
            (REPLACE_UNREADABLE, "recovery_key_replaced")
        }
    };
    let before = rig.store.read_audit(None).unwrap().len();
    let mut replies = send(&rig, params).await;
    approve(expect_prompt(&mut prompts, &mut replies, summary, 1).await);
    let frame = reply(replies, DESKTOP, 1).await;
    let audit = rig.store.read_audit(None).unwrap();
    assert_eq!(audit.len(), before + 1);
    let kept = audit.last().unwrap();
    assert_eq!(kept.op, op);
    assert_eq!(kept.actor, "operator_app:alfonso-desktop");
    assert_eq!(kept.payload_hash.as_deref(), Some(id));
    samples.success(case, params, &rig, frame, kept.ts_ms);

    if case == "words-joining" {
        let tip = rig.store.audit_tip().unwrap();
        let wrap = wrap_path(rig.dir(), &master_key());
        let before = fs::read(&wrap).unwrap();
        let resend = without_prompt(&mut prompts, send(&rig, params).await, DESKTOP).await;
        samples.success("already-kept", params, &rig, resend, kept.ts_ms);
        assert_eq!(rig.store.audit_tip().unwrap(), tip);
        assert!(fs::read(wrap).unwrap() == before, "resend rewrote the wrap");
    }
}

#[tokio::test]
async fn desktop_recovery_import_samples_match_the_handler() {
    let mut samples = ImportSamples::default();
    let inputs = Inputs::new();
    capture_early_refusals(&mut samples, &Rig::new(ConfirmHooks::default()), &inputs).await;
    capture_confirmation_refusals(&mut samples, &inputs).await;

    for (case, params, previous) in [
        ("words-joining", inputs.words(), PreviousKey::None),
        ("words-replace", inputs.words(), PreviousKey::Readable),
        ("words-unreadable", inputs.words(), PreviousKey::Unreadable),
        ("passkey-file", inputs.passkey(), PreviousKey::None),
        ("password-file", inputs.password(), PreviousKey::None),
    ] {
        capture_success(&mut samples, case, &params, previous).await;
    }
    samples.pin();
}
