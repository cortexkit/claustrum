use super::*;
use credentials_core::recovery::seal_export_file_with_entropy_for_test;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write as _, time::Duration};

const CREATE_ID: &str = "00000000000000000000000000000001";
const PASSKEY_ID: &str = "00000000000000000000000000000002";
const KEY_ID: &str = "00000000000000000000000000000003";
const KEPT_KEY_ID: &str = "34113bfccacd07804a40390223604c55";
const KEEP_TIME: i64 = 1_800_000_000_001;
const FILE_TIME: i64 = 1_800_000_000_002;
const OPEN_TIME: i64 = 1_800_000_000_000;
const EXPIRES: i64 = 1_800_000_600_000;
const CREATE_PROMPT: &str = "Create a recovery key";
const PASSKEY_PROMPT: &str = "Make a recovery file that your passkey opens";

type Steps = Vec<Value>;
type FixtureFiles = BTreeMap<String, Vec<u8>>;

async fn exchange(
    rig: &Rig,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    method: &str,
    params: Value,
    approval: Option<(&str, bool)>,
) -> Value {
    let mut replies = request(rig, method, params.clone()).await;
    let mut step = json!({"request":{"method":method,"params":params}});
    if let Some((summary, approved)) = approval {
        let (prompt, answer) = with_hang_guard("sample confirmation", async {
            tokio::select! {
                prompt = prompts.recv() => prompt.unwrap(),
                _ = replies.recv() => panic!("the route replied without asking for confirmation"),
            }
        })
        .await;
        let prompt = serde_json::to_value(prompt).unwrap();
        assert_eq!(prompt, json!({
            "op":"operator.confirm", "summary":summary, "route_channel":DESKTOP, "route_epoch":1
        }));
        let outcome = if approved {
            let reply = json!({"op":"operator.confirm","outcome":"confirmed"});
            let sent = serde_json::from_value(reply.clone()).unwrap();
            assert!(answer.send(Ok(sent)).is_ok());
            json!({"response":reply})
        } else {
            let error = json!({"code":"operator_declined","message":"fixture refusal",
                "detail":{"reason":"person"}});
            let sent = serde_json::from_value(error.clone()).unwrap();
            assert!(answer.send(Err(desktop_confirm::ConfirmFailure::Refused(sent))).is_ok());
            json!({"error":error})
        };
        step["operator_confirm"] = json!({"request":prompt,"reply":outcome});
    }
    let frame = with_hang_guard("sample response", async {
        tokio::select! {
            frame = reply(replies, DESKTOP, 1) => frame,
            _ = prompts.recv() => panic!("the route asked an unexpected confirmation for {method}"),
        }
    })
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    step["response"] = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(step["response"].as_object().unwrap().len(), 1);
    assert!(body(&step).is_object());
    step
}

fn body(step: &Value) -> &Value {
    &step["response"]["result"]
}

fn body_mut(step: &mut Value) -> &mut Value {
    &mut step["response"]["result"]
}

fn checked_id(value: &Value) -> &str {
    let id = value.as_str().unwrap();
    assert!(is_key_id(id));
    id
}

fn assert_words(result: &Value, id: &str) {
    assert_eq!(result["recovery_key_id"], id);
    let words = result["words"].as_str().unwrap();
    let decoded = read_words(|line| {
        line.push_str(words);
        Ok(line.len())
    })
    .unwrap();
    assert_eq!(recovery_key_id(&decoded), id);
    assert_eq!(encode_words(&decoded).expose(), words);
}

fn normalize_expiry(result: &mut Value) {
    assert!(result["expires_at_ms"].as_u64().unwrap() >= CREATE_REQUEST_LIFETIME_LIMIT_MS);
    result["expires_at_ms"] = json!(EXPIRES);
}

async fn prepare_sample(rig: &Rig, prompts: &mut mpsc::UnboundedReceiver<Prompt>) -> Value {
    let step = exchange(rig, prompts, PREPARE, json!({"replace":false}), Some((CREATE_PROMPT, true)))
        .await;
    checked_id(&body(&step)["request_id"]);
    let id = checked_id(&body(&step)["recovery_key_id"]);
    assert_words(body(&step), id);
    step
}

fn seal_sample(
    step: &mut Value,
    prepared: &Value,
    id: &str,
    normalized_key_id: &str,
) {
    let prf_input = URL_SAFE_NO_PAD.decode(prepared["prf_input_b64url"].as_str().unwrap()).unwrap();
    let file = PasskeyFile::from_bytes(file_bytes(body(step))).unwrap();
    assert_eq!(prepared["rp_id"], "recovery.cortexkit.io");
    assert_eq!(file.prf_input().as_slice(), prf_input);
    assert_eq!(file.credential_id(), PASSKEY_CREDENTIAL);
    assert_eq!(recovery_key_id(&file.open(&PrfOutput::new(PASSKEY_PRF)).unwrap()), id);
    assert_eq!(body(step)["recovery_key_id"], id);
    let suffix = format!("{:x}", Sha256::digest(PASSKEY_CREDENTIAL));
    assert_eq!(
        body(step)["file_name"],
        format!("cortexkit-recovery-{}-{}.ckrec", &id[..8], &suffix[..8])
    );
    step["request"]["params"]["request_id"] = json!(PASSKEY_ID);
    let sealed = body_mut(step);
    sealed["file_b64url"] = json!("<sealed-passkey-file>");
    sealed["file_name"] = json!(format!("cortexkit-recovery-{}-{}.ckrec", &normalized_key_id[..8], &suffix[..8]));
    sealed["recovery_key_id"] = json!(normalized_key_id);
}

async fn passkey_sample(
    rig: &Rig,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    create: Option<&Value>,
    id: &str,
) -> Steps {
    let mut prepared = exchange(rig, prompts, passkey::PREPARE,
        create.map_or_else(|| json!({}), |c| json!({"create_request_id":c["request_id"]})), None).await;
    checked_id(&body(&prepared)["request_id"]);
    assert_eq!(body(&prepared)["recovery_key_id"], id);
    let mut sealed = exchange(rig, prompts, passkey::SEAL, seal_params(body(&prepared)),
        create.is_none().then_some((PASSKEY_PROMPT, true))).await;
    let normalized_key_id = if create.is_some() {
        prepared["request"]["params"]["create_request_id"] = json!(CREATE_ID);
        KEY_ID
    } else {
        id
    };
    seal_sample(&mut sealed, body(&prepared), id, normalized_key_id);
    let result = body_mut(&mut prepared);
    result["request_id"] = json!(PASSKEY_ID);
    result["recovery_key_id"] = json!(normalized_key_id);
    result["prf_input_b64url"] = json!(URL_SAFE_NO_PAD.encode([0; 32]));
    normalize_expiry(result);
    vec![prepared, sealed]
}

async fn password_sample(
    rig: &Rig,
    prompts: &mut mpsc::UnboundedReceiver<Prompt>,
    create: Option<&Value>,
    id: &str,
) -> Steps {
    let mut sealed = exchange(rig, prompts, PASSWORD_FILE_CREATE,
        create.map_or_else(|| json!({"password":PASSWORD}), password_params),
        create.is_none().then_some((PASSWORD_PROMPT, true))).await;
    assert_password_file(body(&sealed), id, PASSWORD);
    let normalized_key_id = if create.is_some() {
        sealed["request"]["params"]["create_request_id"] = json!(CREATE_ID);
        KEY_ID
    } else {
        id
    };
    let result = body_mut(&mut sealed);
    result["recovery_key_id"] = json!(normalized_key_id);
    result["file_name"] = json!(format!("cortexkit-recovery-{}-password.ckrec", &normalized_key_id[..8]));
    result["file_b64url"] = json!("<sealed-password-file>");
    vec![sealed]
}

async fn create_flow(passkey: bool) -> Steps {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let mut prepared = prepare_sample(&rig, &mut prompts).await;
    let live = body(&prepared);
    let id = live["recovery_key_id"].as_str().unwrap();
    let (steps, op, time) = if passkey {
        (passkey_sample(&rig, &mut prompts, Some(live), id).await,
            "recovery_key_passkey_exported", "passkey_file_made_at_ms")
    } else {
        (password_sample(&rig, &mut prompts, Some(live), id).await,
            "recovery_key_exported", "password_file_made_at_ms")
    };
    assert!(rig.store.read_audit(None).unwrap().is_empty());
    let mut confirmed = exchange(&rig, &mut prompts, CONFIRM, params(live), None).await;
    assert_eq!(body(&confirmed), &json!({"recovery_key_id":id}));
    let rows = assert_audit(&rig, id, "operator_app:alfonso-desktop", &["recovery_key_created", op]);
    let mut status = exchange(&rig, &mut prompts, STATUS, json!({}), None).await;
    let kept = body_mut(&mut status);
    assert_eq!(kept["recovery_key_id"], id);
    assert_eq!(kept["kept_at_ms"], rows[0].ts_ms);
    assert_eq!(kept["vault_opened_at_ms"], rig.store.opened_at_ms());
    assert_eq!(kept[time], rows[1].ts_ms);
    let other_time = if passkey { "password_file_made_at_ms" } else { "passkey_file_made_at_ms" };
    assert_eq!(kept.get(other_time), Some(&Value::Null));
    assert_eq!(
        kept.as_object_mut().unwrap().remove("recovery_opens_with"),
        Some(json!([id]))
    );
    assert!(kept.get("recovery_lock").is_none());
    assert!(kept.get("recovery_lock_waiting").is_none());
    kept["recovery_key_id"] = json!(KEY_ID);
    kept["kept_at_ms"] = json!(KEEP_TIME);
    kept["vault_opened_at_ms"] = json!(OPEN_TIME);
    kept[time] = json!(FILE_TIME);
    let prepare = body_mut(&mut prepared);
    prepare["request_id"] = json!(CREATE_ID);
    prepare["recovery_key_id"] = json!(KEY_ID);
    prepare["words"] = json!("<prepared-recovery-words>");
    normalize_expiry(prepare);
    confirmed["request"]["params"] = json!({"request_id":CREATE_ID,"recovery_key_id":KEY_ID});
    body_mut(&mut confirmed)["recovery_key_id"] = json!(KEY_ID);
    [vec![prepared], steps, vec![confirmed, status]].concat()
}

fn record(files: &mut FixtureFiles, case: &str, steps: Steps) {
    let mut bytes = serde_json::to_vec_pretty(&steps).unwrap();
    bytes.push(b'\n');
    assert!(files.insert(format!("{case}.json"), bytes).is_none());
}

async fn record_create_refusals(files: &mut FixtureFiles) {
    let rig = fresh_rig();
    let mut prompts = rig.prompts();
    let prepared = prepare_sample(&rig, &mut prompts).await;
    let live = body(&prepared);
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(CREATE_REQUEST_LIFETIME_LIMIT_MS)).await;
    tokio::time::resume();
    let mut expired = exchange(&rig, &mut prompts, PASSWORD_FILE_CREATE, password_params(live), None).await;
    assert_refusal(body(&expired).clone(), "request_unknown", "permanent");
    expired["request"]["params"]["create_request_id"] = json!(CREATE_ID);
    record(files, "request_unknown", vec![expired]);

    let created = rig.prepare(false, &mut prompts).await;
    for _ in 0..8 {
        assert!(passkey_file(&rig, &created, &mut prompts).await["file_b64url"].is_string());
    }
    let mut full = exchange(&rig, &mut prompts, PASSWORD_FILE_CREATE, password_params(&created), None).await;
    assert_refusal(body(&full).clone(), "file_limit_reached", "permanent");
    full["request"]["params"]["create_request_id"] = json!(CREATE_ID);
    record(files, "file_limit_reached", vec![full]);
}

async fn record_kept_samples(files: &mut FixtureFiles) {
    let rig = fresh_rig();
    let id = rig.seed_key();
    assert_eq!(id, KEPT_KEY_ID);
    let mut prompts = rig.prompts();
    let step = exchange(&rig, &mut prompts, PASSWORD_FILE_CREATE, json!({"password":"short"}), None).await;
    assert_refusal(body(&step).clone(), "password_rejected", "permanent");
    record(files, "password_rejected", vec![step]);
    record(files, "kept-password", password_sample(&rig, &mut prompts, None, &id).await);
    record(files, "kept-passkey", passkey_sample(&rig, &mut prompts, None, &id).await);

    let audit_before = rig.store.read_audit(None).unwrap();
    let permit = rig.routes.try_acquire_kdf_permit().unwrap();
    let step = exchange(&rig, &mut prompts, PASSWORD_FILE_CREATE, json!({"password":PASSWORD}), None).await;
    assert_refusal(body(&step).clone(), "recovery_busy", "transient");
    record(files, "recovery_busy", vec![step]);
    drop(permit);
    let step = exchange(&rig, &mut prompts, PASSWORD_FILE_CREATE, json!({"password":PASSWORD}),
        Some((PASSWORD_PROMPT, false))).await;
    assert_eq!(body(&step), &json!({"error":{"code":"approval_declined","class":"permanent","reason":"person",
        "detail":{"causes":[{"code":"approval_declined","group":"permission","started":"no"}]}}}));
    record(files, "operator_declined", vec![step]);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit_before);

    let key = rig.store.read_confirmed_recovery_key().unwrap().unwrap();
    let password = Secret::new(PASSWORD.into());
    let bytes = seal_export_file_with_entropy_for_test(&key, &password, &[17; 16], &[23; 24]).unwrap();
    let opened = ExportFile::from_bytes(bytes.clone()).unwrap().open(&password).unwrap();
    assert_eq!(recovery_key_id(&opened), id);
    assert!(files.insert("kept-password-vector.ckrec".into(), bytes).is_none());
}

fn pin(files: FixtureFiles) {
    let pinned_dir = PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../credentials-module")).join("tests/fixtures/recovery-file-choice-v1");
    let output = std::env::var_os("CK_EMIT_RECOVERY_FILE_CHOICE_FIXTURES").map(PathBuf::from);
    let mut sums = String::new();
    for (name, bytes) in &files {
        writeln!(sums, "{:x}  {name}", Sha256::digest(bytes)).unwrap();
    }
    if let Some(dir) = output {
        fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in files {
            fs::write(dir.join(name), bytes).unwrap();
        }
        fs::write(dir.join("SHA256SUMS"), sums).unwrap();
    } else {
        let names = fs::read_dir(&pinned_dir).unwrap().map(|entry| {
            entry.unwrap().file_name().into_string().unwrap()
        }).filter(|name| !matches!(name.as_str(), "README.md" | "SHA256SUMS"))
            .collect::<std::collections::BTreeSet<_>>();
        assert!(names.iter().eq(files.keys()), "fixture set differs: {names:?}");
        for (name, bytes) in files {
            let pinned = fs::read(pinned_dir.join(&name)).unwrap();
            assert!(bytes == pinned, "fixture bytes changed: {name}");
        }
        assert_eq!(fs::read_to_string(pinned_dir.join("SHA256SUMS")).unwrap(), sums);
    }
}

#[tokio::test]
async fn desktop_recovery_file_choice_samples_match_the_handlers() {
    let mut files = FixtureFiles::new();
    record(&mut files, "create-password", create_flow(false).await);
    record(&mut files, "create-passkey", create_flow(true).await);
    record_create_refusals(&mut files).await;
    record_kept_samples(&mut files).await;
    pin(files);
}
