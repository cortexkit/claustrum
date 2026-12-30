//! "This computer only" on the trusted Desktop route: the listings' row member, the
//! two setters and the marked secret create on `operator.op`, recorded from the real
//! handlers and pinned under `tests/fixtures/this-computer-only-desktop-v1/`.

use std::fs;
use std::path::Path;

use super::sync_conflict_fixture::{apply_copy, FIRST_MS, KEY_ID, SECRET_NAME};
use super::*;
use crate::desktop_confirm::{ConfirmFailure, OperatorConfirmation};
use credentials_core::settings::{SafetySettings, TerminalWidening};
use subc_protocol::session::{OperatorConfirmReply, OperatorConfirmRequest};
use tokio::sync::oneshot;

const README: &[u8] = include_bytes!("../fixtures/this-computer-only-desktop-v1/README.md");
const SAMPLES: &str = "this-computer-only-desktop.json";
const LOCAL_KEY: &str = "apikey:openai:desk-local";
const PLAIN_KEY: &str = "apikey:openai:desk-plain";
const LOCAL_SECRET: &str = "desk-local";
const PLAIN_SECRET: &str = "desk-plain";
const NEW_SECRET: &str = "desk-new";
/// This computer's sync box. It differs from every writer box the received copies use.
const OWN_BOX: &str = "cccccccccccccccccccccccccccccccc";

type Decision = Result<OperatorConfirmReply, ConfirmFailure>;
type Prompt = (OperatorConfirmRequest, oneshot::Sender<Decision>);

/// Holds each `operator.confirm` until the test decides it.
struct HeldConfirmation(mpsc::UnboundedSender<Prompt>);

#[async_trait::async_trait]
impl OperatorConfirmation for HeldConfirmation {
    async fn confirm(&self, request: OperatorConfirmRequest) -> Decision {
        let (decide, decided) = oneshot::channel();
        self.0.send((request, decide)).unwrap();
        decided.await.unwrap()
    }
}

fn set_key(id: &str, value: bool, items: Option<&Value>) -> Value {
    let mut op = json!({"op":"admin.set_this_computer_only", "v":2, "credential_id":id,
        "this_computer_only":value});
    if let Some(items) = items {
        op["items"] = items.clone();
    }
    op
}

fn set_secret(name: &str, value: bool, items: Option<&Value>) -> Value {
    let mut op = json!({"op":"admin.secret_set_this_computer_only", "v":1, "name":name,
        "this_computer_only":value});
    if let Some(items) = items {
        op["items"] = items.clone();
    }
    op
}

fn secret_put(name: &str, v: u32) -> Value {
    use base64::Engine as _;
    use credentials_core::agent_secret::{deposit_plaintext, SecretMaterial};
    let material = SecretMaterial::ApiKey(credentials_core::secret::Secret::new(
        format!("{name}-synthetic-value").into_bytes(),
    ));
    let mut op = json!({"op":"admin.secret_put", "v":v, "name":name, "kind":"agent_api_key",
        "host":"x.test", "location":"authorization_bearer",
        "material_b64url":base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(deposit_plaintext(&material).expose())});
    if v == 3 {
        op["this_computer_only"] = json!(true);
    }
    op
}

fn key_marked(rig: &Rig, id: &str) -> bool {
    rig.db()
        .query_row(
            "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
            [id],
            |row| row.get(0),
        )
        .unwrap()
}

fn secret_marked(rig: &Rig, name: &str) -> bool {
    rig.db()
        .query_row(
            "SELECT this_computer_only FROM agent_secrets WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .unwrap()
}

fn items(rig: &Rig, domain: &str, name: &str) -> Value {
    let items = rig
        .store
        .sync_items_for(domain, name)
        .unwrap()
        .expect("the name has live sync items");
    serde_json::to_value(items).unwrap()
}

fn decoded(frame: &Frame) -> Value {
    assert_eq!(frame.header.ty, FrameType::Response);
    serde_json::from_slice(&frame.body).unwrap()
}

fn exchange(op: &Value, frame: &Frame) -> Value {
    json!({"params":op, "reply":decoded(frame)})
}

async fn listing(rig: &Rig, method: &str) -> Value {
    decoded(&rig.request(method, json!({})).await)
}

/// Send `op` and fail if the vault asks the person anything.
async fn without_prompt(
    rig: &Rig,
    asked: &mut mpsc::UnboundedReceiver<Prompt>,
    op: &Value,
) -> Value {
    let frame = tokio::select! {
        biased;
        _ = asked.recv() => panic!("{op} asked for confirmation"),
        frame = rig.request(OP_OPERATOR_OP, op.clone()) => frame,
    };
    exchange(op, &frame)
}

/// Send `op`, wait for its `operator.confirm`, check that `state` has not changed
/// before the person answers, then confirm or decline.
async fn with_prompt(
    rig: &Rig,
    asked: &mut mpsc::UnboundedReceiver<Prompt>,
    op: &Value,
    confirm: bool,
    state: impl Fn() -> bool,
) -> Value {
    let before = state();
    let request = rig.request(OP_OPERATOR_OP, op.clone());
    tokio::pin!(request);
    let (prompt, decide) = tokio::select! {
        biased;
        _ = &mut request => panic!("{op} returned before confirmation"),
        prompt = asked.recv() => prompt.unwrap(),
    };
    crate::operator_admission::assert_portable_summary(&prompt.summary);
    let prompt = serde_json::to_value(prompt).unwrap();
    assert_eq!(prompt["op"], "operator.confirm");
    assert_eq!(
        state(),
        before,
        "{op} changed the vault before the person answered"
    );
    let decision = if confirm {
        Ok(serde_json::from_value(confirmed()).unwrap())
    } else {
        Err(ConfirmFailure::Refused(
            serde_json::from_value(refused(
                subc_protocol::error_codes::OPERATOR_DECLINED,
                json!({"reason":"person"}),
            ))
            .unwrap(),
        ))
    };
    assert!(decide.send(decision).is_ok());
    let mut captured = exchange(op, &request.await);
    captured["confirmation"] = prompt;
    captured
}

fn error_code(case: &Value) -> &str {
    case["reply"]["result"]["error"]["code"].as_str().unwrap()
}

fn row<'a>(rows: &'a Value, key: &str, id: &str) -> &'a Value {
    rows.as_array()
        .unwrap()
        .iter()
        .find(|row| row[key] == id)
        .unwrap_or_else(|| panic!("no row {id}"))
}

/// Rows must carry the member exactly when marked, and never as `false` or `null`.
fn assert_marked_rows(rows: &Value, key: &str, marked: &[&str]) {
    for row in rows.as_array().unwrap() {
        let id = row[key].as_str().unwrap();
        if marked.contains(&id) {
            assert_eq!(row["this_computer_only"], json!(true), "{id}");
        } else {
            assert!(row.get("this_computer_only").is_none(), "{id}: {row}");
        }
    }
}

/// A Desktop-bound vault with two unmarked never-synced keys and secrets, saved
/// before sync started, so they have no sync items. Sync then starts with
/// `OWN_BOX`. The seed records the test vault starts with are removed.
async fn desktop_rig() -> (Rig, mpsc::UnboundedReceiver<Prompt>) {
    let rig = Rig::new(vec![]);
    for seed in ["apikey:active", "apikey:dead"] {
        rig.store
            .remove_audited(seed, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
    }
    rig.bind_desktop().await;
    rig.db().execute("DELETE FROM sync_state", []).unwrap();
    for id in [LOCAL_KEY, PLAIN_KEY] {
        rig.store
            .create(
                id,
                &VaultRecord::new_static(
                    CredentialKind::ApiKey,
                    "fixture",
                    b"inert".to_vec(),
                    None,
                ),
            )
            .unwrap();
    }
    for name in [LOCAL_SECRET, PLAIN_SECRET] {
        let put = secret_put(name, 2);
        let reply = decoded(&rig.request(OP_OPERATOR_OP, put).await);
        assert!(reply["result"].get("error").is_none(), "{reply}");
    }
    rig.db()
        .execute(
            "INSERT INTO sync_state (singleton, seeded, current_box) VALUES (1, 1, ?1)",
            [OWN_BOX],
        )
        .unwrap();
    let (wake, asked) = mpsc::unbounded_channel();
    rig.admin
        .attach_desktop_confirmation(Arc::new(HeldConfirmation(wake)));
    (rig, asked)
}

fn careful(rig: &Rig) {
    rig.store
        .record_safety_raises(SafetySettings {
            terminal_widening: TerminalWidening::Approve,
            ..SafetySettings::default()
        })
        .unwrap();
}

/// Fix each saved key's generated incarnation and date so the recorded
/// `connectors.list`, including its `version`, is the same on every run.
fn pin_key_metadata(rig: &Rig) {
    for (index, id) in [KEY_ID, LOCAL_KEY, PLAIN_KEY].into_iter().enumerate() {
        rig.store
            .force_credential_incarnation_for_test(id, &format!("{:032x}", 0xa0 + index));
        rig.db()
            .execute(
                "UPDATE credentials SET created_at_ms = ?1 WHERE credential_id = ?2",
                rusqlite::params![FIRST_MS, id],
            )
            .unwrap();
    }
}

#[tokio::test]
async fn this_computer_only_listings_carry_the_member_only_on_marked_rows() {
    let (rig, mut asked) = desktop_rig().await;
    let connectors = listing(&rig, "connectors.list").await;
    let secrets = listing(&rig, "secret.list").await;
    assert_marked_rows(&connectors["result"]["rows"], "id", &[]);
    assert_marked_rows(&secrets["result"]["secrets"], "name", &[]);
    let version = connectors["result"]["version"].clone();

    for op in [
        set_key(LOCAL_KEY, true, None),
        set_secret(LOCAL_SECRET, true, None),
    ] {
        let case = without_prompt(&rig, &mut asked, &op).await;
        assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    }
    let marked = listing(&rig, "connectors.list").await;
    assert_marked_rows(&marked["result"]["rows"], "id", &[LOCAL_KEY]);
    assert_ne!(
        marked["result"]["version"], version,
        "marking a key must move the connectors version"
    );
    // The member is the only change: without it the rows are the earlier rows,
    // so the version moved because the digest covers the member.
    let mut unmarked = marked["result"]["rows"].clone();
    for row in unmarked.as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("this_computer_only");
    }
    assert_eq!(unmarked, connectors["result"]["rows"]);
    let marked_secrets = listing(&rig, "secret.list").await;
    assert_marked_rows(
        &marked_secrets["result"]["secrets"],
        "name",
        &[LOCAL_SECRET],
    );

    // At the default safety level clearing does not ask. Clearing removes the
    // member and moves the version again (it also publishes the name, so the
    // row now carries `sync` as well).
    for op in [
        set_key(LOCAL_KEY, false, None),
        set_secret(LOCAL_SECRET, false, None),
    ] {
        let case = without_prompt(&rig, &mut asked, &op).await;
        assert_eq!(case["reply"]["result"], json!({"this_computer_only":false}));
    }
    let cleared = listing(&rig, "connectors.list").await;
    assert_marked_rows(&cleared["result"]["rows"], "id", &[]);
    assert_ne!(cleared["result"]["version"], marked["result"]["version"]);
    let cleared_secrets = listing(&rig, "secret.list").await;
    assert_marked_rows(&cleared_secrets["result"]["secrets"], "name", &[]);
}

#[tokio::test]
async fn this_computer_only_desktop_samples_are_recorded_from_real_handlers() {
    let (rig, mut asked) = desktop_rig().await;
    // A key and a secret received from another computer: both are synced here.
    apply_copy(&rig.store, 0);
    pin_key_metadata(&rig);
    careful(&rig);
    let key_items = items(&rig, "credential", KEY_ID);
    let secret_items = items(&rig, "secret", SECRET_NAME);
    let stale = json!([{"item_id":"f".repeat(32), "version":1}]);
    let mut cases = serde_json::Map::new();
    let mut record = |name: &str, case: Value| assert!(cases.insert(name.into(), case).is_none());

    let refused_v1 = json!({"op":"admin.set_this_computer_only", "v":1,
        "credential_id":PLAIN_KEY, "this_computer_only":true});
    let case = without_prompt(&rig, &mut asked, &refused_v1).await;
    assert_eq!(error_code(&case), "operator_op_not_allowed");
    assert!(!key_marked(&rig, PLAIN_KEY));
    record("set_v1_refused", case);

    // Saved keys.
    let case = without_prompt(&rig, &mut asked, &set_key(LOCAL_KEY, true, None)).await;
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(key_marked(&rig, LOCAL_KEY));
    record("key.set_never_synced", case);
    let audit = rig.store.read_audit(None).unwrap();
    for (name, op, code) in [
        (
            "key.statement_outdated",
            set_key(KEY_ID, true, None),
            "statement_outdated",
        ),
        (
            "key.stale_items",
            set_key(KEY_ID, true, Some(&stale)),
            "not_found",
        ),
    ] {
        let case = without_prompt(&rig, &mut asked, &op).await;
        assert_eq!(error_code(&case), code);
        record(name, case);
    }
    let keep_key = set_key(KEY_ID, true, Some(&key_items));
    let case = with_prompt(&rig, &mut asked, &keep_key, false, || {
        key_marked(&rig, KEY_ID)
    })
    .await;
    assert_eq!(error_code(&case), "approval_declined");
    assert!(!key_marked(&rig, KEY_ID));
    assert_eq!(items(&rig, "credential", KEY_ID), key_items);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    record("key.set_synced_declined", case);
    let case = with_prompt(&rig, &mut asked, &keep_key, true, || {
        key_marked(&rig, KEY_ID)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing {KEY_ID} and delete it from all other computers")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(key_marked(&rig, KEY_ID));
    assert!(rig
        .store
        .sync_items_for("credential", KEY_ID)
        .unwrap()
        .is_none());
    record("key.set_synced", case);

    // Agent secrets.
    let case = without_prompt(&rig, &mut asked, &set_secret(LOCAL_SECRET, true, None)).await;
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(secret_marked(&rig, LOCAL_SECRET));
    record("secret.set_never_synced", case);
    for (name, op, code) in [
        (
            "secret.statement_outdated",
            set_secret(SECRET_NAME, true, None),
            "statement_outdated",
        ),
        (
            "secret.stale_items",
            set_secret(SECRET_NAME, true, Some(&stale)),
            "not_found",
        ),
    ] {
        let case = without_prompt(&rig, &mut asked, &op).await;
        assert_eq!(error_code(&case), code);
        record(name, case);
    }
    let keep_secret = set_secret(SECRET_NAME, true, Some(&secret_items));
    let audit = rig.store.read_audit(None).unwrap();
    let case = with_prompt(&rig, &mut asked, &keep_secret, false, || {
        secret_marked(&rig, SECRET_NAME)
    })
    .await;
    assert_eq!(error_code(&case), "approval_declined");
    assert!(!secret_marked(&rig, SECRET_NAME));
    assert_eq!(items(&rig, "secret", SECRET_NAME), secret_items);
    assert_eq!(rig.store.read_audit(None).unwrap(), audit);
    record("secret.set_synced_declined", case);
    let case = with_prompt(&rig, &mut asked, &keep_secret, true, || {
        secret_marked(&rig, SECRET_NAME)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing secret {SECRET_NAME} and delete it from all other computers")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(secret_marked(&rig, SECRET_NAME));
    record("secret.set_synced", case);

    let put = secret_put(NEW_SECRET, 3);
    let case = without_prompt(&rig, &mut asked, &put).await;
    assert!(case["reply"]["result"].get("error").is_none(), "{case}");
    assert!(secret_marked(&rig, NEW_SECRET));
    record("secret_put_v3", case);

    // The listings, recorded before any mark is cleared: clearing publishes the
    // name again under a newly generated sync item.
    let connectors = listing(&rig, "connectors.list").await;
    assert_marked_rows(&connectors["result"]["rows"], "id", &[KEY_ID, LOCAL_KEY]);
    assert!(row(&connectors["result"]["rows"], "id", PLAIN_KEY)
        .get("this_computer_only")
        .is_none());
    let mut secrets = listing(&rig, "secret.list").await;
    assert_marked_rows(
        &secrets["result"]["secrets"],
        "name",
        &[LOCAL_SECRET, NEW_SECRET, SECRET_NAME],
    );
    crate::test_support::project_legacy_secret_list(&mut secrets["result"]);
    record(
        "listings",
        json!({"connectors.list":{"params":{}, "reply":connectors},
            "secret.list":{"params":{}, "reply":secrets}}),
    );

    // Clearing a mark asks at Careful, even for a name that never synced.
    let case = with_prompt(
        &rig,
        &mut asked,
        &set_key(LOCAL_KEY, false, None),
        true,
        || key_marked(&rig, LOCAL_KEY),
    )
    .await;
    assert!(case["confirmation"]["summary"]
        .as_str()
        .unwrap()
        .contains(LOCAL_KEY));
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":false}));
    assert!(!key_marked(&rig, LOCAL_KEY));
    record("key.clear", case);
    let case = with_prompt(
        &rig,
        &mut asked,
        &set_secret(LOCAL_SECRET, false, None),
        true,
        || secret_marked(&rig, LOCAL_SECRET),
    )
    .await;
    assert!(case["confirmation"]["summary"]
        .as_str()
        .unwrap()
        .contains(LOCAL_SECRET));
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":false}));
    assert!(!secret_marked(&rig, LOCAL_SECRET));
    record("secret.clear", case);

    // Different values on two computers: this one keeps its own and the others keep
    // theirs, so the question says so and nobody gets a delete note. A second vault, so
    // the first one's recorded listing stays as it is.
    let (conflicted, mut conflict_asked) = desktop_rig().await;
    apply_copy(&conflicted.store, 0);
    apply_copy(&conflicted.store, 1);
    careful(&conflicted);
    let set = set_key(
        KEY_ID,
        true,
        Some(&items(&conflicted, "credential", KEY_ID)),
    );
    let case = with_prompt(&conflicted, &mut conflict_asked, &set, true, || {
        key_marked(&conflicted, KEY_ID)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing {KEY_ID}; all other computers keep their own values")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    record("key.sync_conflict", case);
    let set = set_secret(
        SECRET_NAME,
        true,
        Some(&items(&conflicted, "secret", SECRET_NAME)),
    );
    let case = with_prompt(&conflicted, &mut conflict_asked, &set, true, || {
        secret_marked(&conflicted, SECRET_NAME)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing secret {SECRET_NAME}; all other computers keep their own values")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    record("secret.sync_conflict", case);
    assert!(key_marked(&conflicted, KEY_ID));
    assert!(secret_marked(&conflicted, SECRET_NAME));
    let notes: i64 = conflicted
        .db()
        .query_row("SELECT count(*) FROM sync_replace_notes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(notes, 0, "the others keep their values");

    // With `secrets_sync` off the setters reply and ask as when it is on. The delete
    // notes for the received copies wait on this vault until sync is turned back on.
    // A third vault, so the first one's recorded listing stays as it is.
    let (paused, mut paused_asked) = desktop_rig().await;
    apply_copy(&paused.store, 0);
    careful(&paused);
    paused.store.record_secrets_sync(false).unwrap();
    for (name, op) in [
        (
            "key.set_never_synced_sync_off",
            set_key(LOCAL_KEY, true, None),
        ),
        (
            "secret.set_never_synced_sync_off",
            set_secret(LOCAL_SECRET, true, None),
        ),
    ] {
        let case = without_prompt(&paused, &mut paused_asked, &op).await;
        assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
        record(name, case);
    }
    assert!(key_marked(&paused, LOCAL_KEY));
    assert!(secret_marked(&paused, LOCAL_SECRET));
    let keep_key = set_key(KEY_ID, true, Some(&items(&paused, "credential", KEY_ID)));
    let case = with_prompt(&paused, &mut paused_asked, &keep_key, true, || {
        key_marked(&paused, KEY_ID)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing {KEY_ID} and delete it from all other computers")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(key_marked(&paused, KEY_ID));
    record("key.set_synced_sync_off", case);
    let keep_secret = set_secret(
        SECRET_NAME,
        true,
        Some(&items(&paused, "secret", SECRET_NAME)),
    );
    let case = with_prompt(&paused, &mut paused_asked, &keep_secret, true, || {
        secret_marked(&paused, SECRET_NAME)
    })
    .await;
    assert_eq!(
        case["confirmation"]["summary"],
        format!("Stop syncing secret {SECRET_NAME} and delete it from all other computers")
    );
    assert_eq!(case["reply"]["result"], json!({"this_computer_only":true}));
    assert!(secret_marked(&paused, SECRET_NAME));
    record("secret.set_synced_sync_off", case);
    let waiting_notes: i64 = paused
        .db()
        .query_row("SELECT count(*) FROM sync_replace_notes", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(waiting_notes, 2, "one delete note for each received copy");
    assert!(!paused.store.secrets_sync().unwrap());

    let corpus = json!({"v":"ck-this-computer-only-desktop-samples/v1", "cases":cases});
    let mut text = serde_json::to_string_pretty(&corpus).unwrap() + "\n";
    // The vault generates each secret's incarnation; show a fixed placeholder.
    let db = rig.db();
    let incarnations: Vec<(String, String)> = db
        .prepare("SELECT name, incarnation FROM agent_secrets ORDER BY name")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for (index, (_, incarnation)) in incarnations.iter().enumerate() {
        text = text.replace(incarnation, &format!("{:032x}", 0xb0 + index));
    }
    pin_samples(&[("README.md", README), (SAMPLES, text.as_bytes())]);
}

/// Write the files and `SHA256SUMS` with `CK_EMIT_SECRET_VECTORS=1`; otherwise check
/// that each file and its checksum line match the recording byte for byte.
fn pin_samples(files: &[(&str, &[u8])]) {
    let directory = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-module"
    ))
    .join("tests/fixtures/this-computer-only-desktop-v1");
    let emit = std::env::var("CK_EMIT_SECRET_VECTORS").as_deref() == Ok("1");
    let mut sums = String::new();
    for (filename, bytes) in files {
        let digest: String = ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        sums.push_str(&format!("{digest}  {filename}\n"));
        let path = directory.join(filename);
        let current = fs::read(&path).unwrap_or_default();
        // Rewrite only a changed file: an unchanged one may be read-only here.
        if emit && current != *bytes {
            fs::write(&path, bytes).unwrap();
        } else {
            assert!(
                current == *bytes,
                "desktop sample {} changed",
                path.display()
            );
        }
    }
    let sums_path = directory.join("SHA256SUMS");
    let current = fs::read_to_string(&sums_path).unwrap_or_default();
    if emit && current != sums {
        fs::write(sums_path, &sums).unwrap();
    } else {
        assert_eq!(current, sums);
    }
}
