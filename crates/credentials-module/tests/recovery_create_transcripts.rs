#![cfg(unix)]

mod common;
#[path = "support/recovery_create.rs"]
mod recovery_create;

use std::{collections::BTreeMap, fmt::Write as _, fs, path::PathBuf};

use common::Route;
use credentials_core::recovery::{encode_words, recovery_key_id, RecoveryKey};
use recovery_create::{
    check_reply, decode_words, encode, request, Daemon, Prepared, Vault, CONFIRM, PREPARE,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_protocol::{Frame, FrameType};

const SAMPLE_REQUEST_ID: &str = "00000000000000000000000000000001";
const SAMPLE_KEY_ID: &str = "00000000000000000000000000000002";
const SAMPLE_EXPIRY_MS: u64 = 1_800_000_600_000;
// Replaced by unreadable-replace.prepare.json and unreadable-replace.recovery_key_changed.json in recovery-status-desktop-v1.
const SUPERSEDED: &[&str] = &[
    "prepare.recovery_key_unreadable.json",
    "confirm.recovery_key_unreadable.json",
];

#[derive(Default)]
struct Samples(BTreeMap<String, Vec<u8>>);

impl Samples {
    fn record(&mut self, name: &str, body: Vec<u8>) {
        assert!(self.0.insert(format!("{name}.json"), body).is_none());
    }

    fn refusal(&mut self, op: &str, code: &str, class: &str, frame: Frame) {
        let body = json!({"result":{"error":{"code":code,"class":class}}});
        self.checked_refusal(op, code, class, FrameType::Response, &body, frame);
    }

    fn checked_refusal(
        &mut self,
        op: &str,
        code: &str,
        class: &str,
        kind: FrameType,
        body: &Value,
        frame: Frame,
    ) {
        let name = format!("{}.{code}", op.to_ascii_lowercase());
        check_reply(&frame, kind, body, &name);
        let doc = include_str!("../../../docs/wire-contract-v1.md")
            .split_once("\n## 19c. Desktop recovery-key creation")
            .unwrap()
            .1
            .split_once("\n## ")
            .unwrap()
            .0;
        let doc_class = if kind == FrameType::Error {
            class.to_owned()
        } else {
            format!("`{class}`")
        };
        let row = format!("| `{code}` | {doc_class} | {op} | ");
        assert_eq!(
            doc.lines().filter(|line| line.starts_with(&row)).count(),
            1,
            "missing or duplicate refusal row: {row}"
        );
        self.record(&name, frame.body);
    }

    fn compare_or_emit(self) {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/recovery-create-desktop-v1");
        let emit = std::env::var("CK_EMIT_RECOVERY_CREATE_FIXTURES").as_deref() == Ok("1");
        let compare_or_emit = |name: &str, bytes: &[u8]| {
            let path = dir.join(name);
            if emit {
                fs::write(&path, bytes).unwrap();
            } else {
                let pinned = fs::read(&path).unwrap_or_else(|err| panic!("read {name}: {err}"));
                assert!(pinned == bytes, "fixture bytes changed: {name}");
            }
        };
        let mut checksums = String::new();
        let mut bodies = self.0;
        for &name in SUPERSEDED {
            assert!(bodies
                .insert(name.into(), fs::read(dir.join(name)).unwrap())
                .is_none());
        }
        for (name, bytes) in bodies {
            writeln!(checksums, "{:x}  {name}", Sha256::digest(&bytes)).unwrap();
            if !SUPERSEDED.contains(&name.as_str()) {
                compare_or_emit(&name, &bytes);
            }
        }
        compare_or_emit("SHA256SUMS", checksums.as_bytes());
    }
}

async fn capture_admission(
    samples: &mut Samples,
    daemon: &mut Daemon,
    desktop: Route,
    unstamped: Route,
) {
    for (op, method) in [("Prepare", PREPARE), ("Confirm", CONFIRM)] {
        let malformed = request(method, json!({"unexpected":true}));
        let unadmitted = daemon.call(unstamped, &malformed).await;
        samples.checked_refusal(
            op, "operator_carrier_required", "classless route `Error`", FrameType::Error,
            &json!({"code":"operator_carrier_required", "message":"This operation needs the Alfonso desktop app on a route the daemon trusts."}),
            unadmitted,
        );
        let token = request(method, json!({"enrollment_token":null}));
        samples.refusal(
            op,
            "not_found",
            "permanent",
            daemon.call(desktop, &token).await,
        );
        samples.refusal(
            op,
            "invalid_params",
            "permanent",
            daemon.call(desktop, &malformed).await,
        );
    }
}

async fn capture_approval_refusals(
    samples: &mut Samples,
    daemon: &mut Daemon,
    route: Route,
    create: &[u8],
) {
    for (code, class, supervisor_code, reason, group) in [
        (
            "approval_declined",
            "permanent",
            "operator_declined",
            "person",
            "permission",
        ),
        (
            "approval_unavailable",
            "transient",
            "operator_presence_unavailable",
            "no_presence",
            "wait",
        ),
    ] {
        let corr = daemon.send(route, create).await;
        let prompt = daemon.read_prompt(route, false).await;
        daemon.answer_prompt(
            prompt,
            FrameType::Error,
            &json!({"code":supervisor_code, "message":"test confirmation refusal", "detail":{"reason":reason}}),
        ).await;
        samples.checked_refusal(
            "Prepare",
            code,
            class,
            FrameType::Response,
            &json!({"result":{"error":{"code":code,"class":class,"reason":reason,
                "detail":{"causes":[{"code":code,"group":group,"started":"no"}]}}}}),
            daemon.reply(route, corr).await,
        );
    }
}

fn capture_success(
    samples: &mut Samples,
    create: Vec<u8>,
    mut prepared: Prepared,
    confirm_request: &[u8],
    confirmed: &Frame,
) {
    check_reply(
        confirmed,
        FrameType::Response,
        &json!({"result":{"recovery_key_id":prepared.key_id()}}),
        "confirm success",
    );
    // Keep every captured field except the run-specific values. Prepared has
    // already taken the words out of the reply and verified their format and id.
    drop(prepared.words);
    let result = &mut prepared.redacted_reply["result"];
    result["request_id"] = json!(SAMPLE_REQUEST_ID);
    result["recovery_key_id"] = json!(SAMPLE_KEY_ID);
    result["words"] = json!("<recovery-words>");
    result["expires_at_ms"] = json!(SAMPLE_EXPIRY_MS);
    let mut confirm: Value = serde_json::from_slice(confirm_request).unwrap();
    confirm["params"]["request_id"] = json!(SAMPLE_REQUEST_ID);
    confirm["params"]["recovery_key_id"] = json!(SAMPLE_KEY_ID);
    let mut confirmed: Value = serde_json::from_slice(&confirmed.body).unwrap();
    confirmed["result"]["recovery_key_id"] = json!(SAMPLE_KEY_ID);

    samples.record("prepare.request", create);
    samples.record("prepare.success", encode(&prepared.redacted_reply));
    samples.record("confirm.request", encode(&confirm));
    samples.record("confirm.success", encode(&confirmed));
}

async fn capture_store_refusals(
    samples: &mut Samples,
    vault: &Vault,
    daemon: &mut Daemon,
    route: Route,
    replace: &[u8],
) {
    let db = rusqlite::Connection::open(vault.db_path()).unwrap();
    db.execute_batch(
        "CREATE TEMP TABLE saved_recovery AS
         SELECT key_id, envelope FROM vault_secrets WHERE name = 'recovery_key';",
    )
    .unwrap();
    // Change only the isolated fixture database, between requests. The daemon
    // still performs the real preflight and confirm reads under its own lease.
    for (code, class, change, restore) in [
        (
            "recovery_change_unfinished",
            "transient",
            "INSERT INTO vault_secrets (name, key_id, envelope)
          SELECT 'recovery_key_pending', key_id, X'00' FROM saved_recovery;",
            "DELETE FROM vault_secrets WHERE name = 'recovery_key_pending';",
        ),
        (
            "store_error",
            "transient",
            "ALTER TABLE vault_secrets RENAME COLUMN envelope TO unavailable_envelope;",
            "ALTER TABLE vault_secrets RENAME COLUMN unavailable_envelope TO envelope;",
        ),
    ] {
        let prepared = daemon.prepare(route, true, replace).await;
        db.execute_batch(change).unwrap();
        samples.refusal("Prepare", code, class, daemon.call(route, replace).await);
        samples.refusal(
            "Confirm",
            code,
            class,
            daemon.call(route, &prepared.confirm_request()).await,
        );
        db.execute_batch(restore).unwrap();
    }
}

fn capture_words_sample(samples: &mut Samples) {
    let vector: Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/vectors/recovery-key-v1/vectors.json"
    ))
    .unwrap();
    let key = RecoveryKey::new(std::array::from_fn(|i| u8::try_from(i).unwrap()));
    let words = encode_words(&key);
    let id = recovery_key_id(&key);
    assert_eq!(vector["outputs"]["words"], words.expose());
    assert_eq!(vector["outputs"]["recovery_key_id"], id);
    assert!(decode_words(words.expose()) == key);
    samples.record(
        "words-to-id",
        encode(&json!({"words": words.expose(), "recovery_key_id": id})),
    );
}

#[tokio::test]
async fn desktop_recovery_create_samples_match_the_live_daemon() {
    let mut samples = Samples::default();
    let vault = Vault::bootstrapped("recovery-create-wire");
    let mut daemon = Daemon::start(&vault).await;
    let route = daemon.bind(7, true).await;
    let unstamped = daemon.bind(8, false).await;
    let create = request(PREPARE, json!({"replace":false}));
    let replace = request(PREPARE, json!({"replace":true}));

    capture_admission(&mut samples, &mut daemon, route, unstamped).await;
    samples.refusal(
        "Prepare",
        "no_recovery_key",
        "permanent",
        daemon.call(route, &replace).await,
    );
    capture_approval_refusals(&mut samples, &mut daemon, route, &create).await;

    let prepared = daemon.prepare(route, false, &create).await;
    let confirm_request = prepared.confirm_request();
    // Hold a second prepare at approval, then change its baseline by confirming
    // the first request before replying to the second prompt.
    let waiting = daemon.send(route, &create).await;
    let prompt = daemon.read_prompt(route, false).await;
    let confirmed = daemon.call(route, &confirm_request).await;
    capture_success(
        &mut samples,
        create.clone(),
        prepared,
        &confirm_request,
        &confirmed,
    );
    daemon.approve(prompt).await;
    samples.refusal(
        "Prepare",
        "recovery_key_changed",
        "permanent",
        daemon.reply(route, waiting).await,
    );
    samples.refusal(
        "Confirm",
        "request_unknown",
        "permanent",
        daemon.call(route, &confirm_request).await,
    );
    samples.refusal(
        "Prepare",
        "recovery_key_exists",
        "permanent",
        daemon.call(route, &create).await,
    );

    let prepared = daemon.prepare(route, true, &replace).await;
    let mismatch = if prepared.key_id() == SAMPLE_KEY_ID {
        SAMPLE_REQUEST_ID
    } else {
        SAMPLE_KEY_ID
    };
    let mut wrong: Value = serde_json::from_slice(&prepared.confirm_request()).unwrap();
    wrong["params"]["recovery_key_id"] = json!(mismatch);
    samples.refusal(
        "Confirm",
        "recovery_key_mismatch",
        "permanent",
        daemon.call(route, &encode(&wrong)).await,
    );

    capture_store_refusals(&mut samples, &vault, &mut daemon, route, &replace).await;
    let stale = daemon.prepare(route, true, &replace).await;
    let fresh = daemon.prepare(route, true, &replace).await;
    let reply = daemon.call(route, &fresh.confirm_request()).await;
    check_reply(
        &reply,
        FrameType::Response,
        &json!({"result":{"recovery_key_id":fresh.key_id()}}),
        "replace success",
    );
    samples.refusal(
        "Confirm",
        "recovery_key_changed",
        "permanent",
        daemon.call(route, &stale.confirm_request()).await,
    );

    daemon.finish().await;
    capture_words_sample(&mut samples);
    samples.compare_or_emit();
}
