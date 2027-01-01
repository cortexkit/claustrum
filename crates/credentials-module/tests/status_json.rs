#![forbid(unsafe_code)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/recovery_fleet_fixture.rs"]
mod recovery_fleet_fixture;
#[path = "support/recovery_transfer_route.rs"]
mod recovery_transfer_route;
#[path = "common/route_daemon.rs"]
#[allow(dead_code)]
mod route_daemon;

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{vault_id_for, MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    store::{
        EncryptedStore, RecoveryTransferProgress, RecoveryTransferProgressCode as ProgressCode,
        RecoveryTransferProgressState as SavedPhase,
    },
    test_support::TestTempDir,
    MasterKey,
};
use recovery_transfer_route::{serve_status_op, TransferReply};
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Output};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{read_frame, write_frame};

struct Vault {
    store: EncryptedStore,
    _root: TestTempDir,
    dir: PathBuf,
    wrap: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        Self::with_source(label, false)
    }

    fn with_source(label: &str, online: bool) -> Self {
        let root = TestTempDir::new(format!("status-json-{label}-{}", std::process::id()));
        let dir = root.canonicalize().unwrap().join("vault");
        fs::create_dir_all(&dir).unwrap();
        let master = if online {
            resolver::bootstrap(&ResolverConfig {
                data_dir: dir.clone(),
                source: KeySource::OperatorPath {
                    path: root.join("master.key"),
                },
            })
            .unwrap()
        } else {
            MasterKey::from_bytes([0x19; 32])
        };
        let wrap = dir
            .join("recovery")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        Self {
            store,
            _root: root,
            dir,
            wrap,
        }
    }

    fn keep_recovery_key(&self) {
        let key = RecoveryKey::new([0x31; 32]);
        self.store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        self.store.publish_recovery_wrap(&self.dir, &key).unwrap();
        self.store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn status(&self, args: &[&str]) -> Output {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("status")
            .args(args)
            .output()
            .unwrap()
    }

    fn json_status_stdout(&self) -> String {
        let output = self.status(&["--json"]);
        assert!(
            output.status.success(),
            "status --json failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn json_status(&self) -> Value {
        serde_json::from_str(&self.json_status_stdout()).expect("one JSON value on stdout")
    }

    fn online_status(
        &self,
        args: &[&str],
        id: Option<&str>,
        conflict: bool,
        known: Option<bool>,
    ) -> String {
        let mut result = credentials_core::admin_ops::status_result(&[], &[], 0, false);
        result["fleet_recovery_key_id"] = json!(id);
        result["fleet_recovery_key_conflict"] = json!(conflict);
        if let Some(known) = known {
            result["fleet_recovery_key_known"] = json!(known);
        }
        self.online_status_with(args, result)
    }

    fn online_status_with(&self, args: &[&str], result: Value) -> String {
        self.online_status_with_transfer(args, result, TransferReply::Refused)
    }

    fn online_status_with_transfer(
        &self,
        args: &[&str],
        status: Value,
        transfer: TransferReply,
    ) -> String {
        let output = self.run_on_route(&[&["status"], args].concat(), status, transfer);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "online status fell back to the store"
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn run_on_route(&self, args: &[&str], status: Value, transfer: TransferReply) -> Output {
        let key_id = self.store.key_id().to_hex();
        let vault_id: String = vault_id_for(&self.dir)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut replies = [TransferReply::Answer(status), transfer].into_iter();
        let mut ops = if args[0] == "status" {
            [
                json!({"op":"admin.status","v":1}),
                json!({"op":"recovery.transfer_status","v":2}),
            ]
        } else {
            [
                json!({"op":"recovery.transfer_status","v":2}),
                json!({"op":"recovery.transfer_start","v":2,"from":OFFER_FROM,
                    "expect_id":TRANSFER_KEY,"replace":false}),
            ]
        }
        .into_iter();
        let peer = route_daemon::spawn_route_server_for(&self._root, 2, move |stream| {
            serve_status_op(
                stream,
                ops.next().unwrap(),
                replies.next().unwrap(),
                key_id.clone(),
                vault_id.clone(),
                || {},
            )
        });
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--key-path")
            .arg(self._root.join("master.key"))
            .arg("--subc")
            .arg(&peer.connection)
            .args(args)
            .output()
            .unwrap()
    }
}

const TRANSFER_BOOT: &str = "00000000000000000000000000000000";
const TRANSFER_KEY: &str = "11111111111111111111111111111111";
const TRANSFER_REQUEST: &str = "22222222222222222222222222222222";
const OFFER_FROM: &str = "fed-computer:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OFFER_TO: &str = "fed-computer:cccccccccccccccccccccccccccccccc";

fn offer() -> Value {
    json!({
        "sender": {"computer": OFFER_FROM, "machine_id": "a".repeat(32), "name": "Studio-2"},
        "receiver": {"computer": OFFER_TO, "machine_id": "c".repeat(32), "name": "Home"},
        "recovery_key_id": TRANSFER_KEY,
    })
}

fn transfer_status(offers: Vec<Value>, conflict: bool, progress: Value) -> Value {
    json!({
        "boot_id": TRANSFER_BOOT,
        "offers_reason": if offers.is_empty() { Some("unknown") } else { None },
        "offers": offers,
        "known": false,
        "conflict": conflict,
        "transfer": null,
        "giving": [],
        "progress": progress,
    })
}

fn progress(state: &str, code: Option<&str>) -> Value {
    let mut progress = json!({
        "request_id": TRANSFER_REQUEST, "state": state, "expires_at_ms": 45000,
    });
    if let Some(code) = code {
        progress["code"] = json!(code);
    }
    progress
}

fn waiting(local_desktop: bool, phone: bool) -> Value {
    let mut waiting = offer();
    waiting["sender"]["name"] = json!("Studio");
    waiting.as_object_mut().unwrap().extend(
        json!({
            "request_id": TRANSFER_REQUEST, "state": "waiting", "expires_at_ms": 45000,
            "answer_at": {"phone": phone, "local_desktop": local_desktop},
            "reason": null, "retry_at_ms": null,
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    waiting
}

fn set_progress(vault: &Vault, state: SavedPhase, code: Option<ProgressCode>) {
    vault
        .store
        .start_recovery_transfer_progress(&RecoveryTransferProgress {
            request_id: TRANSFER_REQUEST.into(),
            boot_id: TRANSFER_BOOT.into(),
            recovery_key_id: TRANSFER_KEY.into(),
            state: SavedPhase::Requesting,
            expires_at_ms: 57000,
            code: None,
        })
        .unwrap();
    if state != SavedPhase::Requesting {
        assert!(vault
            .store
            .update_recovery_transfer_progress(TRANSFER_REQUEST, state, 45000, code)
            .unwrap());
    }
}

#[test]
fn recovery_transfer_status_samples_show_progress_without_exposing_other_status_fields() {
    let vault = Vault::with_source("transfer-samples", true);
    let base_status = vault.json_status();
    let admin_status = || credentials_core::admin_ops::status_result(&[], &[], 0, false);
    let online = |progress, transfer: Option<Value>| {
        let mut reply = transfer_status(vec![offer()], false, progress);
        reply["transfer"] = json!(transfer);
        let stdout = vault.online_status_with_transfer(
            &["--json"],
            admin_status(),
            TransferReply::Answer(reply),
        );
        serde_json::from_str::<Value>(&stdout).unwrap()
    };
    let lines = include_str!("fixtures/recovery-transfer-v1/cli-status.jsonl");
    for line in lines.lines() {
        let sample: Value = serde_json::from_str(line).unwrap();
        let case = sample["case"].as_str().unwrap();
        let result = match case {
            "setup_skip" => vault.json_status(),
            "receipt" | "duplicate_request" | "lost_start_reply" => {
                set_progress(&vault, SavedPhase::Requesting, None);
                online(progress("waiting", None), None)
            }
            "interrupted" => online(
                progress("interrupted", Some("recovery_transfer_interrupted")),
                None,
            ),
            "cancelling" => online(
                progress("cancelled", None),
                Some(json!({"state":"waiting","reason":"cancel_unconfirmed"})),
            ),
            "expired" => online(progress("expired", Some("recovery_transfer_expired")), None),
            "declined" => online(
                progress("declined", Some("recovery_transfer_declined")),
                None,
            ),
            "failed" => online(progress("failed", Some("store_error")), None),
            "approved" | "committing" | "requesting" | "stored" => {
                online(progress(case, None), None)
            }
            "unfinished" => online(
                progress("unfinished", Some("recovery_change_unfinished")),
                None,
            ),
            _ => panic!("unknown status sample: {case}"),
        };
        let mut expected = base_status.clone();
        for member in ["recovery_transfer", "recovery_transfer_supported"] {
            if let Some(value) = sample.get(member) {
                expected[member] = value.clone();
            }
        }
        assert_eq!(result, expected, "{case}");
    }
}

#[test]
fn recovery_transfer_status_without_an_answer_shows_only_a_recorded_final() {
    let vault = Vault::with_source("transfer-record", true);
    let pending = RecoveryKey::new([0x32; 32]);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Created, &pending)
        .unwrap();
    let online = |reply| {
        let stdout = vault.online_status_with_transfer(
            &["--json"],
            credentials_core::admin_ops::status_result(&[], &[], 0, false),
            reply,
        );
        serde_json::from_str::<Value>(&stdout).unwrap()
    };
    for phase in [SavedPhase::Requesting, SavedPhase::Committing] {
        set_progress(&vault, phase, None);
        for value in [vault.json_status(), online(TransferReply::Lost)] {
            assert_eq!(value.get("recovery_transfer"), None, "{phase:?}");
            assert_eq!(value.get("recovery_transfer_supported"), None, "{phase:?}");
            assert_eq!(value["recovery_change_pending"], true);
        }
    }

    set_progress(&vault, SavedPhase::Stored, None);
    for value in [vault.json_status(), online(TransferReply::Refused)] {
        assert_eq!(value["recovery_transfer"], progress("stored", None));
        assert_eq!(value.get("recovery_transfer_supported"), None);
        assert!(value["recovery_key_id"].is_null(), "stored is historical");
    }
    let answered = online(TransferReply::Answer(transfer_status(
        vec![],
        false,
        Value::Null,
    )));
    assert_eq!(
        answered.get("recovery_transfer"),
        None,
        "do not use the store over a reply"
    );
    assert_eq!(answered["recovery_transfer_supported"], true);
    set_progress(
        &vault,
        SavedPhase::Expired,
        Some(ProgressCode::RecoveryTransferExpired),
    );
    assert_eq!(
        vault.json_status()["recovery_transfer"],
        progress("expired", Some("recovery_transfer_expired"))
    );
}

#[test]
fn recovery_transfer_status_names_passive_offers_and_requires_selection_on_conflict() {
    let vault = Vault::with_source("transfer-offers", true);
    let human = vault.online_status_with_transfer(
        &[],
        credentials_core::admin_ops::status_result(&[], &[], 0, false),
        TransferReply::Answer(transfer_status(
            vec![offer()],
            true,
            progress("waiting", None),
        )),
    );
    assert!(
        human.contains("Your other computers keep different recovery keys."),
        "{human}"
    );
    assert!(
        human.contains("select a recovery key ID with --expect-id"),
        "{human}"
    );
    assert!(human.lines().any(|line| line == format!(
        "Recovery key available (names used here): Studio-2 (aaaaaaaa) to Home (cccccccc), key ID {TRANSFER_KEY}."
    )), "{human}");
    assert!(human.contains("filed and waiting for approval"), "{human}");
    assert!(
        !human.contains("45000") && !human.contains("newer"),
        "{human}"
    );
}

#[test]
fn recovery_transfer_status_omits_invalid_offers() {
    let vault = Vault::with_source("transfer-invalid-offers", true);
    let mut invalid_id = offer();
    invalid_id["recovery_key_id"] = json!("not-a-key-id");
    let mut invalid_name = offer();
    invalid_name["sender"]["name"] = json!("Studio\n\x1b[2J");
    let human = vault.online_status_with_transfer(
        &[],
        credentials_core::admin_ops::status_result(&[], &[], 0, false),
        TransferReply::Answer(transfer_status(
            vec![invalid_id, offer(), invalid_name],
            false,
            Value::Null,
        )),
    );
    let lines: Vec<_> = human
        .lines()
        .filter(|line| line.starts_with("Recovery key available"))
        .collect();
    assert_eq!(lines, [format!(
        "Recovery key available (names used here): Studio-2 (aaaaaaaa) to Home (cccccccc), key ID {TRANSFER_KEY}."
    )]);
}

#[test]
fn recovery_transfer_status_leaves_out_the_key_that_this_computer_uses_already() {
    let vault = Vault::with_source("transfer-same-key", true);
    vault.keep_recovery_key();
    let mut same = offer();
    same["recovery_key_id"] = vault.json_status()["recovery_key_id"].clone();
    assert!(same["recovery_key_id"].is_string());
    let human = vault.online_status_with_transfer(
        &[],
        credentials_core::admin_ops::status_result(&[], &[], 0, false),
        TransferReply::Answer(transfer_status(vec![same, offer()], false, Value::Null)),
    );
    let lines: Vec<_> = human
        .lines()
        .filter(|line| line.starts_with("Recovery key available"))
        .collect();
    assert_eq!(lines.len(), 1, "{human}");
    assert!(
        lines[0].ends_with(&format!("key ID {TRANSFER_KEY}.")),
        "{human}"
    );
}

#[test]
fn recovery_transfer_answer_names_the_giver_without_changing_json() {
    let vault = Vault::with_source("transfer-answer", true);
    let run = |json_output: bool, local_desktop: bool, phone: bool| {
        let mut args = vec!["recovery-key", "import", "--from-other-computer"];
        if json_output {
            args.push("--json");
        }
        let output = vault.run_on_route(
            &args,
            transfer_status(vec![offer()], false, Value::Null),
            TransferReply::Answer(
                json!({"result":"started", "transfer": waiting(local_desktop, phone)}),
            ),
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        (String::from_utf8(output.stdout).unwrap(), stderr)
    };

    let sentence = "Answer on Studio (aaaaaaaa).";
    let (stdout, stderr) = run(false, true, false);
    assert!(stdout.lines().any(|line| line == sentence), "{stdout}");
    assert!(!stderr.contains(sentence), "{stderr}");
    let (desktop_json, stderr) = run(true, true, false);
    assert!(stderr.lines().any(|line| line == sentence), "{stderr}");
    for (local_desktop, sentence) in [
        (false, "Answer on a phone connected to Studio (aaaaaaaa)."),
        (
            true,
            "Answer on Studio (aaaaaaaa) or on a phone connected to it.",
        ),
    ] {
        let (phone_json, stderr) = run(true, local_desktop, true);
        assert!(stderr.lines().any(|line| line == sentence), "{stderr}");
        assert_eq!(desktop_json, phone_json);
    }
    let receipt: Value = serde_json::from_str(&desktop_json).unwrap();
    let waiting_sample = include_str!("fixtures/recovery-transfer-v1/cli-results.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["case"] == "waiting")
        .unwrap();
    assert_eq!(receipt, waiting_sample["stdout"]);
}

#[test]
fn recovery_transfer_status_says_where_to_answer_the_current_request() {
    let vault = Vault::with_source("transfer-status-answer", true);
    let run = |transfer| {
        let mut reply = transfer_status(vec![offer()], false, progress("waiting", None));
        reply["transfer"] = transfer;
        vault.online_status_with_transfer(
            &[],
            credentials_core::admin_ops::status_result(&[], &[], 0, false),
            TransferReply::Answer(reply),
        )
    };
    for (local_desktop, phone, sentence) in [
        (true, false, "Answer on Studio (aaaaaaaa)."),
        (
            false,
            true,
            "Answer on a phone connected to Studio (aaaaaaaa).",
        ),
        (
            true,
            true,
            "Answer on Studio (aaaaaaaa) or on a phone connected to it.",
        ),
    ] {
        let human = run(waiting(local_desktop, phone));
        assert!(human.lines().any(|line| line == sentence), "{human}");
    }
    let mut stale = waiting(true, true);
    stale["request_id"] = json!("f".repeat(32));
    let human = run(stale);
    assert!(!human.contains("Answer on"), "{human}");
}

#[test]
fn recovery_transfer_status_says_which_computer_the_imported_key_came_from() {
    let vault = Vault::with_source("transfer-status-stored", true);
    let mut stored = waiting(true, true);
    stored["state"] = json!("imported");
    for (transfer, computer) in [
        (stored, "Studio (aaaaaaaa)"),
        // After a restart the vault no longer knows the other computer's name.
        (Value::Null, "your other computer"),
    ] {
        let mut status = transfer_status(vec![], false, progress("stored", None));
        status["transfer"] = transfer;
        let human = vault.online_status_with_transfer(
            &[],
            credentials_core::admin_ops::status_result(&[], &[], 0, false),
            TransferReply::Answer(status),
        );
        let line = format!("Recovery key transfer: the key was imported from {computer}.");
        assert!(human.lines().any(|shown| shown == line), "{human}");
    }
}

#[test]
fn recovery_transfer_status_explains_failed_interrupted_and_declined_requests() {
    let vault = Vault::with_source("transfer-status-next", true);
    for (state, code, sentence, ask_again) in [
        ("failed", "store_error", "The vault couldn't read or save the data it needed. Run `ck doctor` before trying again. (store_error)", false),
        ("failed", "transfer_approval_invalid", "The vault on the other computer couldn't verify the approval. Check that the device you're using to approve is still connected there and try again. (transfer_approval_invalid)", false),
        ("interrupted", "recovery_transfer_interrupted", "The vault restarted before the request finished.", true),
        ("declined", "recovery_transfer_declined", "The request was declined. Nothing changed on this computer.", true),
    ] {
        let human = vault.online_status_with_transfer(
            &[],
            credentials_core::admin_ops::status_result(&[], &[], 0, false),
            TransferReply::Answer(transfer_status(vec![], false, progress(state, Some(code)))),
        );
        assert!(human.contains(sentence), "{human}");
        assert_eq!(
            human.contains("Run `ck auth recovery-key import --from-other-computer` to ask again."),
            ask_again,
            "{human}"
        );
    }
}

#[test]
fn status_reports_the_connected_devices_update_once_and_only_when_live() {
    let vault = Vault::with_source("connected-devices-update", true);
    let mut result = credentials_core::admin_ops::status_result(&[], &[], 0, false);
    let advice = "Permissions shared between your computers are paused, because Connected \
        Devices on this computer is too old. Update it with `ck upgrade`.";

    let old = vault.online_status_with(&[], result.clone());
    assert!(
        !old.contains(advice),
        "an older vault omits the member: {old}"
    );
    result["connected_devices"] = json!("update_needed");
    let human = vault.online_status_with(&[], result.clone());
    assert_eq!(human.lines().filter(|line| *line == advice).count(), 1);
    let output: Value =
        serde_json::from_str(&vault.online_status_with(&["--json"], result)).unwrap();
    assert_eq!(output["connected_devices"], "update_needed");
    assert!(vault.json_status().get("connected_devices").is_none());
}

#[test]
fn status_keeps_transfer_progress_before_the_connected_devices_advice() {
    let vault = Vault::with_source("transfer-and-connected-devices", true);
    let mut result = credentials_core::admin_ops::status_result(&[], &[], 0, false);
    result["connected_devices"] = json!("update_needed");
    let transfer = || {
        TransferReply::Answer(transfer_status(
            vec![offer()],
            false,
            progress("waiting", None),
        ))
    };
    let stdout = vault.online_status_with_transfer(&["--json"], result.clone(), transfer());
    let output: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(output["recovery_transfer"]["state"], "waiting");
    assert_eq!(output["recovery_transfer_supported"], true);
    assert_eq!(output["connected_devices"], "update_needed");
    let index = |member| stdout.find(member).unwrap();
    assert!(index("\"recovery_transfer\":") < index("\"recovery_transfer_supported\":"));
    assert!(index("\"recovery_transfer_supported\":") < index("\"connected_devices\":"));

    let human = vault.online_status_with_transfer(&[], result, transfer());
    let transfer_at = human.find("Recovery key transfer").expect(&human);
    let advice_at = human
        .find(credentials_core::contract::CONNECTED_DEVICES_UPDATE_ADVICE)
        .expect(&human);
    assert!(transfer_at < advice_at, "{human}");
}

#[test]
fn status_tells_that_an_earlier_recovery_key_counts_again() {
    let vault = Vault::new("earlier-recovery-key");
    vault.keep_recovery_key();
    assert_eq!(vault.json_status().get("earlier_recovery_key_counts"), None);

    // An older store was put back beside the wrap of a newer key, and the vault started.
    let master = MasterKey::from_bytes([0x19; 32]);
    let newer = RecoveryKey::new([0x32; 32]);
    credentials_core::recovery::write_wrap_file(&vault.dir, &newer, &master).unwrap();
    vault
        .store
        .heal_recovery(&vault.dir, RecoveryChangeActor::Vault)
        .unwrap();
    let status = vault.json_status();
    assert_eq!(status["earlier_recovery_key_counts"], true);
    let id = status["recovery_key_id"].as_str().unwrap();
    let text = String::from_utf8(vault.status(&[]).stdout).unwrap();
    assert!(
        text.contains(&format!("The recovery key with the ID {id} counts again")),
        "{text}"
    );

    vault.keep_recovery_key();
    assert_eq!(vault.json_status().get("earlier_recovery_key_counts"), None);
}

#[test]
fn status_names_a_login_that_could_not_be_renewed_for_more_than_a_day() {
    use credentials_core::{oauth::OAuthCredential, record::VaultRecord};

    let vault = Vault::new("failing-renewal");
    let id = "oauth:mcp:mcp.example.test";
    let oauth = OAuthCredential {
        access_token: "inert-access".to_owned().into(),
        refresh_token: "inert-refresh".to_owned().into(),
        expires_at_ms: None,
        token_url: "https://mcp.example.test/token".into(),
        client_id: None,
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    };
    let record = VaultRecord::new_oauth("login", "mcp", oauth, b"inert-access".to_vec());
    vault.store.create(id, &record).unwrap();
    let text = || String::from_utf8(vault.status(&[]).stdout).unwrap();
    assert!(text().contains("vault: ok (1/1 serving)"));
    assert!(!text().contains("renewals failing"));

    const STARTED: i64 = 1_924_992_000_000;
    let db = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    db.execute(
        "INSERT INTO refresh_outages (credential_id, incarnation, started_at_ms, attempts, first_error_kind) \
         SELECT credential_id, incarnation, ?2, 9, 'status' FROM credentials WHERE credential_id = ?1",
        rusqlite::params![id, STARTED],
    )
    .unwrap();
    db.execute(
        "INSERT INTO auth_events (ts_ms, credential_id, kind, applied) VALUES (?2, ?1, 'refresh_failed', 0)",
        rusqlite::params![id, STARTED + 2 * 86_400_000],
    )
    .unwrap();
    let output = text();
    assert!(output.contains("vault: degraded (1/1 serving)"), "{output}");
    assert!(
        output.contains(
            "renewals failing for more than a day: oauth:mcp:mcp.example.test (since 2031-01-01"
        ),
        "{output}"
    );
    assert_eq!(vault.json_status()["status"], "degraded");
}

#[test]
fn status_says_in_one_line_why_secret_permissions_have_not_moved_and_what_to_run() {
    let vault = Vault::new("secret-permissions");
    let db = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    db.execute(
        "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind,
             scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256)
         VALUES ('old', 'sample', 'i', 'reserved:prefrontal', 'head', 'H', 'scope', 'permanent',
                 0, 1, 'hash')",
        [],
    )
    .unwrap();
    let line = || {
        String::from_utf8(vault.status(&[]).stdout)
            .unwrap()
            .lines()
            .find(|line| line.starts_with("your other computers can't see or revoke this computer's secret permissions yet"))
            .map(str::to_owned)
    };
    let held = line().expect("a vault that did not move says so");
    assert!(held.contains("1 old permission would stop"), "{held}");
    assert!(held.contains("ck auth secret switch start"), "{held}");

    db.execute("DELETE FROM secret_grants", []).unwrap();
    vault
        .store
        .set_authorization_mode_for_test("grants")
        .unwrap();
    assert!(line().unwrap().contains("Agents and Projects"));

    let holders = |members: &str| {
        db.execute("DELETE FROM fleet_epochs", []).unwrap();
        db.execute(
            "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
             VALUES ('', 1, x'00', 'a', ?1, 'current', 1)",
            [members],
        )
        .unwrap();
    };
    holders(r#"["a"]"#);
    assert_eq!(line(), None, "nobody else's computer could see them");
    for members in [r#"["a","b"]"#, "damaged"] {
        holders(members);
        assert!(line().is_some(), "{members}");
    }
    db.execute("UPDATE secret_permission_state SET mode = 'fleet'", [])
        .unwrap();
    assert_eq!(line(), None);
}

/// Run `ck auth secret switch status` against a vault whose dry run reports `refusal`, and
/// return the line about secret permissions.
fn secret_permissions_line(vault: &Vault, refusal: Value) -> String {
    let key_id = vault.store.key_id().to_hex();
    let vault_id: String = vault_id_for(&vault.dir)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    // One connection for the status and one for the dry run.
    let peer = route_daemon::spawn_route_server_for(&vault._root, 2, move |mut stream| {
        let (key_id, vault_id, refusal) = (key_id.clone(), vault_id.clone(), refusal.clone());
        async move {
            while let Ok(Some(request)) = read_frame(&mut stream).await {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let reply = match (body["op"].as_str(), body["method"].as_str()) {
                    (Some("catalog.list"), _) => json!({"modules": [{"module_id": MODULE_ID}]}),
                    (Some("route.open"), _) => json!({"route_channel":7,"route_epoch":3}),
                    (_, Some("admin.challenge")) => json!({"result": {
                        "nonce_hex": "00".repeat(credentials_core::admin_auth::ADMIN_NONCE_LEN),
                        "key_id_hex": key_id,
                        "vault_id_hex": vault_id,
                    }}),
                    (_, Some("admin.op")) => {
                        let op: Value =
                            serde_json::from_str(body["params"]["op_body"].as_str().unwrap())
                                .unwrap();
                        match op["op"].as_str() {
                            Some("admin.secret_switch_status") => {
                                json!({"result": {"mode":"forwarded", "catch_up":"forwarded",
                                    "card":null, "peers":[]}})
                            }
                            Some("admin.secret_switch_dry_run") => {
                                // Nobody confirms readers for the vault's own move.
                                assert_eq!(op["confirmed_readers"].as_array().unwrap().len(), 7);
                                json!({"result": {"ready":refusal.is_null(), "refusal":refusal}})
                            }
                            _ => panic!("unexpected operation {op}"),
                        }
                    }
                    _ => panic!("unexpected request"),
                };
                let response = Frame::build(
                    FrameType::Response,
                    Flags::new(false, Priority::Passive, false),
                    request.header.channel,
                    request.header.epoch,
                    request.header.corr,
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
                write_frame(&mut stream, &response).await.unwrap();
            }
        }
    });
    let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    isolated_cli::isolate(&mut command);
    isolated_cli::assert_isolated(&command);
    let output = command
        .arg("--data-dir")
        .arg(&vault.dir)
        .arg("--key-path")
        .arg(vault._root.join("master.key"))
        .arg("--subc")
        .arg(&peer.connection)
        .args(["secret", "switch", "status"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .find(|line| {
            line.starts_with("The vault found no blockers")
                || line.starts_with(
                    "your other computers can't see or revoke this computer's secret permissions yet",
                )
        })
        .expect("a vault that did not move says so")
        .to_owned()
}

#[test]
fn status_names_what_the_running_vault_still_waits_for() {
    const FLEET: &str = "0000000000000000000000000000000f";
    let vault = Vault::with_source("secret-senders", true);
    vault
        .store
        .set_authorization_mode_for_test("grants")
        .unwrap();
    vault.store.fleet_name_current(FLEET).unwrap();
    vault.store.fleet_records_caught_up(FLEET, 1).unwrap();
    assert_eq!(
        secret_permissions_line(
            &vault,
            json!({"code":"sender_capability_missing", "module":"aft",
                "capability":"secret-use-fleet/v1"})
        ),
        "your other computers can't see or revoke this computer's secret permissions yet: Agent Foundational Toolkit on this computer can't \
         wait for the vault's approval card yet. Update CortexKit, then try again."
    );
    assert_eq!(
        secret_permissions_line(
            &vault,
            json!({"code":"apps_feature_missing", "kind":"desktop",
                "feature":"grant-card-alternatives"})
        ),
        "your other computers can't see or revoke this computer's secret permissions yet: Alfonso on this computer can't show \
         the vault's new cards yet. Update it, then try again."
    );
    // Only the command needs the live Fonsos, so they are not why the vault waits.
    let nothing_else = [Value::Null, json!({"code":"agent_heads_unavailable"})];
    for other in nothing_else.clone() {
        assert_eq!(
            secret_permissions_line(&vault, other),
            "The vault found no blockers. It checks again automatically every five minutes."
        );
    }

    // A temporary permission must end first; what is missing then is named as well.
    rusqlite::Connection::open(vault.dir.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner,
                 scope_kind, scope_ref, coverage, duration, expires_at_ms, granted_at_ms,
                 envelope_sha256, agent_id)
             VALUES ('g', 'key', 'i', 'reserved:prefrontal', 'head', 'H', 'scope', 'session',
                     9000000000000, 1, 'hash', 'agent')",
            [],
        )
        .unwrap();
    assert_eq!(
        secret_permissions_line(
            &vault,
            json!({"code":"approvals_capability_missing",
                "capability":"consent-app-features/v1"})
        ),
        "your other computers can't see or revoke this computer's secret permissions yet, because 1 temporary permission must end \
         first, and then this is still missing: Approvals does not declare \
         consent-app-features/v1. Update Approvals."
    );
    for other in nothing_else {
        assert_eq!(
            secret_permissions_line(&vault, other),
            "your other computers can't see or revoke this computer's secret permissions yet: the vault changes that by itself when \
             the last temporary permission has ended; to change it now, run \
             ck auth secret switch start"
        );
    }
}

#[test]
fn status_json_reports_secrets_sync_only_when_applied_off() {
    let vault = Vault::new("secrets-sync");
    assert!(vault.json_status().get("secrets_sync").is_none());
    vault.store.record_secrets_sync(false).unwrap();
    assert_eq!(vault.json_status()["secrets_sync"], false);
    vault.store.record_secrets_sync(true).unwrap();
    assert!(vault.json_status().get("secrets_sync").is_none());
}

#[test]
fn status_says_which_setting_stops_the_sync_of_saved_keys() {
    let vault = Vault::new("sync-stopped");
    let line = || {
        let output = vault.status(&[]);
        assert!(output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        text.lines()
            .find_map(|line| line.strip_prefix("saved keys: "))
            .map(str::to_owned)
    };
    assert_eq!(line(), None);
    vault
        .store
        .set_login_sharing_audited(false, "test")
        .unwrap();
    assert_eq!(
        line().as_deref(),
        Some("Sharing logins is off on this computer. That also stops the sync of saved keys.")
    );
    // The setting for the keys themselves is still on.
    assert!(vault.json_status().get("secrets_sync").is_none());
    vault.store.record_secrets_sync(false).unwrap();
    assert_eq!(
        line().as_deref(),
        Some("Sync of saved keys is off on this computer.")
    );
}

#[test]
fn status_json_reports_the_recovery_key_state_for_setup() {
    // The writer holds the lease and the subprocess has no master key source.
    let vault = Vault::new("state");
    let stdout = vault.json_status_stdout();
    let fresh: Value = serde_json::from_str(&stdout).expect("one JSON value on stdout");
    assert_eq!(
        fresh,
        json!({
            "status": "ok",
            "serving": 0,
            "total": 0,
            "safety": {"media_keys_for_new_keys": "automatic", "terminal_widening": "allowed"},
            "recovery_key_id": null,
            "recovery_change_pending": false,
            "recovery_wrap": null,
            "recovery_opens_with": [],
            "fleet_recovery_key_id": null,
            "fleet_recovery_key_conflict": false,
            "fleet_recovery_key_known": false,
        })
    );
    // A parsed JSON object does not preserve the order of its members.
    let mut remaining = stdout.as_str();
    for member in [
        "status",
        "serving",
        "total",
        "safety",
        "media_keys_for_new_keys",
        "terminal_widening",
        "recovery_key_id",
        "recovery_change_pending",
        "recovery_wrap",
        "recovery_opens_with",
        "fleet_recovery_key_id",
        "fleet_recovery_key_conflict",
        "fleet_recovery_key_known",
    ] {
        (_, remaining) = remaining
            .split_once(&format!("\"{member}\""))
            .unwrap_or_else(|| panic!("missing or out-of-order member {member}: {stdout}"));
    }

    vault.keep_recovery_key();
    let human = vault.status(&[]);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    let id = human
        .lines()
        .find_map(|line| line.strip_prefix("recovery key id "))
        .expect("human recovery key id line");
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let kept = vault.json_status();
    assert_eq!(kept["recovery_key_id"], id);
    assert_eq!(kept["recovery_change_pending"], false);
    assert_eq!(kept["recovery_wrap"], "ok");
    assert_eq!(kept["recovery_opens_with"], json!([id]));
    assert!(!human.contains("opens this vault's backup"));

    let pending = RecoveryKey::new([0x32; 32]);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    let changing = vault.json_status();
    assert_eq!(changing["recovery_key_id"], id);
    assert_eq!(changing["recovery_change_pending"], true);
    assert_eq!(changing["recovery_wrap"], "ok");
    assert_eq!(changing["recovery_opens_with"], json!([]));

    fs::remove_file(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "missing");
    // A directory at the wrap path makes the read fail regardless of user permissions.
    fs::create_dir(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "unreadable");
}

#[test]
fn status_json_and_human_coverage_use_the_available_master_key() {
    use credentials_core::recovery::{
        lock_entry::LockEntry,
        lock_row::{LockSetActor, LockVerdict, LockVerdictReason},
    };

    let vault = Vault::with_source("coverage", true);
    let account = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let entry = LockEntry::build(account, &RecoveryKey::new([0x42; 32]), None, None)
        .unwrap()
        .validate(account)
        .unwrap();
    let id = entry.recovery_key_id();
    vault
        .store
        .accept_recovery_lock(&vault.dir, &entry, LockSetActor::Engram)
        .unwrap();
    let key_path = vault._root.join("master.key");
    let read = |extra: &[&str]| {
        let mut args = vec!["--key-path", key_path.to_str().unwrap()];
        args.extend_from_slice(extra);
        let output = vault.status(&args);
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let opening_line = format!("Recovery key {id} opens this vault's backup.");
    let covered = read(&[]);
    assert_eq!(
        covered
            .lines()
            .filter(|line| *line == opening_line.as_str())
            .count(),
        1
    );
    assert!(!covered.contains("ck auth recovery-key create"));
    assert!(!covered.contains("ck auth recovery-key import"));

    let mut row = vault.store.read_recovery_lock().unwrap().unwrap();
    row.peer_contradicts_accepted = true;
    row.verdict = Some(LockVerdict {
        entry_sha256: entry.link().body_sha256,
        reason: LockVerdictReason::PeerDiffers,
    });
    vault.store.write_recovery_lock(&row).unwrap();
    let with_key: Value = serde_json::from_str(&read(&["--json"])).unwrap();
    assert_eq!(with_key["recovery_opens_with"], json!([]));
    assert_eq!(with_key["recovery_lock"], "wrong_entry");
    assert!(with_key.get("recovery_lock_waiting").is_none());
    let human = read(&[]);
    assert!(!human.contains(&opening_line));
    assert!(human.contains("no recovery key kept: run ck auth recovery-key create"));

    // The CLI can load the vault's recorded master-key file without --key-path.
    fs::remove_file(key_path).unwrap();
    let structural = vault.json_status();
    assert_eq!(structural["recovery_opens_with"], json!([id]));
    assert!(structural.get("recovery_lock").is_none());
    assert!(structural.get("recovery_lock_waiting").is_none());
}

fn status_before_lock_members(stdout: &str) -> String {
    let value: Value = serde_json::from_str(stdout).unwrap();
    assert_eq!(value["recovery_opens_with"], json!([]));
    assert!(value.get("recovery_lock").is_none());
    assert!(value.get("recovery_lock_waiting").is_none());
    stdout.replacen(",\"recovery_opens_with\":[]", "", 1)
}

#[test]
fn fleet_status_json_samples_are_recorded_online_and_offline() {
    let vault = Vault::with_source("fleet", true);
    const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let offline = vault.json_status_stdout();
    let online = vault.online_status(&["--json"], Some(FLEET), false, None);
    let online_status: Value = serde_json::from_str(&online).unwrap();
    let mut expected: Value = serde_json::from_str(&offline).unwrap();
    assert!(expected["fleet_recovery_key_id"].is_null());
    assert_eq!(expected["fleet_recovery_key_conflict"], false);
    assert_eq!(expected["fleet_recovery_key_known"], false);
    expected["fleet_recovery_key_id"] = json!(FLEET);
    assert_eq!(online_status, expected);
    assert!(online.ends_with(&format!(
        ",\"fleet_recovery_key_id\":\"{FLEET}\",\"fleet_recovery_key_conflict\":false,\"fleet_recovery_key_known\":false}}\n"
    )));
    // The published v1 output omits fleet_recovery_key_known and recovery_opens_with.
    let v1_projection = |stdout: &str| {
        let stdout = status_before_lock_members(stdout);
        let rest = stdout
            .strip_suffix(",\"fleet_recovery_key_known\":false}\n")
            .unwrap();
        format!("{rest}}}\n")
    };
    recovery_fleet_fixture::pin(&[
        ("status-offline.json", v1_projection(&offline).as_bytes()),
        ("status-online.json", v1_projection(&online).as_bytes()),
    ]);

    let conflict: Value =
        serde_json::from_str(&vault.online_status(&["--json"], None, true, Some(true))).unwrap();
    assert!(conflict["fleet_recovery_key_id"].is_null());
    assert_eq!(conflict["fleet_recovery_key_conflict"], true);
    assert_eq!(conflict["fleet_recovery_key_known"], true);

    let human = vault.online_status(&[], Some(FLEET), false, Some(true));
    assert!(
        human.lines().any(|line| line
            == format!(
                "Your other computers have a recovery key (ID {FLEET}). Use the same one here: \
                 ck auth recovery-key import --expect-id {FLEET}"
            )),
        "{human}"
    );
    assert!(!human.contains("ck auth recovery-key create"), "{human}");
    vault.keep_recovery_key();
    let local = vault.json_status();
    let human = vault.online_status(&[], local["recovery_key_id"].as_str(), false, Some(true));
    assert!(!human.contains("Your other computers keep"));
    let human = vault.online_status(&[], Some(FLEET), false, Some(false));
    assert_eq!(
        human
            .lines()
            .filter(|line| line.starts_with("Your other computers keep"))
            .collect::<Vec<_>>(),
        [format!(
            "Your other computers keep another recovery key (id {FLEET}). Keep both: each key \
             opens the vault of the computer that made it. To use one for all, see \
             ck auth help recovery-key import."
        )]
    );
    let human = vault.online_status(&[], None, true, None);
    assert_eq!(
        human
            .lines()
            .filter(|line| line.starts_with("Your other computers keep"))
            .collect::<Vec<_>>(),
        [
            "Your other computers keep different recovery keys. Keep them all: each key opens \
             the vault of the computer that made it. To use one for all, see \
             ck auth help recovery-key import."
        ]
    );
}

#[test]
fn fleet_status_json_samples_distinguish_known_none_from_not_known_yet() {
    let vault = Vault::with_source("fleet-known", true);
    const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let known_none = vault.online_status(&["--json"], None, false, Some(true));
    let known_one_id = vault.online_status(&["--json"], Some(FLEET), false, Some(true));
    let not_known_yet = vault.online_status(&["--json"], None, false, Some(false));
    for (stdout, id, known) in [
        (&known_none, None, true),
        (&known_one_id, Some(FLEET), true),
        (&not_known_yet, None, false),
    ] {
        let value: Value = serde_json::from_str(stdout).unwrap();
        assert_eq!(value["fleet_recovery_key_id"], json!(id));
        assert_eq!(value["fleet_recovery_key_conflict"], false);
        assert_eq!(value["fleet_recovery_key_known"], known);
    }
    recovery_fleet_fixture::pin_v1_1(&[
        (
            "status-known-none.json",
            status_before_lock_members(&known_none).as_bytes(),
        ),
        (
            "status-known-one-id.json",
            status_before_lock_members(&known_one_id).as_bytes(),
        ),
        (
            "status-not-known-yet.json",
            status_before_lock_members(&not_known_yet).as_bytes(),
        ),
    ]);
}

#[test]
fn status_json_refuses_an_unreadable_recovery_state_without_stdout() {
    let vault = Vault::new("read-error");
    vault.keep_recovery_key();
    let conn = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE audit_log SET payload_hash = 'invalid' WHERE op = 'recovery_key_created'",
            [],
        )
        .unwrap(),
        1
    );

    let human = vault.status(&[]);
    let json = vault.status(&["--json"]);
    assert_eq!(human.status.code(), Some(18));
    assert!(String::from_utf8_lossy(&human.stderr).contains("recovery_store_unreadable"));
    assert_eq!(json.status.code(), human.status.code());
    assert_eq!(json.stderr, human.stderr);
    assert!(json.stdout.is_empty());
}
