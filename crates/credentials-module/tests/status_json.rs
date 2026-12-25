#![forbid(unsafe_code)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/recovery_fleet_fixture.rs"]
mod recovery_fleet_fixture;
#[allow(dead_code)] // Only this test target uses the generic server directly.
#[path = "common/route_daemon.rs"]
mod route_daemon;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{vault_id_for, MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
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
        let sqlite = open_sqlite(&StorageDescriptor {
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
        let key_id = self.store.key_id().to_hex();
        let vault_id: String = vault_id_for(&self.dir)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut result = credentials_core::admin_ops::status_result(&[], &[], 0, false);
        result["fleet_recovery_key_id"] = json!(id);
        result["fleet_recovery_key_conflict"] = json!(conflict);
        if let Some(known) = known {
            result["fleet_recovery_key_known"] = json!(known);
        }
        let peer = route_daemon::spawn_route_server(&self._root, move |mut stream| async move {
            while let Some(request) = read_frame(&mut stream).await.unwrap() {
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
                        assert_eq!(op, json!({"op":"admin.status","v":1}));
                        json!({"result": result})
                    }
                    _ => panic!("unexpected status route request"),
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
                if body["method"] == "admin.op" {
                    return;
                }
            }
            panic!("status did not request admin.status");
        });
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        let output = command
            .arg("--data-dir")
            .arg(&self.dir)
            .arg("--key-path")
            .arg(self._root.join("master.key"))
            .arg("--subc")
            .arg(&peer.connection)
            .arg("status")
            .args(args)
            .output()
            .unwrap();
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
}

#[path = "fixtures/bot-grants-switch-v1/check.rs"]
mod switch_samples;

#[test]
fn policy_migration_status_pins_one_json_sample_per_phase() {
    use credentials_core::fleet_record_guard::ResultState;
    use credentials_core::test_support::fleet_records::{device_grant, grant, grant_input};

    const MACHINE: &str = "0000000000000000000000000000000a";
    const FLEET: &str = "0000000000000000000000000000000f";
    let Vault {
        store,
        _root: root,
        dir,
        ..
    } = Vault::with_source("policy-migration", true);
    drop(store);
    let mut conn = rusqlite::Connection::open(dir.join("store.db")).unwrap();
    let samples: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/policy_migration_status.json")).unwrap();
    let status = |flags: &[&str]| {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        let output = command
            .arg("--data-dir")
            .arg(&dir)
            .arg("--key-path")
            .arg(root.join("master.key"))
            .args(["policy", "migrate", "status"])
            .args(flags)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    for (sample, grant_number, phase) in [
        (&samples[0], 0, "none"),
        (&samples[1], 2, "frozen"),
        (&samples[2], 3, "switched"),
    ] {
        if phase != "none" {
            // Seed stored status records, independent of the CLI output. The guard
            // tests exercise real signed delivery and switching across a restart.
            let tx = conn.transaction().unwrap();
            tx.execute("DELETE FROM agent_policy_migration", [])
                .unwrap();
            tx.execute("DELETE FROM agent_policy_migration_withdrawals", [])
                .unwrap();
            let id = format!("{grant_number:032x}");
            let input = grant_input(id.clone(), MACHINE);
            let (record, payload) = grant(input.clone(), FLEET, 1, 10);
            let body = record.canonical_bytes().unwrap();
            let kind = serde_json::to_string(&record.kind()).unwrap();
            let device_key = p256::ecdsa::SigningKey::from_bytes((&[9; 32]).into()).unwrap();
            let (record_key, _) = device_grant(input, FLEET, 1, 10, &device_key);
            let switched_at = (phase == "switched").then_some(20);
            tx.execute(
                "INSERT INTO agent_policy_migration
                 (singleton, phase, policy_version, policy_sha256, grant_id, record_bytes,
                  payload_bytes, deliver_until_ms, filing, card_state, frozen_at_ms, switched_at_ms)
                 VALUES (1, ?1, 8, ?2, ?3, ?4, ?5, 10, 'filed', 'answered', 1, ?6)",
                rusqlite::params![phase, "a".repeat(64), id, body, payload, switched_at],
            )
            .unwrap();
            let record = |digest: &str, phase, state, reason| {
                tx.execute(
                    "INSERT INTO fleet_held_records (record_id, record_digest, kind, fleet_id, phase, answer)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![id, digest, kind, FLEET, phase,
                        json!({"state":state, "reason":reason, "superseded_by":null}).to_string()],
                ).unwrap();
            };
            if phase == "frozen" {
                record(
                    &record_key.digest,
                    "final",
                    ResultState::Refused,
                    Some("window_ended"),
                );
                record(
                    &"b".repeat(64),
                    "held",
                    ResultState::Waiting,
                    Some("migration_held"),
                );
                tx.execute(
                    "INSERT INTO agent_policy_migration_refusals VALUES (?1, ?2, 'migration_held', 'record_bytes', 2)",
                    rusqlite::params![id, "b".repeat(64)],
                ).unwrap();
                tx.execute("INSERT INTO agent_policy_migration_withdrawals VALUES (?1, NULL, 4102444800000)",
                    [format!("{:032x}", 1)]).unwrap();
            } else {
                record(&record_key.digest, "accepted", ResultState::Applied, None);
            }
            tx.commit().unwrap();
        }
        let actual: Value = serde_json::from_str(&status(&["--json"])).unwrap();
        assert_eq!(&actual, sample, "phase {phase}");
        match phase {
            "none" => switch_samples::pin("status-none", &actual),
            "frozen" => switch_samples::pin("status-window-ended-with-withdrawal", &actual),
            _ => {}
        }
        if phase == "frozen" {
            let human = status(&[]);
            assert!(human.contains("phase: frozen\npolicy version: 8\n"));
            assert!(human.contains("delivery state: received, refused: window_ended\n"));
            assert!(human.contains("card unknown, drop after 4102444800000 ms: not attempted"));
            assert!(human.contains(&format!("{}: received, held: record_bytes", "b".repeat(64))));
        }
    }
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
            .find(|line| line.starts_with("your other computers can't see or remove this computer's secret permissions yet"))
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
            line.starts_with(
                "your other computers can't see or remove this computer's secret permissions yet",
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
        "your other computers can't see or remove this computer's secret permissions yet: Code Tools on this computer can't \
         wait for the vault's approval card yet. Update CortexKit, then try again."
    );
    assert_eq!(
        secret_permissions_line(
            &vault,
            json!({"code":"apps_feature_missing", "kind":"desktop",
                "feature":"grant-card-alternatives"})
        ),
        "your other computers can't see or remove this computer's secret permissions yet: Alfonso on this computer can't show \
         the vault's new cards yet. Update it, then try again."
    );
    // Only the command needs the live Fonsos, so they are not why the vault waits.
    let nothing_else = [Value::Null, json!({"code":"agent_heads_unavailable"})];
    for other in nothing_else.clone() {
        let line = secret_permissions_line(&vault, other);
        assert!(line.contains("dry-run shows what is missing"), "{line}");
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
        "your other computers can't see or remove this computer's secret permissions yet, because 1 temporary permission must end \
         first, and then this is still missing: Approvals does not declare \
         consent-app-features/v1. Update Approvals."
    );
    for other in nothing_else {
        assert_eq!(
            secret_permissions_line(&vault, other),
            "your other computers can't see or remove this computer's secret permissions yet: the vault changes that by itself when \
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

    let pending = RecoveryKey::new([0x32; 32]);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    let changing = vault.json_status();
    assert_eq!(changing["recovery_key_id"], id);
    assert_eq!(changing["recovery_change_pending"], true);
    assert_eq!(changing["recovery_wrap"], "ok");

    fs::remove_file(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "missing");
    // A directory at the wrap path makes the read fail regardless of user permissions.
    fs::create_dir(&vault.wrap).unwrap();
    assert_eq!(vault.json_status()["recovery_wrap"], "unreadable");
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
    // Omit just the new member to compare against the published v1 output.
    let v1_projection = |stdout: &str| {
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
        ("status-known-none.json", known_none.as_bytes()),
        ("status-known-one-id.json", known_one_id.as_bytes()),
        ("status-not-known-yet.json", not_known_yet.as_bytes()),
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
