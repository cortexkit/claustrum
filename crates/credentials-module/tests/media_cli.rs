#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::ckdev_binary;
use credentials_core::admin_ops::{self, AdminOpBody};
use credentials_core::settings::{MediaKeysForNewKeys, SafetySettings, TerminalWidening};
use credentials_core::store::EncryptedStore;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use subc_protocol::{Flags, Frame, FrameType, Priority};
use subc_transport::{
    authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
};
use tokio::sync::oneshot;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
/// Ends a wait that would never end. It isn't a measurement: a machine that runs two test
/// programs at once may take seconds to start one more process.
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(60);
const KEY: &str = "media-fixture-key-canary";
const KEY_ANSWER: &[u8] = b"media-fixture-key-canary\r";
const KEY_QUESTION: &str = "Let voice and media use this key? They are billed to it. [y/N]";
const HINT: &str = "voice and media can't use this key; to allow it: ";
const OPENAI: &str = "apikey:openai";

struct Vault(PathBuf);

impl Vault {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "ck-media-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("key.txt"), KEY).unwrap();
        let vault = Self(root);
        checked(vault.command(&["bootstrap"]).output().unwrap());
        credentials_core::test_support::write_ready_store(&vault.0.join("vault"));
        vault
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        // A private home lets the real import picker see only its fixture auth file.
        isolated_cli::isolate_in(&mut command, &self.0.join("home"));
        command
            .current_dir(&self.0)
            .args(args)
            .arg("--data-dir")
            .arg(self.0.join("vault"))
            .arg("--key-path")
            .arg(self.0.join("master.key"));
        command
    }

    fn store(&self) -> EncryptedStore {
        let data_dir = self.0.join("vault");
        let key = credentials_core::resolver::resolve(
            &credentials_core::resolver::ResolverConfig {
                data_dir: data_dir.clone(),
                source: credentials_core::resolver::KeySource::OperatorPath {
                    path: self.0.join("master.key"),
                },
            },
            None,
        )
        .unwrap();
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        EncryptedStore::open(sqlite, key).unwrap()
    }

    fn terminal(&self, args: &[&str], steps: &[(&str, &[u8], bool)]) -> String {
        checked_terminal(self.command(args), steps)
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn checked(output: Output) -> Output {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn checked_terminal(command: Command, steps: &[(&str, &[u8], bool)]) -> String {
    let (status, screen) = terminal_cli::run(command, steps);
    assert!(status.success(), "terminal command failed: {screen}");
    assert!(!screen.contains(KEY), "key appeared in terminal output");
    screen
}

fn record_ask(store: &EncryptedStore) {
    store
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Ask,
            ..SafetySettings::default()
        })
        .unwrap();
}

#[test]
fn media_cli_put_asks_once_before_the_key_and_defaults_to_no() {
    let vault = Vault::new();
    record_ask(&vault.store());
    for (id, reply, groups) in [
        (
            "apikey:openai:yes",
            b"y\r".as_slice(),
            ["llm-provider", "media-provider"].as_slice(),
        ),
        (
            "apikey:openai:no",
            b"\r".as_slice(),
            ["llm-provider"].as_slice(),
        ),
    ] {
        let screen = vault.terminal(
            &["put", "--id", id],
            &[
                (KEY_QUESTION, reply, false),
                ("Value (hidden)", KEY_ANSWER, true),
            ],
        );
        assert_eq!(screen.matches(KEY_QUESTION).count(), 1, "{screen}");
        assert!(!screen.contains(HINT), "{screen}");
        assert_eq!(vault.store().categories(id).unwrap(), groups);
    }
}

#[test]
fn media_cli_piped_put_prints_an_executable_hint_only_on_stderr() {
    let vault = Vault::new();
    record_ask(&vault.store());
    let output = checked(
        vault
            .command(&["put", "--id", OPENAI, "--payload-file", "key.txt"])
            .stdin(Stdio::piped())
            .output()
            .unwrap(),
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stdout.contains(HINT), "{stdout}");
    assert!(!stderr.contains(KEY_QUESTION), "{stderr}");
    let command = format!("ck auth set-category {OPENAI} --add media-provider");
    let printed = stderr.lines().find_map(|line| line.strip_prefix(HINT));
    assert_eq!(printed, Some(command.as_str()), "{stderr}");
    assert_eq!(vault.store().categories(OPENAI).unwrap(), ["llm-provider"]);
    let args: Vec<_> = printed.unwrap().split_whitespace().skip(2).collect();
    checked(vault.command(&args).output().unwrap());
    assert_eq!(
        vault.store().categories(OPENAI).unwrap(),
        ["llm-provider", "media-provider"]
    );
}

#[test]
fn media_cli_explicit_category_and_replacement_do_not_ask() {
    let vault = Vault::new();
    record_ask(&vault.store());
    for args in [
        ["put", "--id", OPENAI, "--category", "media-provider"].as_slice(),
        ["put", "--id", OPENAI, "--replace"].as_slice(),
    ] {
        let screen = vault.terminal(args, &[("Value (hidden)", KEY_ANSWER, true)]);
        assert!(!screen.contains(KEY_QUESTION), "{screen}");
        assert!(!screen.contains(HINT), "{screen}");
        assert_eq!(
            vault.store().categories(OPENAI).unwrap(),
            ["media-provider"]
        );
    }
}

#[test]
fn media_cli_other_login_honors_the_same_run_pick_and_asks_on_reuse() {
    let vault = Vault::new();
    record_ask(&vault.store());
    let picker = (
        "Select provider to login (type to search)",
        b"Other API key provider\r".as_slice(),
        false,
    );
    let screen = vault.terminal(
        &["login"],
        &[
            picker,
            (
                "Provider name (optionally provider:label)",
                b"mediavendor:first\r",
                false,
            ),
            (
                "Groups for this provider",
                b"\x1b[B\x1b[B\x1b[B\x1b[B \r",
                false,
            ),
            (
                "Which models may this key run? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Which addresses may receive this key?", b"\r", false),
            ("Which provider is this in Fusiform's list?", b"\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Enter API key for mediavendor:first", KEY_ANSWER, true),
        ],
    );
    assert!(!screen.contains(KEY_QUESTION), "{screen}");
    assert!(!screen.contains(HINT), "{screen}");
    assert_eq!(
        vault
            .store()
            .categories("apikey:mediavendor:first")
            .unwrap(),
        ["media-provider"]
    );

    let screen = vault.terminal(
        &["login"],
        &[
            picker,
            (
                "Provider name (optionally provider:label)",
                b"mediavendor:second\r",
                false,
            ),
            (KEY_QUESTION, b"n\r", false),
            ("Enter API key for mediavendor:second", KEY_ANSWER, true),
        ],
    );
    assert_eq!(screen.matches(KEY_QUESTION).count(), 1, "{screen}");
    assert!(!screen.contains(HINT), "{screen}");
    let store = vault.store();
    assert!(store
        .categories("apikey:mediavendor:second")
        .unwrap()
        .is_empty());
    assert_eq!(
        store.categories("apikey:mediavendor:first").unwrap(),
        ["media-provider"]
    );
}

#[test]
fn media_cli_catalog_login_asks_before_the_key() {
    let vault = Vault::new();
    record_ask(&vault.store());
    let screen = vault.terminal(
        &["login", "--provider", "zerogpu"],
        &[
            (KEY_QUESTION, b"y\r", false),
            ("Enter API key for ZeroGPU", KEY_ANSWER, true),
        ],
    );
    assert_eq!(screen.matches(KEY_QUESTION).count(), 1, "{screen}");
    assert!(!screen.contains(HINT), "{screen}");
    assert_eq!(
        vault.store().categories("apikey:zerogpu").unwrap(),
        ["llm-provider", "media-provider"]
    );
}

#[test]
fn media_cli_import_picker_asks_once_for_each_new_media_id() {
    let vault = Vault::new();
    record_ask(&vault.store());
    let opencode = vault.0.join("home/share/opencode");
    std::fs::create_dir_all(&opencode).unwrap();
    std::fs::write(
        opencode.join("auth.json"),
        serde_json::to_vec(&serde_json::json!({
            "openai": {"type": "api", "key": KEY},
            "zerogpu": {"type": "api", "key": KEY},
        }))
        .unwrap(),
    )
    .unwrap();
    let openai_prompt = "Let voice and media use apikey:openai? They are billed to it. [y/N]";
    let zerogpu_prompt = "Let voice and media use apikey:zerogpu? They are billed to it. [y/N]";
    let screen = vault.terminal(
        &["import"],
        &[
            ("Detected accounts", b" \r", false),
            ("Credential id", b"\r", false),
            ("Credential id", b"\r", false),
            ("Import this batch?", b"y", false),
            (openai_prompt, b"y\r", false),
            (zerogpu_prompt, b"\r", false),
        ],
    );
    assert_eq!(screen.matches(openai_prompt).count(), 1, "{screen}");
    assert_eq!(screen.matches(zerogpu_prompt).count(), 1, "{screen}");
    assert!(!screen.contains(HINT), "{screen}");
    let store = vault.store();
    assert_eq!(
        store.categories(OPENAI).unwrap(),
        ["llm-provider", "media-provider"],
        "{screen}"
    );
    assert_eq!(
        store.categories("apikey:zerogpu").unwrap(),
        ["llm-provider"]
    );
}

#[test]
fn media_cli_flag_import_asks_using_the_new_id() {
    let vault = Vault::new();
    record_ask(&vault.store());
    std::fs::write(
        vault.0.join("auth.json"),
        serde_json::to_vec(&serde_json::json!({
            "openai": {"type": "api", "key": KEY},
        }))
        .unwrap(),
    )
    .unwrap();
    let id = "apikey:openai:manual";
    let prompt = "Let voice and media use apikey:openai:manual? They are billed to it. [y/N]";
    let screen = vault.terminal(
        &[
            "import",
            "--source",
            "opencode",
            "--id",
            id,
            "--json",
            "auth.json",
        ],
        &[(prompt, b"y\r", false)],
    );
    assert_eq!(screen.matches(prompt).count(), 1, "{screen}");
    assert!(!screen.contains(HINT), "{screen}");
    assert_eq!(
        vault.store().categories(id).unwrap(),
        ["llm-provider", "media-provider"]
    );
}

const RAISE_AT_COMMIT: &str = "apikey:openai:raise";

#[test]
fn media_cli_live_route_uses_plain_store_at_automatic_and_reports_a_commit_time_raise() {
    let vault = Vault::new();
    let route = Route::start(&vault);
    let put = |id| {
        let mut command = vault.command(&["put", "--id", id, "--payload-file", "key.txt"]);
        command.arg("--subc").arg(&route.connection);
        command
    };

    let automatic = checked_terminal(put(OPENAI), &[]);
    assert!(!automatic.contains(KEY_QUESTION), "{automatic}");
    assert!(!automatic.contains(HINT), "{automatic}");

    let raised = checked_terminal(put(RAISE_AT_COMMIT), &[]);
    assert!(!raised.contains(KEY_QUESTION), "{raised}");
    assert!(raised.contains(HINT), "{raised}");

    let yes = "apikey:openai:live-yes";
    let answered = checked_terminal(put(yes), &[(KEY_QUESTION, b"y\r", false)]);
    assert_eq!(answered.matches(KEY_QUESTION).count(), 1, "{answered}");
    assert!(!answered.contains(HINT), "{answered}");

    let piped = "apikey:openai:live-piped";
    let output = checked(put(piped).stdin(Stdio::piped()).output().unwrap());
    assert!(String::from_utf8_lossy(&output.stderr).contains(HINT));

    assert_eq!(
        *route.stores.lock().unwrap(),
        [None, None, Some(true), Some(false)]
    );
    drop(route);
    let store = vault.store();
    for (id, media) in [
        (OPENAI, true),
        (RAISE_AT_COMMIT, false),
        (yes, true),
        (piped, false),
    ] {
        assert_eq!(
            store
                .categories(id)
                .unwrap()
                .iter()
                .any(|group| group == "media-provider"),
            media,
            "{id}"
        );
    }
}

#[test]
fn approval_cli_waits_on_true_and_sends_the_deposit_after_a_preview_refusal() {
    let vault = Vault::new();
    let mut cases = vec![
        (Ok(true), None, 0, "waiting for you to verify it's you: Add fixture access\n"),
        (Ok(true), Some("approval_declined/permanent"), 7,
            "waiting for you to verify it's you: Add fixture access\nrefused: approval_declined\n"),
        (Ok(true), Some("approval_unavailable/transient: reason=app_only"), 8,
            "waiting for you to verify it's you: Add fixture access\nrefused: approval_unavailable (app_only)\n\
             At the safety level Locked, only the Alfonso app can make this change. If Alfonso doesn't offer it, lower the safety level there first.\n"),
        (Ok(false), Some("approval_stale/transient"), 8, "refused: approval_stale\n"),
    ];
    for reason in ["admin op body not decodable", "admin op body too large"] {
        cases.push((Err(reason), None, 0, ""));
    }
    for (index, (preview, refusal, exit, stderr)) in cases.into_iter().enumerate() {
        let route = Route::start_with(&vault, Some(ApprovalReply { preview, refusal }));
        let id = format!("apikey:openai:approval-{index}");
        let output = vault
            .command(&[
                "put",
                "--id",
                &id,
                "--category",
                "llm-provider",
                "--payload-file",
                "key.txt",
            ])
            .arg("--subc")
            .arg(&route.connection)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if exit == 0 {
            let actual = String::from_utf8_lossy(&output.stderr);
            let waiting: Vec<_> = actual
                .lines()
                .filter(|line| line.starts_with("waiting for "))
                .collect();
            assert_eq!(waiting, stderr.lines().collect::<Vec<_>>());
        } else {
            assert_eq!(output.stderr, stderr.as_bytes());
        }
        drop(route);
        let store = vault.store();
        if exit == 0 {
            assert!(store.get(&id).unwrap().payload.expose() == KEY.as_bytes());
        } else {
            assert!(matches!(
                store.meta(&id),
                Err(credentials_core::store::StoreOpError::NotFound)
            ));
        }
    }
}

#[test]
fn approval_cli_offline_refuses_widening_but_allows_removal_and_matches_live_status() {
    let vault = Vault::new();
    checked(
        vault
            .command(&["put", "--id", OPENAI, "--payload-file", "key.txt"])
            .output()
            .unwrap(),
    );
    let store = vault.store();
    store
        .record_safety_raises(SafetySettings {
            media_keys_for_new_keys: MediaKeysForNewKeys::Ask,
            terminal_widening: TerminalWidening::Approve,
        })
        .unwrap();
    let before = store.audit_tip().unwrap();
    drop(store);

    let route = Route::start(&vault);
    let live = checked(
        vault
            .command(&["status"])
            .arg("--subc")
            .arg(&route.connection)
            .output()
            .unwrap(),
    );
    // Omit --subc while the lease is still held to exercise the lease-free reader.
    let lease_free = checked(vault.command(&["status"]).output().unwrap());
    for output in [live, lease_free] {
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            text.lines().find(|line| line.starts_with("safety: ")),
            Some("safety: voice and media keys ask; terminal access changes approve")
        );
    }
    drop(route);

    let widening = vault
        .command(&["mint-handle", "--id", OPENAI])
        .output()
        .unwrap();
    assert_eq!(widening.status.code(), Some(9));
    assert_eq!(widening.stderr, b"refused: approval_requires_vault: this change gives something new access and needs you to verify it's you; start the vault module and run the command again\n");
    assert!(widening.stdout.is_empty());
    assert_eq!(vault.store().audit_tip().unwrap(), before);
    checked(vault.command(&["remove", "--id", OPENAI]).output().unwrap());
}

#[derive(Clone, Copy)]
struct ApprovalReply {
    preview: Result<bool, &'static str>,
    refusal: Option<&'static str>,
}

const ACCOUNT_SIGN_KEY: &str = "signing:ck-account-machine:1";

fn account_approval_vault() -> Vault {
    let vault = Vault::new();
    checked(
        vault
            .command(&[
                "mint-signing-key",
                "--id",
                ACCOUNT_SIGN_KEY,
                "--operator-sign",
            ])
            .output()
            .unwrap(),
    );
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../credentials-core/tests/fixtures/account-approval-v1/transcripts.json"
    ))
    .unwrap();
    std::fs::write(
        vault.0.join("approval.bin"),
        fixture["approvals"][0]["transcript"].as_str().unwrap(),
    )
    .unwrap();
    vault
}

#[test]
fn account_approval_cli_prints_preview_and_existing_refusals_only_to_stderr() {
    let vault = account_approval_vault();
    let before = vault.store().audit_tip().unwrap();
    for (refusal, exit, text) in [
        (
            "approval_declined/permanent",
            7,
            "refused: approval_declined",
        ),
        (
            "approval_unavailable/transient: reason=no_presence",
            8,
            "refused: approval_unavailable (no_presence)",
        ),
        ("approval_stale/transient", 8, "refused: approval_stale"),
    ] {
        let route = Route::start_with(
            &vault,
            Some(ApprovalReply {
                preview: Ok(true),
                refusal: Some(refusal),
            }),
        );
        let output = vault
            .command(&[
                "sign",
                "--id",
                ACCOUNT_SIGN_KEY,
                "--payload-file",
                "approval.bin",
            ])
            .arg("--subc")
            .arg(&route.connection)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit));
        assert!(output.stdout.is_empty());
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        let mut lines = stderr.lines();
        assert_eq!(lines.next(), Some("waiting for you to verify it's you: Let the new device with the code 0902-8992-6003 into your CortexKit account?"));
        assert_eq!(lines.next(), Some(text));
        drop(route);
        assert_eq!(vault.store().audit_tip().unwrap(), before);
    }
}

#[test]
fn account_approval_cli_refuses_offline_signing_with_exit_nine() {
    let vault = account_approval_vault();
    let before = vault.store().audit_tip().unwrap();
    let output = vault
        .command(&[
            "sign",
            "--id",
            ACCOUNT_SIGN_KEY,
            "--payload-file",
            "approval.bin",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(9));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"refused: approval_requires_vault: this change gives something new access and needs you to verify it's you; start the vault module and run the command again\n");
    assert_eq!(vault.store().audit_tip().unwrap(), before);
}

/// A loopback route holds the writer lease and applies incoming stores with the
/// real core applier, recording only the media-use choice supplied on the wire.
struct Route {
    connection: PathBuf,
    stores: Arc<Mutex<Vec<Option<bool>>>>,
    server: Option<(oneshot::Sender<()>, std::thread::JoinHandle<()>)>,
}

impl Route {
    fn start(vault: &Vault) -> Self {
        Self::start_with(vault, None)
    }

    fn start_with(vault: &Vault, approval: Option<ApprovalReply>) -> Self {
        let store = vault.store();
        let key_id = store.key_id().to_hex();
        let vault_id = credentials_core::vault_id_for(&vault.0.join("vault"))
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connection = vault.0.join("route.json");
        let transport_key = vec![9; 32];
        let daemon_id = [4; 16];
        connection_file::write_atomic(
            &connection,
            &ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![Endpoint {
                    host: addr.ip().to_string(),
                    port: addr.port(),
                }],
                key: transport_key.clone(),
                daemon_id,
                pid: std::process::id(),
                daemon_ver: "test".into(),
            },
        )
        .unwrap();
        let stores = Arc::new(Mutex::new(Vec::new()));
        let seen = stores.clone();
        let (stop, mut stopped) = oneshot::channel();
        let join = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    loop {
                        let (mut stream, _) = tokio::select! {
                            _ = &mut stopped => return,
                            accepted = listener.accept() => accepted.unwrap(),
                        };
                        authenticate_server(
                            &mut stream,
                            &transport_key,
                            &daemon_id,
                            "test",
                            HANG_GUARD,
                        )
                        .await
                        .unwrap();
                        loop {
                            let request = tokio::select! {
                                _ = &mut stopped => return,
                                frame = read_frame(&mut stream) => frame.unwrap(),
                            };
                            let Some(request) = request else {
                                break;
                            };
                            let body: serde_json::Value =
                                serde_json::from_slice(&request.body).unwrap();
                            let (kind, reply) =
                                route_reply(&store, &seen, &key_id, &vault_id, &body, approval);
                            let response = Frame::build(
                                kind,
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
        });
        Self {
            connection,
            stores,
            server: Some((stop, join)),
        }
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        if let Some((stop, join)) = self.server.take() {
            let _ = stop.send(());
            if !std::thread::panicking() {
                join.join().unwrap();
            }
        }
    }
}

fn route_reply(
    store: &EncryptedStore,
    seen: &Mutex<Vec<Option<bool>>>,
    key_id: &str,
    vault_id: &str,
    request: &serde_json::Value,
    approval: Option<ApprovalReply>,
) -> (FrameType, serde_json::Value) {
    use serde_json::json;
    let reply = match (request["op"].as_str(), request["method"].as_str()) {
        (Some("catalog.list"), _) => {
            json!({"modules": [{"module_id": credentials_core::MODULE_ID}]})
        }
        (Some("route.open"), _) => json!({"route_channel": 7, "route_epoch": 3}),
        (_, Some("admin.challenge")) => json!({"result": {
            "nonce_hex": "00".repeat(credentials_core::admin_auth::ADMIN_NONCE_LEN),
            "key_id_hex": key_id, "vault_id_hex": vault_id,
        }}),
        (_, Some("admin.op")) => {
            let op: AdminOpBody =
                serde_json::from_str(request["params"]["op_body"].as_str().unwrap()).unwrap();
            match &op {
                AdminOpBody::ApprovalPreview { v, body } => {
                    assert_eq!(*v, admin_ops::ADMIN_OP_SCHEMA_V2);
                    if let AdminOpBody::StoreWithCategories { record, .. } = body.as_ref() {
                        assert!(record.payload.expose().is_empty());
                    }
                    if let AdminOpBody::OperatorSign { .. } = body.as_ref() {
                        let summary = body
                            .account_approval_summary()
                            .expect("approved text has an advisory question");
                        return (
                            FrameType::Response,
                            json!({"result":{"confirm":true,"summary":summary}}),
                        );
                    }
                    let preview = match body.as_ref() {
                        AdminOpBody::StoreWithCategories { .. } => {
                            approval.map_or(Ok(false), |approval| approval.preview)
                        }
                        _ => Ok(false),
                    };
                    return match preview {
                        Ok(true) => (
                            FrameType::Response,
                            json!({"result":{"confirm":true,"summary":"Add fixture access"}}),
                        ),
                        Ok(false) => (FrameType::Response, json!({"result":{"confirm":false}})),
                        Err(message) => (FrameType::Error, json!({"message":message})),
                    };
                }
                AdminOpBody::Store { id, .. } => {
                    seen.lock().unwrap().push(None);
                    if id == RAISE_AT_COMMIT {
                        record_ask(store);
                    }
                }
                AdminOpBody::StoreWithMediaChoice { v, media, .. } => {
                    assert_eq!(*v, admin_ops::ADMIN_OP_SCHEMA_V2);
                    seen.lock().unwrap().push(Some(*media));
                }
                AdminOpBody::StoreWithCategories { .. } => {
                    if let Some(message) = approval.and_then(|approval| approval.refusal) {
                        return (FrameType::Error, json!({"message":message}));
                    }
                }
                AdminOpBody::OperatorSign { .. } => {
                    let message = approval
                        .and_then(|approval| approval.refusal)
                        .expect("test provides a signing refusal");
                    return (FrameType::Error, json!({"message":message}));
                }
                AdminOpBody::Status { .. } | AdminOpBody::SetProviders { .. } => {}
                // The status asks for this, too, and says nothing about it when it's refused.
                AdminOpBody::RecoveryTransferStatus(_) => {
                    return (FrameType::Error, json!({"message":"unsupported"}));
                }
                AdminOpBody::SecretSwitchDryRun(_) => {
                    return (
                        FrameType::Response,
                        json!({"result":{"refusal":{"code":"fleet_unnamed"}}}),
                    );
                }
                _ => panic!("unexpected admin op: {}", op.op_name()),
            }
            match admin_ops::apply(
                store,
                op,
                "media-cli-test",
                credentials_core::admin_approval::ApprovalContext::Exempt,
            ) {
                Ok(result) => json!({"result": result}),
                Err(error) => return (FrameType::Error, json!({"message": error.to_string()})),
            }
        }
        _ => panic!("unexpected route request"),
    };
    (FrameType::Response, reply)
}
