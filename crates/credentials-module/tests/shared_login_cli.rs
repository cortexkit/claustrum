//! A person with two computers, at the one that only borrows a login. Each test does what the
//! vault's text says and types the commands that it names.
//!
//! Provider replies come from a file, which only a debug build reads.
#![cfg(all(unix, debug_assertions))]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::{AuditCtx, AuditOp},
    federation::{
        NewRemoteRecord, RemoteHomeState, RemoteWatchApplyMode, RemoteWatchRow, VAULT_TRANSFER_ID,
    },
    hub_counters::HubGeneration,
    record::{CredentialKind, RecordIdentity, VaultRecord},
    resolver::{self, KeySource, ResolverConfig},
    shared_copy::SharedCopy,
    store::{shared_copy_read_only, EncryptedStore, HubLoginApply, HubLoginApplyMode},
    test_support::TestTempDir,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const STUDIO: &str = "fed-computer:0123456789abcdef0123456789abcdef";
const COPILOT: &str = "copilot:github";

struct Vault(TestTempDir);

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!("shared-login-{label}-{}", std::process::id()));
        let vault = Self(root);
        vault.success(&["bootstrap"]);
        credentials_core::test_support::write_ready_store(&vault.data_dir());
        vault
    }

    fn data_dir(&self) -> PathBuf {
        self.0.join("vault")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(self.data_dir())
            .arg("--key-path")
            .arg(self.0.join("master.key"));
        command
    }

    /// A command that signs in to GitHub Copilot, which answers as recorded.
    fn with_copilot(&self, args: &[&str]) -> Command {
        let inputs: Value =
            serde_json::from_str(include_str!("fixtures/login_oracle/inputs.json")).unwrap();
        let cases = inputs["cases"].as_array().unwrap();
        let case = cases
            .iter()
            .find(|case| case["name"] == "copilot_device")
            .unwrap();
        let replies = self.0.join("replies.json");
        std::fs::write(&replies, serde_json::to_vec(&case["replies"]).unwrap()).unwrap();
        let mut command = self.command(args);
        command.env("CK_AUTH_TEST_LOGIN_REPLIES", replies);
        command
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).stdin(Stdio::null()).output().unwrap()
    }

    fn success(&self, args: &[&str]) -> String {
        stdout(self.run(args))
    }

    fn store(&self) -> EncryptedStore {
        let key = resolver::resolve(
            &ResolverConfig {
                data_dir: self.data_dir(),
                source: KeySource::OperatorPath {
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
                path: self.data_dir().join("store.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        EncryptedStore::open(sqlite, key).unwrap()
    }

    /// The list that Mac Studio sends of the logins it shares.
    fn studio_shares(&self, state: RemoteHomeState, logins: &[(&str, &str)]) {
        let rows: Vec<_> = logins
            .iter()
            .map(|(id, adapter)| RemoteWatchRow {
                credential_id: (*id).into(),
                state,
                refresh_adapter: Some((*adapter).into()),
                identity: Default::default(),
                categories: Vec::new(),
                provider_ids: None,
                detected_plan: None,
                home_version: 1,
                condition: None,
                resource: (*adapter == "mcp").then(|| "https://tools.example.test/mcp".into()),
            })
            .collect();
        let store = self.store();
        store
            .remote_watch_apply_audited(STUDIO, "pair", &rows, RemoteWatchApplyMode::Full, &[])
            .unwrap();
        store
            .record_computer_names(&[(STUDIO.to_owned(), "Mac Studio".to_owned())].into())
            .unwrap();
    }

    fn copy(&self, id: &str) -> SharedCopy {
        let db = credentials_core::usable::open_store_read_only(&self.data_dir().join("store.db"))
            .unwrap();
        shared_copy_read_only(&db, id).unwrap().unwrap()
    }
}

fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The command that a line of text ends with, as arguments of `ck-auth`.
fn named_command(line: &str) -> Vec<&str> {
    let (_, command) = line.split_once(": ck auth ").expect(line);
    command.split(' ').collect()
}

#[test]
fn every_way_to_save_under_a_shared_id_says_where_the_login_lives() {
    let vault = Vault::new("every-way");
    vault.studio_shares(
        RemoteHomeState::Active,
        &[
            ("oauth:anthropic", "anthropic"),
            ("oauth:xai", "xai"),
            (COPILOT, "github-copilot"),
            ("oauth:mcp:tools", "mcp"),
            ("oauth:slack", "slack"),
            ("oauth:google-workspace", "google-workspace"),
            ("antigravity:google", "antigravity"),
            ("oauth:cursor", "cursor"),
            ("apikey:openai:work", "openai"),
        ],
    );
    let missing = vault.0.join("no-such-file");
    let missing = missing.to_str().unwrap();
    let mcp = "https://tools.example.test/mcp";
    for args in [
        // The browser, with and without the question about the provider's rules.
        vec![
            "login",
            "--provider",
            "anthropic",
            "--id",
            "oauth:anthropic",
        ],
        vec!["login", "--provider", "anthropic"],
        vec![
            "login",
            "--provider",
            "antigravity",
            "--id",
            "antigravity:google",
        ],
        vec!["login", "--provider", "xai", "--id", "oauth:xai"],
        vec!["login", "--provider", "cursor", "--id", "oauth:cursor"],
        // A device code.
        vec![
            "login",
            "--provider",
            "xai",
            "--id",
            "oauth:xai",
            "--device",
        ],
        vec!["login", "--provider", "github-copilot", "--id", COPILOT],
        vec![
            "login",
            "--provider",
            "mcp",
            "--resource",
            mcp,
            "--id",
            "oauth:mcp:tools",
        ],
        // The person's own app, whose client isn't asked for either.
        vec!["login", "--provider", "slack", "--id", "oauth:slack"],
        vec![
            "login",
            "--provider",
            "google-workspace",
            "--id",
            "oauth:google-workspace",
        ],
        // A key, and what other programs saved.
        vec![
            "login",
            "--provider",
            "openai",
            "--id",
            "apikey:openai:work",
        ],
        vec![
            "put",
            "--id",
            "apikey:openai:work",
            "--payload-file",
            missing,
        ],
        vec![
            "put",
            "--id",
            "oauth:anthropic",
            "--kind",
            "opaque",
            "--payload-file",
            missing,
        ],
        vec![
            "import",
            "--source",
            "opencode",
            "--id",
            "oauth:anthropic",
            "--json",
            missing,
        ],
    ] {
        let id = args
            .iter()
            .position(|arg| *arg == "--id")
            .map_or("oauth:anthropic", |at| args[at + 1]);
        let expected = format!("error: {}\n", vault.copy(id).refusal());
        assert!(expected.contains("lives on Mac Studio."), "{expected}");
        for replace in [false, true] {
            let mut args = args.clone();
            if replace {
                args.push("--replace");
            }
            let output = vault.run(&args);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            assert_eq!(stderr(&output), expected, "{args:?}");
            assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        }
    }

    let output = vault.run(&["put", "--id", "apikey:openai:work", "--generate-hex", "32"]);
    assert_eq!(
        stderr(&output),
        format!("error: {}\n", vault.copy("apikey:openai:work").refusal())
    );
    let output = vault.run(&[
        "login",
        "--provider",
        "slack",
        "--id",
        "oauth:slack",
        "--json",
    ]);
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reply["error"]["code"], "credential_id_is_remote");
}

#[test]
fn both_commands_that_the_refusal_names_work() {
    let here = Vault::new("advice-here");
    here.studio_shares(RemoteHomeState::NeedsReauth, &[(COPILOT, "github-copilot")]);
    let there = Vault::new("advice-there");
    stdout(
        there
            .with_copilot(&["login", "--provider", "github-copilot"])
            .output()
            .unwrap(),
    );

    let output = here.run(&["login", "--provider", "github-copilot"]);
    let refusal = stderr(&output);
    let lines: Vec<_> = refusal.lines().collect();
    assert_eq!(lines.len(), 2, "{refusal}");
    let shown = stdout(
        there
            .with_copilot(&named_command(lines[0]))
            .output()
            .unwrap(),
    );
    assert!(
        shown.contains("logged in and replaced copilot:github\n"),
        "{shown}"
    );
    let shown = stdout(
        here.with_copilot(&named_command(lines[1]))
            .output()
            .unwrap(),
    );
    assert!(
        shown.contains("logged in and stored copilot:github:work\n"),
        "{shown}"
    );
    // Now that name is taken, so the next refusal gives another one.
    assert_eq!(
        here.copy(COPILOT).free_id.as_deref(),
        Some("copilot:github:personal")
    );
}

#[test]
fn a_copy_added_by_hand_can_be_removed_as_the_refusal_says() {
    let vault = Vault::new("by-hand");
    vault
        .store()
        .remote_add_audited(&NewRemoteRecord {
            provider_ids: Vec::new(),
            credential_id: COPILOT.into(),
            home_member: STUDIO.into(),
            refresh_adapter: Some("github-copilot".into()),
            detected_plan: None,
            identity: Default::default(),
            home_version: 1,
            categories: Vec::new(),
        })
        .unwrap();
    let refusal = stderr(&vault.run(&["login", "--provider", "github-copilot"]));
    assert!(
        refusal.contains("lives on another of your computers."),
        "{refusal}"
    );
    vault.success(&named_command(refusal.lines().last().unwrap()));
    let shown = stdout(
        vault
            .with_copilot(&["login", "--provider", "github-copilot"])
            .output()
            .unwrap(),
    );
    assert!(
        shown.contains("logged in and stored copilot:github\n"),
        "{shown}"
    );
}

#[test]
fn status_and_list_say_that_a_shared_login_ended_and_that_it_works_again() {
    let vault = Vault::new("ended");
    vault.studio_shares(RemoteHomeState::NeedsReauth, &[(COPILOT, "github-copilot")]);
    let line = "needs re-login: copilot:github on Mac Studio. To sign in to it again, run this \
                on Mac Studio: ck auth login --provider github-copilot --id copilot:github --replace";
    for command in ["status", "list"] {
        let shown = vault.success(&[command]);
        assert!(shown.lines().any(|shown| shown == line), "{shown}");
    }
    // The other computer reports the fault, so this vault stays healthy.
    let status = vault.success(&["status"]);
    assert!(status.starts_with("vault: ok (0/0 serving)\n"), "{status}");
    let status: Value = serde_json::from_str(&vault.success(&["status", "--json"])).unwrap();
    assert_eq!(status["status"], "ok");
    assert_eq!(
        status["remote_credentials"],
        json!([{
            "id": COPILOT, "categories": [], "state": "needs_reauth", "needs_sign_in": true,
            "home_computer": STUDIO, "home_computer_name": "Mac Studio",
        }])
    );

    vault.studio_shares(RemoteHomeState::Active, &[(COPILOT, "github-copilot")]);
    for command in ["status", "list"] {
        assert!(!vault.success(&[command]).contains("needs re-login"));
    }
    let status: Value = serde_json::from_str(&vault.success(&["status", "--json"])).unwrap();
    assert_eq!(status["remote_credentials"][0]["state"], "active");
    assert!(status["remote_credentials"][0]
        .get("needs_sign_in")
        .is_none());
}

#[test]
fn status_names_the_logins_of_a_removed_computer_until_the_person_signs_in_here() {
    let vault = Vault::new("lost");
    vault.studio_shares(RemoteHomeState::Active, &[(COPILOT, "github-copilot")]);
    assert!(!vault.success(&["status"]).contains("no longer paired"));
    vault
        .store()
        .remove_hub_login_home_audited(STUDIO, None)
        .unwrap();

    let status = vault.success(&["status"]);
    let mut lines = status
        .lines()
        .skip_while(|line| !line.contains("no longer paired"));
    assert_eq!(
        lines.next(),
        Some(
            "Mac Studio is no longer paired with this computer. These logins lived there and \
             are gone from here. You can sign in to them on this computer now:"
        )
    );
    let login = lines.next().unwrap();
    assert!(
        login.starts_with("  copilot:github: ck auth login "),
        "{login}"
    );
    let json: Value = serde_json::from_str(&vault.success(&["status", "--json"])).unwrap();
    assert_eq!(json["lost_logins"][0]["credential_id"], COPILOT);
    assert_eq!(json["lost_logins"][0]["home_computer_name"], "Mac Studio");

    stdout(vault.with_copilot(&named_command(login)).output().unwrap());
    let status = vault.success(&["status"]);
    assert!(!status.contains("no longer paired"), "{status}");
    let json: Value = serde_json::from_str(&vault.success(&["status", "--json"])).unwrap();
    assert!(json.get("lost_logins").is_none(), "{json}");
}

#[test]
fn a_login_of_a_removed_computer_that_nobody_wants_back_can_be_dropped() {
    let vault = Vault::new("dropped");
    vault.studio_shares(RemoteHomeState::Active, &[(COPILOT, "github-copilot")]);
    vault
        .store()
        .remove_hub_login_home_audited(STUDIO, None)
        .unwrap();
    let status = vault.success(&["status"]);
    assert!(
        status.contains("  You don't need one of them any more? ck auth remove --id <id>"),
        "{status}"
    );
    assert_eq!(
        vault.success(&["remove", "--id", COPILOT]),
        "copilot:github went with a computer that is no longer paired; it isn't listed here any \
         more\n"
    );
    assert!(!vault.success(&["status"]).contains("no longer paired"));
}

const HERE: &str = "fed-computer:11111111111111111111111111111111";

/// Both computers have a login of their own under the default name of the provider.
#[test]
fn status_names_a_login_that_one_of_the_same_name_hides() {
    let vault = Vault::new("hidden");
    let store = vault.store();
    store
        .set_federation_self_member_audited(HERE, AuditCtx::vault(AuditOp::FederationSelfSet))
        .unwrap();
    let key = credentials_core::kem::generate_key().unwrap().into_bytes();
    store
        .create(
            VAULT_TRANSFER_ID,
            &VaultRecord::new_static(CredentialKind::KemKey, "operator", key, None),
        )
        .unwrap();
    let login = VaultRecord::new_oauth(
        "test",
        "github-copilot",
        credentials_core::OAuthCredential {
            access_token: "access".to_string().into(),
            refresh_token: "refresh".to_string().into(),
            expires_at_ms: None,
            token_url: String::new(),
            client_id: None,
            client_secret: None,
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec![],
        },
        b"access".to_vec(),
    );
    let identity = |account: &str| RecordIdentity {
        account_id: Some(account.into()),
        ..Default::default()
    };
    store
        .create(COPILOT, &login.with_identity(identity("private-account")))
        .unwrap();
    drop(store);
    let studio_has = |generation, account| {
        let store = vault.store();
        let key = store.meta(VAULT_TRANSFER_ID).unwrap();
        let (moved_from_here, earlier_homes) = Default::default();
        let apply = HubLoginApply {
            home_member: STUDIO,
            recipient_member: HERE,
            pairing_id: "pair",
            generation: HubGeneration::new(generation).unwrap(),
            recipient_key_incarnation: key.incarnation.as_deref().unwrap(),
            recipient_key_record_version: key.record_version,
            moved_from_here: &moved_from_here,
            earlier_homes: &earlier_homes,
        };
        let rows = [RemoteWatchRow {
            credential_id: COPILOT.into(),
            state: RemoteHomeState::Active,
            refresh_adapter: Some("github-copilot".into()),
            identity: identity(account),
            categories: Vec::new(),
            provider_ids: None,
            detected_plan: None,
            home_version: 1,
            condition: None,
            resource: None,
        }];
        let mode = HubLoginApplyMode::NewSnapshot {
            rows: &rows,
            retained_ids: &[],
        };
        store
            .apply_hub_login_audited(&apply, mode, || true)
            .unwrap()
            .unwrap();
        store
            .record_computer_names(&[(STUDIO.to_owned(), "Mac Studio".to_owned())].into())
            .unwrap();
    };

    studio_has(1, "company-account");
    let line = "copilot:github: a login of this name exists on Mac Studio too and isn't used \
                here. With the same account on both, nothing is missing. To have both logins, \
                sign in to one of them under another name.";
    let status = vault.success(&["status"]);
    assert!(status.lines().any(|shown| shown == line), "{status}");
    let json = vault.success(&["status", "--json"]);
    assert!(!json.contains("-account"), "{json}");
    let json: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(
        json["hidden_logins"],
        json!([{"id": COPILOT, "home_computer": STUDIO, "home_computer_name": "Mac Studio"}])
    );

    // The same account on both computers: nothing is missing, so nothing is said.
    studio_has(2, "private-account");
    assert!(!vault.success(&["status"]).contains("a login of this name"));
    let json: Value = serde_json::from_str(&vault.success(&["status", "--json"])).unwrap();
    assert!(json.get("hidden_logins").is_none(), "{json}");

    // The login here ended, so the other one would help.
    rusqlite::Connection::open(vault.data_dir().join("store.db"))
        .unwrap()
        .execute(
            "UPDATE credentials SET state = 'needs_reauth' WHERE credential_id = ?1",
            [COPILOT],
        )
        .unwrap();
    let status = vault.success(&["status"]);
    assert!(status.lines().any(|shown| shown == line), "{status}");
}

const PICKER: &str = "Select provider to login (type to search)";
const CHOICES: &str = "This provider already has a credential";

#[test]
fn the_picker_shows_a_shared_login_and_gives_the_same_answer() {
    let vault = Vault::new("picker");
    vault.studio_shares(RemoteHomeState::Active, &[(COPILOT, "github-copilot")]);
    let (status, screen) = terminal_cli::run(
        vault.command(&["login"]),
        &[
            (PICKER, b"GitHub Copilot\r", false),
            // The second choice: sign in to the login again.
            (CHOICES, b"\x1b[B\r", false),
        ],
    );
    assert_eq!(status.code(), Some(1), "{screen}");
    assert!(screen.contains("on Mac Studio"), "{screen}");
    assert!(
        screen.contains("Sign in to copilot:github again"),
        "{screen}"
    );
    for line in vault.copy(COPILOT).refusal().lines() {
        assert!(screen.contains(line), "{line:?} in {screen}");
    }
}

#[test]
fn another_account_can_be_added_from_the_picker_beside_a_shared_login() {
    let vault = Vault::new("picker-add");
    vault.studio_shares(RemoteHomeState::Active, &[(COPILOT, "github-copilot")]);
    let (status, screen) = terminal_cli::run(
        vault.with_copilot(&["login"]),
        &[
            (PICKER, b"GitHub Copilot\r", false),
            (CHOICES, b"\r", false),
            ("Label for the new account", b"work\r", false),
        ],
    );
    assert!(status.success(), "{screen}");
    assert!(
        screen.contains("logged in and stored copilot:github:work"),
        "{screen}"
    );
}
