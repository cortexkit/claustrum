#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::ckdev_binary;
use credentials_core::record::CredentialKind;
use credentials_core::store::EncryptedStore;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const VALUE: &str = "interactive-put-canary-83d9";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "ck-put-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        let fixture = Self(root);
        let output = fixture.command(&["bootstrap"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        credentials_core::test_support::write_ready_store(&fixture.0.join("vault"));
        fixture
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(self.0.join("vault"))
            .arg("--key-path")
            .arg(self.0.join("master.key"));
        command
    }

    fn store(&self) -> EncryptedStore {
        let data = self.0.join("vault");
        let key = credentials_core::resolver::resolve(
            &credentials_core::resolver::ResolverConfig {
                data_dir: data.clone(),
                source: credentials_core::resolver::KeySource::OperatorPath {
                    path: self.0.join("master.key"),
                },
            },
            None,
        )
        .unwrap();
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let sqlite = open_sqlite(&descriptor).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        EncryptedStore::open(sqlite, key).unwrap()
    }

    fn terminal(&self, args: &[&str], steps: &[(&str, &[u8], bool)]) -> String {
        self.terminal_from(self.command(args), steps)
    }

    fn terminal_from(&self, command: Command, steps: &[(&str, &[u8], bool)]) -> String {
        let (status, screen) = terminal_cli::run(command, steps);
        assert!(
            !screen.contains(VALUE),
            "the hidden value appeared in terminal output"
        );
        assert!(status.success(), "terminal command failed: {screen}");
        screen
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn generate_hex_put_never_prompts_at_a_terminal() {
    let fixture = Fixture::new();
    let args = [
        "put",
        "--id",
        "apikey:unknown-fixture",
        "--generate-hex",
        "32",
    ];
    let (status, screen) = terminal_cli::run(fixture.command(&args), &[]);
    assert!(status.success(), "generated put at a terminal failed");
    assert!(!screen.contains("Value (hidden)"));
    assert!(!screen.contains("Groups for this provider"));

    let (status, screen) = terminal_cli::run(fixture.command(&args), &[]);
    assert_eq!(status.code(), Some(1));
    assert!(screen.contains("already exists"));
    assert!(!screen.contains("Replace it?"));
    let (status, screen) =
        terminal_cli::run(fixture.command(&["put", "--generate-hex", "32"]), &[]);
    assert_eq!(status.code(), Some(1));
    assert!(screen.contains("--id"));
    assert!(!screen.contains("Credential kind"));
}

#[test]
fn interactive_put_refuses_kind_change_before_asking_to_register_the_provider() {
    use credentials_core::audit::{AuditCtx, AuditOp};
    use credentials_core::record::VaultRecord;
    use credentials_core::store::{mint_handle, payload_hash};

    let fixture = Fixture::new();
    let id = "apikey:unknown-fixture";
    let store = fixture.store();
    store
        .create(
            id,
            &VaultRecord::new_static(CredentialKind::Opaque, "test", b"old-value".to_vec(), None),
        )
        .unwrap();
    let handle = mint_handle().unwrap();
    store
        .put_handle_hash(&handle.hash, id, AuditCtx::admin(AuditOp::MintHandle))
        .unwrap();
    let before = store.audit_tip().unwrap();
    drop(store);

    let (status, screen) = terminal_cli::run(
        fixture.command(&["put", "--id", id]),
        &[("Replace it?", b"y\r", false)],
    );
    assert_eq!(status.code(), Some(1), "{screen}");
    assert!(screen.contains(&format!("'{id}' holds a opaque; remove it first with ck auth remove --id {id} to store a different kind.")), "{screen}");
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    assert!(!screen.contains("Value (hidden)"), "{screen}");

    let store = fixture.store();
    let record = store.get(id).unwrap();
    assert_eq!(record.kind, CredentialKind::Opaque);
    assert_eq!(record.record_version, 1);
    assert_eq!(
        payload_hash(record.payload.expose()),
        payload_hash(b"old-value")
    );
    assert_eq!(store.resolve_handle(&handle.raw).unwrap(), id);
    assert!(store.registered_providers().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn put_with_categories_at_a_terminal_does_not_offer_replacement() {
    let fixture = Fixture::new();
    let args = [
        "put",
        "--id",
        "opaque:interactive-category",
        "--kind",
        "opaque",
        "--category",
        "explicit-category",
    ];
    let value = format!("{VALUE}\r");
    let steps = [("Value (hidden)", value.as_bytes(), true)];
    fixture.terminal(&args, &steps);
    let (status, screen) = terminal_cli::run(fixture.command(&args), &steps);
    assert_eq!(status.code(), Some(1));
    assert!(screen.contains("already exists"));
    assert!(!screen.contains("Replace it?"));
    let stored = fixture.store().meta("opaque:interactive-category").unwrap();
    assert_eq!(stored.categories, ["explicit-category"]);
    assert_eq!(stored.record_version, 1);
}

#[test]
fn gateway_put_existing_id_never_offers_replacement_or_provider_registration() {
    let fixture = Fixture::new();
    let args = [
        "put",
        "--id",
        "apikey:anthropic-gw-acme",
        "--gateway-base-url",
        "http://localhost:4000",
        "--gateway-auth-header",
        "authorization",
        "--gateway-auth-scheme",
        "bearer",
        "--provider-id",
        "anthropic-gw-acme",
    ];
    let screen = fixture.terminal(
        &args,
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains("Provider "), "{screen}");
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    let before = {
        let store = fixture.store();
        (
            store.meta(args[2]).unwrap(),
            store.gateway_settings(args[2]).unwrap(),
            store.audit_tip().unwrap(),
        )
    };
    let (status, screen) = terminal_cli::run(
        fixture.command(&args),
        &[("Value (hidden)", b"replacement-canary\r", true)],
    );
    assert_eq!(status.code(), Some(1), "{screen}");
    assert!(screen.contains("already exists"), "{screen}");
    assert!(!screen.contains("Replace it?"), "{screen}");
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    assert!(!screen.contains("replacement-canary"), "{screen}");
    let store = fixture.store();
    assert_eq!(
        store.get(args[2]).unwrap().payload.expose(),
        VALUE.as_bytes()
    );
    assert_eq!(
        store.meta(args[2]).unwrap().record_version,
        before.0.record_version
    );
    assert_eq!(
        store.meta(args[2]).unwrap().incarnation,
        before.0.incarnation
    );
    assert_eq!(store.gateway_settings(args[2]).unwrap(), before.1);
    assert_eq!(store.audit_tip().unwrap(), before.2);
}

#[test]
fn gateway_put_usage_errors_precede_all_terminal_prompts() {
    let fixture = Fixture::new();
    for id in ["apikey:anthropic-gw-acme", "apikey:unknown-provider"] {
        for invalid in [
            vec!["--gateway-auth-header", "authorization"],
            vec!["--gateway-auth-scheme", "bearer"],
            vec!["--gateway-header", "x-route=team"],
            vec!["--gateway-base-url", "http://localhost:4000", "--replace"],
            vec![
                "--gateway-base-url",
                "http://localhost:4000",
                "--expected-hash",
                "00",
            ],
        ] {
            let mut args = vec!["put", "--id", id];
            args.extend(invalid);
            let (status, screen) = terminal_cli::run(fixture.command(&args), &[]);
            assert_eq!(status.code(), Some(1), "{args:?}: {screen}");
            for prompt in ["Replace it?", "Groups for this provider", "Value (hidden)"] {
                assert!(!screen.contains(prompt), "{screen}");
            }
        }
    }
    let store = fixture.store();
    assert!(store.list_meta().unwrap().is_empty());
}

#[test]
fn ordinary_put_gateway_service_skips_provider_prompt_and_notice() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put", "--id", "apikey:anthropic-gw-ordinary"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains("Provider "), "{screen}");
    assert!(!screen.contains("provider set"), "{screen}");
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    let store = fixture.store();
    assert_eq!(
        store
            .get("apikey:anthropic-gw-ordinary")
            .unwrap()
            .payload
            .expose(),
        VALUE.as_bytes()
    );
    assert!(store
        .gateway_settings("apikey:anthropic-gw-ordinary")
        .unwrap()
        .is_none());
}

#[test]
fn plain_put_stores_a_hidden_api_key_and_default_no_preserves_the_existing_record() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put"],
        &[
            ("Credential kind", b"\r", false),
            ("Provider name", b"probe:one\r", false),
            ("Groups for this provider", b"\r", false),
            ("Which models may this key run? Leave empty if unsure.", b"\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(screen.contains("created apikey:probe:one"), "{screen}");
    assert!(screen.contains("ck auth grant"), "{screen}");
    // The secret value is checked for absence before printing the transcript.
    println!("Create transcript (value redacted):\n{screen}");
    let (version, tip) = {
        let store = fixture.store();
        let record = store.get("apikey:probe:one").unwrap();
        assert_eq!(record.kind, CredentialKind::ApiKey);
        assert_eq!(record.payload.expose(), VALUE.as_bytes());
        (
            store.meta("apikey:probe:one").unwrap().record_version,
            store.audit_tip().unwrap(),
        )
    };
    let screen = fixture.terminal(
        &["put"],
        &[
            ("Credential kind", b"\r", false),
            ("Provider name", b"probe:one\r", false),
            ("Replace it?", b"\r", false),
        ],
    );
    assert!(screen.contains("no"), "{screen}");
    assert!(!screen.contains("Value (hidden)"), "{screen}");
    let store = fixture.store();
    assert_eq!(
        store.get("apikey:probe:one").unwrap().payload.expose(),
        VALUE.as_bytes()
    );
    assert_eq!(
        store.meta("apikey:probe:one").unwrap().record_version,
        version
    );
    assert_eq!(store.audit_tip().unwrap(), tip);
    println!("Declined replacement transcript:\n{screen}");
}

#[test]
fn explicit_id_prompts_only_for_value_trims_it_and_reprompts_after_empty_input() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put", "--id", "apikey:probe:trim"],
        &[
            ("Groups for this provider", b"\r", false),
            ("Which models may this key run? Leave empty if unsure.", b"\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", b"  \r", true),
            ("Value (hidden)", format!("  {VALUE}  \r").as_bytes(), true),
        ],
    );
    assert!(screen.contains("Value must not be empty."), "{screen}");
    assert!(!screen.contains("Credential kind"), "{screen}");
    assert!(!screen.contains("Provider name"), "{screen}");
    assert_eq!(
        fixture
            .store()
            .get("apikey:probe:trim")
            .unwrap()
            .payload
            .expose(),
        VALUE.as_bytes()
    );
}

#[test]
fn confirming_replace_uses_the_existing_unconditional_rotation_path() {
    let fixture = Fixture::new();
    fixture.terminal(
        &["put", "--id", "apikey:probe:rotate"],
        &[
            ("Groups for this provider", b"\r", false),
            ("Which models may this key run? Leave empty if unsure.", b"\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", b"initial-test-value\r", true),
        ],
    );
    let screen = fixture.terminal(
        &["put", "--id", "apikey:probe:rotate"],
        &[
            ("Replace it?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(
        screen.contains("replaced apikey:probe:rotate (unconditional)"),
        "{screen}"
    );
    let store = fixture.store();
    assert_eq!(store.meta("apikey:probe:rotate").unwrap().record_version, 2);
    assert_eq!(
        store.get("apikey:probe:rotate").unwrap().payload.expose(),
        VALUE.as_bytes()
    );
}

#[test]
fn known_api_key_provider_defaults_to_the_checked_login_suggestion() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let screen = fixture.terminal(
        &["put"],
        &[
            ("Credential kind", b"\r", false),
            ("Provider name", b"groq\r", false),
            ("Continue storing it unchecked?", b"\r", false),
        ],
    );
    assert!(screen.contains("ck auth login --provider groq"), "{screen}");
    assert!(!screen.contains("Value (hidden)"), "{screen}");
    let store = fixture.store();
    assert!(store.get("apikey:groq").is_err());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn unchecked_provider_opt_in_and_explicit_replace_skip_their_resolved_prompts() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put", "--kind", "api_key"],
        &[
            ("Provider name", b"groq\r", false),
            ("Continue storing it unchecked?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(!screen.contains("Credential kind"), "{screen}");
    assert_eq!(
        fixture.store().get("apikey:groq").unwrap().kind,
        CredentialKind::ApiKey
    );
    let screen = fixture.terminal(
        &["put", "--id", "apikey:groq", "--replace"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    for skipped in [
        "Credential kind",
        "Provider name",
        "Replace it?",
        "Continue storing",
    ] {
        assert!(!screen.contains(skipped), "{screen}");
    }
    assert!(
        screen.contains("replaced apikey:groq (unconditional)"),
        "{screen}"
    );
}

#[test]
fn interactive_cookie_keeps_surrounding_whitespace() {
    let fixture = Fixture::new();
    let id = "cookie:example.com:work";
    fixture.terminal(
        &["put", "--id", id],
        &[("Value (hidden)", b"  sid=fixture \r", true)],
    );
    assert!(fixture.store().get(id).unwrap().payload.expose() == b"  sid=fixture ");
}

#[test]
fn non_cookie_key_file_trims_whitespace_at_both_ends() {
    let fixture = Fixture::new();
    let path = fixture.0.join("fixture.key");
    std::fs::write(&path, b" \tfixture\r\n").unwrap();
    let id = "apikey:openai";
    let out = fixture
        .command(&["put", "--id", id, "--payload-file", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(fixture.store().get(id).unwrap().payload.expose() == b"fixture");
}

#[test]
fn voyage_put_stores_the_embedding_provider_category_in_a_fresh_vault() {
    let fixture = Fixture::new();
    let path = fixture.0.join("fixture.key");
    std::fs::write(&path, VALUE).unwrap();
    let id = "apikey:voyage";
    let output = fixture
        .command(&["put", "--id", id, "--payload-file", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = fixture.store();
    assert_eq!(store.get(id).unwrap().kind, CredentialKind::ApiKey);
    assert_eq!(store.categories(id).unwrap(), ["embedding-provider"]);
    assert!(store.registered_providers().unwrap().is_empty());
}

#[test]
fn voyage_login_stores_the_embedding_provider_category_in_a_fresh_vault() {
    let fixture = Fixture::new();
    let mut command = fixture.command(&["login", "--provider", "voyage"]);
    command.env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    let (status, screen) = terminal_cli::run(
        command,
        &[("Enter API key for", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains(VALUE));
    assert!(status.success(), "{screen}");
    let store = fixture.store();
    assert_eq!(
        store.get("apikey:voyage").unwrap().kind,
        CredentialKind::ApiKey
    );
    assert_eq!(
        store.categories("apikey:voyage").unwrap(),
        ["embedding-provider"]
    );
    assert!(store.registered_providers().unwrap().is_empty());
}

#[test]
fn oauth_callback_paste_does_not_echo() {
    let fixture = Fixture::new();
    let (status, screen) = terminal_cli::run(
        fixture.command(&[
            "login",
            "--provider",
            "anthropic",
            "--approve-on",
            "other",
            "--no-listener",
            "--no-browser",
        ]),
        &[
            (
                "paste it here, then Enter:",
                b"synthetic-paste-canary\r",
                false,
            ),
            ("paste it here, then Enter:", b"\x04", false),
        ],
    );
    assert!(screen.contains("Could not parse the login callback"));
    assert!(
        !screen.contains("synthetic-paste-canary"),
        "pasted callback was echoed"
    );
    assert_eq!(status.code(), Some(1));
}

#[test]
fn cookie_picker_builds_domain_and_account_and_explicit_kinds_skip_the_picker() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put"],
        &[
            ("Credential kind", b"\x1b[B\r", false),
            ("Site domain", b"example.com\r", false),
            ("Account label", b"work\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(
        screen.contains("created cookie:example.com:work"),
        "{screen}"
    );
    assert_eq!(
        fixture.store().get("cookie:example.com:work").unwrap().kind,
        CredentialKind::Cookie
    );
    for (kind, id, expected) in [
        ("dsn", "database", CredentialKind::Dsn),
        ("opaque", "deploy", CredentialKind::Opaque),
    ] {
        let screen = fixture.terminal(
            &["put", "--kind", kind],
            &[
                ("Credential id", format!("{id}\r").as_bytes(), false),
                ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
            ],
        );
        assert!(!screen.contains("Credential kind"), "{screen}");
        assert_eq!(fixture.store().get(id).unwrap().kind, expected);
    }
}

#[test]
fn nonterminal_missing_flags_keep_the_existing_usage_refusals() {
    let fixture = Fixture::new();
    for (args, reason) in [
        (vec!["put"], "--id is required"),
        (
            vec!["put", "--id", "apikey:probe"],
            "--payload-file <path> is required without a terminal for the hidden interactive prompt",
        ),
    ] {
        let output = fixture
            .command(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(reason));
    }
}

#[test]
fn registered_provider_prompt_saves_groups_routes_and_a_second_key_reuses_them() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put", "--id", "apikey:customvendor:first"],
        &[
            ("Groups for this provider", b" \x1b[B\x1b[B\x1b[B \r", false),
            ("Which models may this key run? Leave empty if unsure.", b"custom-route\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"openai\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(
        screen.contains(
            "Provider customvendor is unknown. Choose the groups whose modules may read its keys."
        ),
        "{screen}"
    );
    assert!(
        screen.contains(
            "Choose none to keep it private: only a module you grant this key by name can read it."
        ),
        "{screen}"
    );
    assert!(screen.contains("Without llm-provider, no Fonso runs models with it"));
    assert!(
        screen
            .contains("Groups for this provider (space to select, enter to finish; none is fine)"),
        "{screen}"
    );
    for label in [
        "llm-provider: model provider",
        "data-warehouse: data warehouse",
        "cloud-infrastructure: cloud infrastructure",
        "web-search: web search",
        "media-provider: speech and media",
        "embedding-provider: embedding models",
    ] {
        assert!(
            screen.contains(label),
            "missing group label {label}: {screen}"
        );
    }
    assert!(!screen.contains("llm-gateway"), "{screen}");
    assert!(!screen.contains("No groups chosen."), "{screen}");
    assert!(screen.contains("empty is the safe answer"), "{screen}");
    let answer = fixture.store().registered_providers().unwrap();
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].service, "customvendor");
    assert_eq!(answer[0].categories, ["llm-provider", "web-search"]);
    assert_eq!(answer[0].provider_ids, ["custom-route"]);
    assert_eq!(answer[0].fusiform_provider_id.as_deref(), Some("openai"));
    assert!(answer[0].created_at_ms > 0);
    let screen = fixture.terminal(
        &["put", "--id", "apikey:customvendor:second"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    let store = fixture.store();
    assert_eq!(store.registered_providers().unwrap(), answer);
    for id in ["apikey:customvendor:first", "apikey:customvendor:second"] {
        assert_eq!(
            store.categories(id).unwrap(),
            ["llm-provider", "web-search"]
        );
        assert_eq!(store.provider_ids(id).unwrap(), ["custom-route"]);
    }
}

#[test]
fn registered_provider_no_groups_prints_exact_grant_hint_for_real_credential_id() {
    let fixture = Fixture::new();
    let id = "apikey:unregistered-embeddings:private-work";
    let screen = fixture.terminal(
        &["put", "--id", id],
        &[
            ("Groups for this provider", b"\r", false),
            (MODELS, b"\r", false),
            (ADDRESSES, b"\r", false),
            (
                "Which provider is this in Fusiform's list? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    let hint = format!("No groups chosen. To let one module read this key, run ck auth grant --principal reserved:<module> --selector-kind exact --selector {id} --operation read");
    assert!(screen.contains(&hint), "{screen}");
    let picker = screen.find("Groups for this provider").unwrap();
    let hint_position = screen.find(&hint).unwrap();
    let models = screen.find(MODELS).unwrap();
    assert!(picker < hint_position && hint_position < models, "{screen}");
    let store = fixture.store();
    assert!(store.categories(id).unwrap().is_empty());
    assert!(store.registered_providers().unwrap()[0]
        .categories
        .is_empty());
    assert_eq!(store.get(id).unwrap().payload.expose(), VALUE.as_bytes());
}

#[test]
fn put_with_category_skips_unknown_provider_questions_and_prints_hint() {
    let fixture = Fixture::new();
    let id = "apikey:unregistered-embeddings:embeddings";
    let screen = fixture.terminal(
        &["put", "--id", id, "--category", "embedding-provider"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    let hint = "Unknown provider unregistered-embeddings; use ck auth provider set --service unregistered-embeddings to choose defaults for future keys.";
    assert_eq!(
        screen.lines().filter(|line| *line == hint).count(),
        1,
        "{screen}"
    );
    let (_, after_hint) = screen.split_once(hint).unwrap();
    assert!(after_hint.contains("Value (hidden)"), "{screen}");
    for prompt in [
        "Groups for this provider",
        MODELS,
        ADDRESSES,
        "Which provider is this in Fusiform's list?",
        "Save these provider settings and continue?",
    ] {
        assert!(
            !screen.contains(prompt),
            "unexpected prompt {prompt}: {screen}"
        );
    }
    let store = fixture.store();
    assert_eq!(store.categories(id).unwrap(), ["embedding-provider"]);
    assert!(store.registered_providers().unwrap().is_empty());
    assert!(store.get(id).unwrap().payload.expose() == VALUE.as_bytes());
}

#[test]
fn put_without_category_asks_provider_questions_and_stores_raw_group_name() {
    let fixture = Fixture::new();
    let id = "apikey:unregistered-embeddings:embeddings";
    let screen = fixture.terminal(
        &["put", "--id", id],
        &[
            (
                "Groups for this provider",
                b"\x1b[B\x1b[B\x1b[B\x1b[B\x1b[B \r",
                false,
            ),
            (MODELS, b"\r", false),
            (ADDRESSES, b"\r", false),
            (
                "Which provider is this in Fusiform's list? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(
        screen.contains("embedding-provider: embedding models"),
        "{screen}"
    );
    assert!(
        !screen.contains("ck auth provider set --service"),
        "{screen}"
    );
    assert!(!screen.contains("No groups chosen."), "{screen}");
    let store = fixture.store();
    assert_eq!(store.categories(id).unwrap(), ["embedding-provider"]);
    assert_eq!(
        store.registered_providers().unwrap()[0].categories,
        ["embedding-provider"]
    );
}

#[test]
fn ordinary_deposit_preflight_uses_defaults_registered_at_the_terminal_prompt() {
    let fixture = Fixture::new();
    let file = fixture.0.join("preflight-key");
    std::fs::write(&file, VALUE).unwrap();
    let screen = fixture.terminal(
        &[
            "put",
            "--id",
            "apikey:preflightvendor:work",
            "--payload-file",
            file.to_str().unwrap(),
        ],
        &[
            ("Groups for this provider", b"\r", false),
            (MODELS, b"prompt-route\r", false),
            (ADDRESSES, b"\r", false),
            (
                "Which provider is this in Fusiform's list? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Save these provider settings and continue?", b"y\r", false),
        ],
    );
    assert!(
        screen.contains("created apikey:preflightvendor:work"),
        "{screen}"
    );
    let store = fixture.store();
    assert_eq!(
        store.registered_providers().unwrap()[0].provider_ids,
        ["prompt-route"]
    );
    assert_eq!(
        store.provider_ids("apikey:preflightvendor:work").unwrap(),
        ["prompt-route"]
    );
    assert_eq!(
        store
            .get("apikey:preflightvendor:work")
            .unwrap()
            .payload
            .expose(),
        VALUE.as_bytes()
    );
}

#[test]
fn ordinary_deposit_preflight_usage_errors_precede_terminal_provider_and_value_prompts() {
    let fixture = Fixture::new();
    let tip = fixture.store().audit_tip().unwrap();
    for (id, provider, reason) in [
        ("apikey:unregistered", "anthropic-gw-x", "rule=reserved"),
        (
            "apikey:anthropic-gw-ordinary",
            "openai",
            "ck auth set-providers",
        ),
    ] {
        let (status, screen) = terminal_cli::run(
            fixture.command(&["put", "--id", id, "--provider-id", provider]),
            &[],
        );
        assert_eq!(status.code(), Some(1), "{screen}");
        assert!(screen.contains(reason), "{screen}");
        for prompt in [
            "Groups for this provider",
            "Value (hidden)",
            "Unknown provider",
        ] {
            assert!(!screen.contains(prompt), "{screen}");
        }
    }
    let store = fixture.store();
    assert!(store.list_meta().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), tip);
}

#[test]
fn registered_provider_default_no_stores_nothing_and_never_reads_the_value() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let screen = fixture.terminal(
        &["put", "--id", "apikey:declined"],
        &[
            ("Groups for this provider", b" \r", false),
            ("Which models may this key run? Leave empty if unsure.", b"\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"\r", false),
            ("Save these provider settings and continue?", b"\r", false),
        ],
    );
    assert!(!screen.contains("Value (hidden)"), "{screen}");
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert!(store.list_meta().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn registered_provider_empty_answer_is_remembered_and_nonterminal_put_prints_a_hint() {
    let fixture = Fixture::new();
    let first_screen = fixture.terminal(
        &["put", "--id", "apikey:emptyanswer:first"],
        &[
            ("Groups for this provider", b"\r", false),
            ("Which models may this key run? Leave empty if unsure.", b"\r", false),
            ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b"\r", false),
            ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"\r", false),
            ("Save these provider settings and continue?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    for prompt in [
        "Which request header carries the key?",
        "Is the key sent as 'Bearer <key>' or by itself?",
    ] {
        assert!(!first_screen.contains(prompt), "{first_screen}");
    }
    let screen = fixture.terminal(
        &["put", "--id", "apikey:emptyanswer:second"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains("Groups for this provider"));
    let answer = fixture.store().registered_providers().unwrap();
    assert_eq!(answer.len(), 1);
    assert!(answer[0].categories.is_empty());
    assert!(answer[0].provider_ids.is_empty());
    assert!(answer[0].hosts.is_empty());
    assert_eq!(answer[0].auth_header, None);
    assert_eq!(answer[0].auth_scheme, None);
    assert_eq!(answer[0].fusiform_provider_id, None);

    let path = fixture.0.join("value");
    std::fs::write(&path, VALUE).unwrap();
    let output = fixture
        .command(&[
            "put",
            "--id",
            "apikey:nonterminal",
            "--payload-file",
            path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.contains("ck auth provider set --service nonterminal"))
            .count(),
        1,
        "{stderr}"
    );
    let store = fixture.store();
    assert_eq!(store.registered_providers().unwrap(), answer);
    assert_eq!(
        store.get("apikey:nonterminal").unwrap().payload.expose(),
        VALUE.as_bytes()
    );
}

#[test]
fn registered_provider_prompt_pins_descriptor_questions_and_canonicalizes_answers() {
    for (service, choice, scheme) in [
        ("prompt-bearer", b"\r".as_slice(), "bearer"),
        ("prompt-raw", b"\x1b[B\r".as_slice(), "raw"),
    ] {
        let fixture = Fixture::new();
        let id = format!("apikey:{service}");
        let screen = fixture.terminal(
            &["put", "--id", &id],
            &[
                ("Groups for this provider", b"\r", false),
                ("Which models may this key run? Leave empty if unsure.", b"\r", false),
                ("Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.", b" B.example.com, a.example.com, b.example.com \r", false),
                ("Which request header carries the key?", b"X-API-Key\r", false),
                ("Is the key sent as 'Bearer <key>' or by itself?", choice, false),
                ("Which provider is this in Fusiform's list? Leave empty if unsure.", b"openai\r", false),
                ("Save these provider settings and continue?", b"y\r", false),
                ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
            ],
        );
        for choice in ["Bearer <key>", "The key by itself"] {
            assert!(screen.contains(choice), "{screen}");
        }
        let mut position = 0;
        for prompt in [
            "Groups for this provider",
            "Which models may this key run? Leave empty if unsure.",
            "Which addresses may receive this key?",
            "Which request header carries the key?",
            "Is the key sent as 'Bearer <key>' or by itself?",
            "Which provider is this in Fusiform's list? Leave empty if unsure.",
            "Save these provider settings and continue?",
            "Value (hidden)",
        ] {
            position += screen[position..]
                .find(prompt)
                .unwrap_or_else(|| panic!("missing ordered prompt {prompt}: {screen}"))
                + prompt.len();
        }
        let rows = fixture.store().registered_providers().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].hosts, ["a.example.com", "b.example.com"]);
        assert_eq!(rows[0].auth_header.as_deref(), Some("x-api-key"));
        assert_eq!(rows[0].auth_scheme.as_deref(), Some(scheme));
        assert_eq!(rows[0].fusiform_provider_id.as_deref(), Some("openai"));
    }
}

#[test]
fn registered_provider_descriptor_flags_round_trip_and_omission_clears_settings() {
    let fixture = Fixture::new();
    let run = |args: &[&str]| {
        let output = fixture.command(args).stdin(Stdio::null()).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    for scheme in ["bearer", "raw"] {
        run(&[
            "provider",
            "set",
            "--service",
            "custom-descriptor",
            "--category",
            "llm-provider",
            "--provider-id",
            "custom-route",
            "--host",
            " B.example.com, a.example.com ",
            "--host",
            "b.example.com",
            "--auth-header",
            "X-API-Key",
            "--auth-scheme",
            scheme,
            "--fusiform-id",
            "openai",
        ]);
        assert_eq!(run(&["provider", "list"]), format!(
            "SERVICE\tGROUPS\tPROVIDER IDS\tHOSTS\tAUTH\tFUSIFORM ID\ncustom-descriptor\t[\"llm-provider\"]\t[\"custom-route\"]\t[\"a.example.com\",\"b.example.com\"]\t{{\"header\":\"x-api-key\",\"scheme\":\"{scheme}\"}}\t\"openai\"\n"
        ));
    }
    run(&["provider", "set", "--service", "custom-descriptor"]);
    assert_eq!(run(&["provider", "list"]),
        "SERVICE\tGROUPS\tPROVIDER IDS\tHOSTS\tAUTH\tFUSIFORM ID\ncustom-descriptor\t[]\t[]\t[]\tnull\tnull\n");
}

#[test]
fn registered_provider_bad_descriptor_flags_are_refused_before_preflight_or_writes() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let key_path = fixture.0.join("master.key");
    let saved_key = fixture.0.join("saved.key");
    std::fs::rename(&key_path, &saved_key).unwrap();
    let cases: &[(&[&str], &str)] = &[
        (&["--fusiform-id", "unknown-provider"], "unknown-provider"),
        (
            &[
                "--host",
                "https://bad.example.com",
                "--auth-header",
                "authorization",
                "--auth-scheme",
                "bearer",
            ],
            "https://bad.example.com",
        ),
        (
            &[
                "--host",
                "bad.example.com:443",
                "--auth-header",
                "authorization",
                "--auth-scheme",
                "bearer",
            ],
            "bad.example.com:443",
        ),
        (
            &[
                "--host",
                "*.example.com",
                "--auth-header",
                "authorization",
                "--auth-scheme",
                "bearer",
            ],
            "*.example.com",
        ),
        (
            &[
                "--host",
                "a.example.com",
                "--auth-header",
                "Bad Header",
                "--auth-scheme",
                "bearer",
            ],
            "bad header",
        ),
        (
            &[
                "--host",
                "a.example.com",
                "--auth-header",
                "authorization",
                "--auth-scheme",
                "Basic",
            ],
            "Basic",
        ),
        (
            &["--host", "a.example.com"],
            "hosts/auth (must be given together)",
        ),
        (
            &["--auth-header", "authorization", "--auth-scheme", "bearer"],
            "hosts/auth (must be given together)",
        ),
        (
            &["--host", "a.example.com", "--auth-header", "authorization"],
            "hosts/auth (must be given together)",
        ),
        (
            &["--host", "a.example.com", "--auth-scheme", "bearer"],
            "hosts/auth (must be given together)",
        ),
    ];
    for (flags, bad_value) in cases {
        let mut args = vec!["provider", "set", "--service", "invalid-descriptor"];
        args.extend_from_slice(flags);
        let output = fixture
            .command(&args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("invalid provider") && stderr.contains(bad_value),
            "{stderr}"
        );
        assert!(
            !key_path.exists(),
            "validation reached master-key preflight"
        );
    }
    std::fs::rename(saved_key, key_path).unwrap();
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn registered_provider_verbs_are_audited_idempotent_and_never_rewrite_existing_records() {
    let fixture = Fixture::new();
    let path = fixture.0.join("value");
    std::fs::write(&path, VALUE).unwrap();
    let run = |args: &[&str]| {
        let output = fixture.command(args).stdin(Stdio::null()).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    };
    let put = |id| run(&["put", "--id", id, "--payload-file", path.to_str().unwrap()]);
    put("apikey:registered:old");
    let (old_record, old_meta, audit_len) = {
        let store = fixture.store();
        (
            store
                .get("apikey:registered:old")
                .unwrap()
                .encode()
                .unwrap(),
            store.meta("apikey:registered:old").unwrap(),
            store.read_audit(None).unwrap().len(),
        )
    };
    let set = [
        "provider",
        "set",
        "--service",
        "registered",
        "--category",
        "web-search",
        "--provider-id",
        "registered-route",
    ];
    run(&set);
    let answer = fixture.store().registered_providers().unwrap();
    assert_eq!(
        fixture.store().read_audit(None).unwrap().len(),
        audit_len + 1
    );
    run(&set);
    {
        let store = fixture.store();
        assert_eq!(store.read_audit(None).unwrap().len(), audit_len + 1);
        assert_eq!(store.registered_providers().unwrap(), answer);
        assert_eq!(
            store
                .get("apikey:registered:old")
                .unwrap()
                .encode()
                .unwrap(),
            old_record
        );
        assert_eq!(store.meta("apikey:registered:old").unwrap(), old_meta);
    }
    let output = run(&["provider", "list"]);
    assert_eq!(String::from_utf8_lossy(&output.stdout),
        "SERVICE\tGROUPS\tPROVIDER IDS\tHOSTS\tAUTH\tFUSIFORM ID\nregistered\t[\"web-search\"]\t[\"registered-route\"]\t[]\tnull\tnull\n");
    put("apikey:registered:new");
    let output = run(&["list", "--json"]);
    let rows: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = rows["credentials"].as_array().unwrap();
    assert!(rows.iter().all(|row| row["provider"] == "registered"));
    let (new_record, new_meta) = {
        let store = fixture.store();
        assert_eq!(
            store.categories("apikey:registered:new").unwrap(),
            ["web-search"]
        );
        assert_eq!(
            store.provider_ids("apikey:registered:new").unwrap(),
            ["registered-route"]
        );
        (
            store
                .get("apikey:registered:new")
                .unwrap()
                .encode()
                .unwrap(),
            store.meta("apikey:registered:new").unwrap(),
        )
    };
    run(&[
        "provider",
        "set",
        "--service",
        "registered",
        "--category",
        "media-provider",
    ]);
    {
        let store = fixture.store();
        assert_eq!(store.meta("apikey:registered:new").unwrap(), new_meta);
        assert_eq!(store.meta("apikey:registered:old").unwrap(), old_meta);
    }
    run(&["provider", "remove", "--service", "registered"]);
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert_eq!(store.meta("apikey:registered:old").unwrap(), old_meta);
    assert_eq!(store.meta("apikey:registered:new").unwrap(), new_meta);
    assert_eq!(
        store
            .get("apikey:registered:old")
            .unwrap()
            .encode()
            .unwrap(),
        old_record
    );
    assert_eq!(
        store
            .get("apikey:registered:new")
            .unwrap()
            .encode()
            .unwrap(),
        new_record
    );
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn registered_provider_explicit_flags_win_and_replace_keeps_the_stored_sets() {
    let fixture = Fixture::new();
    let path = fixture.0.join("value");
    std::fs::write(&path, VALUE).unwrap();
    let run = |args: &[&str]| {
        let output = fixture.command(args).stdin(Stdio::null()).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    run(&[
        "provider",
        "set",
        "--service",
        "custom",
        "--category",
        "web-search",
        "--provider-id",
        "default-route",
    ]);
    let answer = fixture.store().registered_providers().unwrap();
    run(&[
        "put",
        "--id",
        "apikey:custom:overridden",
        "--payload-file",
        path.to_str().unwrap(),
        "--provider-id",
        "explicit-route",
    ]);
    assert_eq!(
        fixture
            .store()
            .categories("apikey:custom:overridden")
            .unwrap(),
        ["web-search"]
    );
    run(&[
        "set-category",
        "apikey:custom:overridden",
        "--set",
        "media-provider",
    ]);
    {
        let store = fixture.store();
        assert_eq!(
            store.categories("apikey:custom:overridden").unwrap(),
            ["media-provider"]
        );
        assert_eq!(
            store.provider_ids("apikey:custom:overridden").unwrap(),
            ["explicit-route"]
        );
    }
    run(&[
        "put",
        "--id",
        "apikey:custom:overridden",
        "--replace",
        "--payload-file",
        path.to_str().unwrap(),
    ]);
    let store = fixture.store();
    assert_eq!(
        store.categories("apikey:custom:overridden").unwrap(),
        ["media-provider"]
    );
    assert_eq!(
        store.provider_ids("apikey:custom:overridden").unwrap(),
        ["explicit-route"]
    );
    assert_eq!(store.registered_providers().unwrap(), answer);
}

#[test]
fn mcp_remote_key_put_refuses_bad_labels_before_reading_payload() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let missing_file = fixture.0.join("no-payload-file");
    for id in [
        "apikey:mcp-remote".into(),
        "apikey:mcp-remote:example.com-0123abc".into(),
        "apikey:mcp-remote:example.com-0123ABCd".into(),
        format!("apikey:mcp-remote:{}-0123abcd", "a".repeat(56)),
        "apikey:mcp-remote:example:com-0123abcd".into(),
    ] {
        let output = fixture
            .command(&[
                "put",
                "--id",
                &id,
                "--payload-file",
                missing_file.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{id}");
        assert!(output.stdout.is_empty(), "{id}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Use mcp-remote:<host>-<8 lowercase hex>"),
            "{id}: {stderr}"
        );
        assert!(!stderr.contains("no-payload-file"), "{id}: {stderr}");
    }
    assert_eq!(fixture.store().audit_tip().unwrap(), before);
}

#[test]
fn mcp_remote_key_put_applies_defaults_without_a_provider_prompt() {
    let fixture = Fixture::new();
    let id = "apikey:mcp-remote:example.com-0123abcd";
    let screen = fixture.terminal(
        &["put", "--id", id],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert!(!screen.contains("is unknown"), "{screen}");
    let store = fixture.store();
    assert_eq!(store.categories(id).unwrap(), ["connector"]);
    assert!(store.provider_ids(id).unwrap().is_empty());
}

#[test]
fn registered_provider_catalog_services_are_refused_without_audit() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    for service in ["groq", "mcp-remote"] {
        let output = fixture
            .command(&[
                "provider",
                "set",
                "--service",
                service,
                "--category",
                "web-search",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{service}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("fixed provider catalog"), "{stderr}");
        assert!(
            stderr.contains(&format!("Provider service {service:?}")),
            "{stderr}"
        );
        assert!(!stderr.contains("storage error"), "{stderr}");
    }
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn registered_provider_invalid_services_are_plain_refusals_without_audit() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    for service in [
        "",
        "has space",
        "has:label",
        "has|separator",
        "has\nnewline",
        "has\u{1b}control",
    ] {
        let output = fixture
            .command(&["provider", "set", "--service", service])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!("Provider service {service:?} is invalid")),
            "{stderr}"
        );
        assert!(!stderr.contains("storage error"), "{stderr}");
    }
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn registered_provider_help_lists_each_action_and_stays_within_eighty_columns() {
    let fixture = Fixture::new();
    let output = fixture.command(&["help"]).output().unwrap();
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("provider            list, set or remove")
    );
    let output = fixture.command(&["help", "provider"]).output().unwrap();
    assert!(output.status.success());
    let page = String::from_utf8(output.stdout).unwrap();
    for action in ["list", "set", "remove"] {
        for args in [
            vec!["help", "provider", action],
            vec!["provider", action, "--help"],
        ] {
            let output = fixture.command(&args).output().unwrap();
            assert!(output.status.success());
            let action_page = String::from_utf8(output.stdout).unwrap();
            assert!(
                action_page.starts_with(&format!("ck auth provider {action}\n"))
                    || action_page.starts_with(&format!("ck auth provider {action} --")),
                "{action_page}"
            );
            assert!(
                action_page.lines().all(|line| line.chars().count() <= 80),
                "{action_page}"
            );
        }
        assert!(
            page.contains(&format!("ck auth provider {action}")),
            "{page}"
        );
    }
    assert!(
        page.lines().all(|line| line.chars().count() <= 80),
        "{page}"
    );
}

const LOGIN_PICKER: &str = "Select provider to login (type to search)";
const PROVIDER_NAME: &str = "Provider name (optionally provider:label)";
const NO_FREE_CHECK: &str = "This provider has no free check; the key is checked when first used.";
const MODELS: &str = "Which models may this key run? Leave empty if unsure.";
const ADDRESSES: &str = "Which addresses may receive this key? Host names only, like api.example.com, separated by commas. Leave empty if unsure.";

fn seed_login_key(fixture: &Fixture, id: &str) {
    let path = fixture.0.join("key-input");
    std::fs::write(&path, "initial-login-test-value").unwrap();
    // The value follows its flag directly: a global flag may not sit between them.
    let path = path.to_str().expect("a UTF-8 temp path");
    let output = fixture
        .command(&[
            "put",
            "--kind",
            "api_key",
            "--id",
            id,
            "--payload-file",
            path,
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn login_picker_cannot_replace_a_different_explicit_id() {
    use credentials_core::{OAuthCredential, VaultRecord};

    let fixture = Fixture::new();
    let chosen = "oauth:digitalocean:a";
    let explicit = "oauth:digitalocean:b";
    let store = fixture.store();
    for (id, value) in [(chosen, "original-a"), (explicit, "original-b")] {
        store
            .create(
                id,
                &VaultRecord::new_oauth(
                    "fixture",
                    "digitalocean",
                    OAuthCredential {
                        access_token: value.to_owned().into(),
                        refresh_token: String::new().into(),
                        expires_at_ms: Some(4_102_444_800_000),
                        token_url: String::new(),
                        client_id: None,
                        client_secret: None,
                        mcp_token_auth: None,
                        service_resource: None,
                        scopes: vec![],
                    },
                    value.as_bytes().to_vec(),
                ),
            )
            .unwrap();
    }
    drop(store);
    let (status, screen) = terminal_cli::run(
        fixture.command(&[
            "login",
            "--id",
            explicit,
            "--approve-on",
            "other",
            "--browser",
            "show",
        ]),
        &[
            (LOGIN_PICKER, b"DigitalOcean GenAI\r", false),
            ("This provider already has a credential", b"\x1b[B\r", false),
            ("paste it here", b"invalid-callback\r", false),
        ],
    );
    assert_eq!(status.code(), Some(1), "{screen}");
    assert!(
        screen.contains(&format!(
            "login picker selected '{chosen}', but --id names '{explicit}'"
        )),
        "{screen}"
    );
    assert!(!screen.contains("Use this URL"), "{screen}");
    let store = fixture.store();
    assert_eq!(store.get(chosen).unwrap().payload.expose(), b"original-a");
    assert_eq!(store.get(explicit).unwrap().payload.expose(), b"original-b");
}

#[test]
fn digitalocean_reads_pasted_bearer_with_terminal_echo_disabled() {
    let fixture = Fixture::new();
    let (status, screen) = terminal_cli::run(
        fixture.command(&[
            "login",
            "--provider",
            "digitalocean",
            "--approve-on",
            "other",
            "--browser",
            "show",
        ]),
        &[
            (
                "paste it here",
                b"#access_token=paste-echo-canary&expires_in=60&state=wrong\r",
                true,
            ),
            // The command explains the refusal and asks again. Ctrl-C ends it.
            ("paste it here", b"\x03", true),
        ],
    );
    assert!(!status.success(), "wrong callback state must be refused");
    assert!(
        !screen.contains("paste-echo-canary"),
        "pasted bearer was echoed"
    );
    assert!(
        screen.contains("Could not read the login callback. Paste the complete callback URL"),
        "{screen}"
    );
}

const GATEWAY_KIND: &str = "Gateway kind";
const GATEWAY_URL: &str = "Gateway base URL";
const GATEWAY_HEADER: &str = "Fixed header (empty to finish)";
const GATEWAY_VENDOR: &str = "Whose models does the gateway serve?";
const GATEWAY_NAME: &str =
    "Gateway name (lowercase letters, digits, hyphens; starts with a letter)";
const GATEWAY_KEY: &str = "Enter gateway API key";
const GATEWAY_CONFIRM: &str = "Store this gateway credential?";
const GATEWAY_NOTE: &str = "NOTE: storing this API key without checking it: company gateways have no shared free key-check endpoint.";

#[test]
fn gateway_login_default_no_stores_nothing() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Company AI gateway\r", false),
            (GATEWAY_KIND, b"\r", false),
            (GATEWAY_URL, b"http://localhost:4000\r", false),
            (GATEWAY_HEADER, b"\r", false),
            (GATEWAY_VENDOR, b"\r", false),
            (GATEWAY_NAME, b"acme\r", false),
            (GATEWAY_KEY, format!("{VALUE}\r").as_bytes(), true),
            (GATEWAY_CONFIRM, b"\r", false),
        ],
    );
    let mut position = 0;
    for prompt in [
        LOGIN_PICKER,
        GATEWAY_KIND,
        GATEWAY_URL,
        GATEWAY_HEADER,
        GATEWAY_VENDOR,
        GATEWAY_NAME,
        NO_FREE_CHECK,
        GATEWAY_KEY,
        "Credential: apikey:anthropic-gw-acme",
        "Base URL: http://localhost:4000",
        "Key auth: authorization (bearer)",
        GATEWAY_CONFIRM,
        "Gateway login cancelled; nothing stored.",
    ] {
        position += screen[position..]
            .find(prompt)
            .unwrap_or_else(|| panic!("missing ordered prompt {prompt}: {screen}"))
            + prompt.len();
    }
    assert!(!screen.contains("Validating API key"), "{screen}");
    let store = fixture.store();
    assert!(store.list_meta().unwrap().is_empty());
    assert!(store.registered_providers().unwrap().is_empty());
    assert!(store
        .gateway_settings("apikey:anthropic-gw-acme")
        .unwrap()
        .is_none());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn gateway_login_invalid_url_and_headers_are_reasked_with_shared_reasons() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Company AI gateway\r", false),
            (GATEWAY_KIND, b"\x1b[B\r", false),
            (GATEWAY_URL, b"localhost:4000\r", false),
            (
                "rule=base_url",
                b"\x15http://localhost/v1/messages\r",
                false,
            ),
            (
                "rule=base_url_path",
                b"\x15HTTP://LOCALHOST:80/v1///\r",
                false,
            ),
            (GATEWAY_HEADER, b"missing-equals\r", false),
            ("needs name=value", b"\x15authorization=forbidden\r", false),
            ("rule=header_name", b"\x15x-route={}\r", false),
            ("rule=header_value", b"\x15X-Z-Route= team=west \r", false),
            (GATEWAY_HEADER, b"x-z-route=duplicate\r", false),
            ("rule=header_name", b"\x15X-A-Route= first \r", false),
            (GATEWAY_HEADER, b"\r", false),
            (GATEWAY_VENDOR, b"\r", false),
            (GATEWAY_NAME, b"acme\r", false),
            (GATEWAY_KEY, format!("{VALUE}\r").as_bytes(), true),
            (GATEWAY_CONFIRM, b"y\r", false),
        ],
    );
    assert!(screen.contains(GATEWAY_NOTE), "{screen}");
    assert!(!screen.contains("Validating API key"), "{screen}");
    assert!(screen.contains("Fixed header: x-a-route=first"), "{screen}");
    assert!(
        screen.contains("Fixed header: x-z-route=team=west"),
        "{screen}"
    );
    let store = fixture.store();
    let id = "apikey:anthropic-gw-acme";
    let record = store.get(id).unwrap();
    assert_eq!(record.kind, CredentialKind::ApiKey);
    assert_eq!(record.payload.expose(), VALUE.as_bytes());
    assert_eq!(store.categories(id).unwrap(), ["llm-gateway"]);
    assert_eq!(store.provider_ids(id).unwrap(), ["anthropic-gw-acme"]);
    let settings = store.gateway_settings(id).unwrap().unwrap().settings;
    assert_eq!(settings.base_url, "http://localhost:80/v1");
    assert_eq!(settings.auth.header, "x-portkey-api-key");
    assert_eq!(settings.auth.scheme, "raw");
    assert_eq!(settings.headers.len(), 2);
    assert_eq!(settings.headers[0].name, "x-a-route");
    assert_eq!(settings.headers[0].value, "first");
    assert_eq!(settings.headers[1].name, "x-z-route");
    assert_eq!(settings.headers[1].value, "team=west");
    assert!(store.registered_providers().unwrap().is_empty());
    drop(store);
    let audit = fixture.command(&["audit"]).output().unwrap();
    assert!(audit.status.success());
    let audit = String::from_utf8(audit.stdout).unwrap();
    assert_eq!(audit.matches("gateway_create").count(), 1, "{audit}");
    assert!(!audit.contains("set_providers"), "{audit}");
}

#[test]
fn gateway_login_existing_id_reasks_name_without_replacing() {
    let fixture = Fixture::new();
    let existing = "apikey:anthropic-gw-taken";
    seed_login_key(&fixture, existing);
    let before = fixture.store().meta(existing).unwrap();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Company AI gateway\r", false),
            (GATEWAY_KIND, b"\x1b[B\x1b[B\r", false),
            (GATEWAY_URL, b"http://localhost:4000\r", false),
            (GATEWAY_HEADER, b"\r", false),
            (GATEWAY_VENDOR, b"\r", false),
            (GATEWAY_NAME, b"taken\r", false),
            ("already exists; choose another name.", b"fresh\r", false),
            (GATEWAY_KEY, format!("{VALUE}\r").as_bytes(), true),
            (GATEWAY_CONFIRM, b"y\r", false),
        ],
    );
    assert!(!screen.contains("Replace it?"), "{screen}");
    let collision = screen.find("already exists; choose another name.").unwrap();
    assert!(screen[..collision].contains(GATEWAY_NAME), "{screen}");
    assert!(screen[collision..].contains(GATEWAY_NAME), "{screen}");
    let store = fixture.store();
    assert_eq!(store.list_meta().unwrap().len(), 2);
    assert_eq!(
        store.meta(existing).unwrap().record_version,
        before.record_version
    );
    assert_eq!(
        store.meta(existing).unwrap().incarnation,
        before.incarnation
    );
    assert_eq!(
        store.get(existing).unwrap().payload.expose(),
        b"initial-login-test-value"
    );
    assert!(store.gateway_settings(existing).unwrap().is_none());
    let settings = store
        .gateway_settings("apikey:anthropic-gw-fresh")
        .unwrap()
        .unwrap()
        .settings;
    assert_eq!(settings.auth.header, "cf-aig-authorization");
    assert_eq!(settings.auth.scheme, "bearer");
}

#[test]
fn gateway_login_other_auth_and_nondefault_vendor_are_stored() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Company AI gateway\r", false),
            (GATEWAY_KIND, b"\x1b[B\x1b[B\x1b[B\r", false),
            ("Key header name", b"X-Company-Key\r", false),
            ("Key header scheme", b"\x1b[B\r", false),
            (GATEWAY_URL, b"http://localhost:4000\r", false),
            (GATEWAY_HEADER, b"\r", false),
            (GATEWAY_VENDOR, b"\x1b[B\r", false),
            (GATEWAY_NAME, b"9bad\r", false),
            ("rule=provider_id", b"\x15custom\r", false),
            (GATEWAY_KEY, format!("{VALUE}\r").as_bytes(), true),
            (GATEWAY_CONFIRM, b"y\r", false),
        ],
    );
    assert!(screen.contains(GATEWAY_NOTE), "{screen}");
    let store = fixture.store();
    assert_eq!(
        store.provider_ids("apikey:alibaba-gw-custom").unwrap(),
        ["alibaba-gw-custom"]
    );
    let settings = store
        .gateway_settings("apikey:alibaba-gw-custom")
        .unwrap()
        .unwrap()
        .settings;
    assert_eq!(settings.auth.header, "x-company-key");
    assert_eq!(settings.auth.scheme, "raw");
}

#[test]
fn gateway_login_cannot_be_selected_by_provider_flag() {
    let fixture = Fixture::new();
    for provider in ["__company_ai_gateway__", "Company AI gateway", "gateway"] {
        let output = fixture
            .command(&["login", "--provider", provider])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("unknown --provider"), "{error}");
    }
    assert!(fixture.store().list_meta().unwrap().is_empty());
}

#[test]
fn login_other_new_provider_stores_registration_defaults_like_put_and_reuses_them() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Other API key provider\r", false),
            (PROVIDER_NAME, b"loginvendor:work\r", false),
            ("Groups for this provider", b" \x1b[B\x1b[B\x1b[B \r", false),
            (MODELS, b"custom-route\r", false),
            (ADDRESSES, b"\r", false),
            (
                "Which provider is this in Fusiform's list? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Save these provider settings and continue?", b"y\r", false),
            (
                "Enter API key for loginvendor:work",
                format!("{VALUE}\r").as_bytes(),
                true,
            ),
        ],
    );
    let mut position = 0;
    for prompt in [
        LOGIN_PICKER,
        PROVIDER_NAME,
        "Groups for this provider",
        MODELS,
        ADDRESSES,
        "Which provider is this in Fusiform's list? Leave empty if unsure.",
        "Save these provider settings and continue?",
        NO_FREE_CHECK,
        "Enter API key for loginvendor:work",
        "logged in and stored apikey:loginvendor:work",
    ] {
        position += screen[position..]
            .find(prompt)
            .unwrap_or_else(|| panic!("missing ordered prompt {prompt}: {screen}"))
            + prompt.len();
    }
    assert!(!screen.contains("Validating API key"), "{screen}");
    let registration = fixture.store().registered_providers().unwrap();
    assert_eq!(registration.len(), 1);
    assert_eq!(registration[0].service, "loginvendor");
    assert_eq!(registration[0].categories, ["llm-provider", "web-search"]);
    assert_eq!(registration[0].provider_ids, ["custom-route"]);
    seed_login_key(&fixture, "apikey:loginvendor:put");
    {
        let store = fixture.store();
        let record = store.get("apikey:loginvendor:work").unwrap();
        assert_eq!(record.kind, CredentialKind::ApiKey);
        assert_eq!(record.payload.expose(), VALUE.as_bytes());
        for id in ["apikey:loginvendor:work", "apikey:loginvendor:put"] {
            assert_eq!(store.categories(id).unwrap(), registration[0].categories);
            assert_eq!(
                store.provider_ids(id).unwrap(),
                registration[0].provider_ids
            );
        }
    }
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Other API key provider\r", false),
            (PROVIDER_NAME, b"loginvendor:work\r", false),
            ("Replace it?", b"y\r", false),
            (
                "Enter API key for loginvendor:work",
                b"rotated-login-test-value\r",
                true,
            ),
        ],
    );
    assert!(!screen.contains("Groups for this provider"), "{screen}");
    assert!(!screen.contains("Save these provider settings"), "{screen}");
    assert!(!screen.contains("rotated-login-test-value"));
    assert!(
        screen.contains("logged in and replaced apikey:loginvendor:work"),
        "{screen}"
    );
    let store = fixture.store();
    assert_eq!(store.registered_providers().unwrap(), registration);
    assert_eq!(
        store
            .meta("apikey:loginvendor:work")
            .unwrap()
            .record_version,
        2
    );
    assert_eq!(
        store
            .get("apikey:loginvendor:work")
            .unwrap()
            .payload
            .expose(),
        b"rotated-login-test-value"
    );
}

#[test]
fn login_other_default_no_preserves_unregistered_and_catalog_credentials_before_any_questions() {
    for (name, id) in [
        ("unregistered:work", "apikey:unregistered:work"),
        ("zai", "apikey:zai"),
    ] {
        let fixture = Fixture::new();
        seed_login_key(&fixture, id);
        let (record, categories, ids, registry, tip, version) = {
            let store = fixture.store();
            (
                store.get(id).unwrap(),
                store.categories(id).unwrap(),
                store.provider_ids(id).unwrap(),
                store.registered_providers().unwrap(),
                store.audit_tip().unwrap(),
                store.meta(id).unwrap().record_version,
            )
        };
        assert!(registry.is_empty());
        let screen = fixture.terminal(
            &["login"],
            &[
                (LOGIN_PICKER, b"Other API key provider\r", false),
                (PROVIDER_NAME, format!("{name}\r").as_bytes(), false),
                ("Replace it?", b"\r", false),
            ],
        );
        assert!(
            screen.contains(&format!("{id} already holds a credential.")),
            "{screen}"
        );
        for absent in [
            "Groups for this provider",
            MODELS,
            ADDRESSES,
            "Enter API key",
            "Validating API key",
            NO_FREE_CHECK,
            "--replace",
        ] {
            assert!(!screen.contains(absent), "unexpected {absent}: {screen}");
        }
        let store = fixture.store();
        assert_eq!(
            store.get(id).unwrap().payload.expose(),
            record.payload.expose()
        );
        assert_eq!(store.categories(id).unwrap(), categories);
        assert_eq!(store.provider_ids(id).unwrap(), ids);
        assert_eq!(store.meta(id).unwrap().record_version, version);
        assert_eq!(store.registered_providers().unwrap(), registry);
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
}

#[test]
fn login_other_declining_registration_writes_neither_registration_nor_key() {
    let fixture = Fixture::new();
    let before = fixture.store().audit_tip().unwrap();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Other API key provider\r", false),
            (PROVIDER_NAME, b"declinedlogin\r", false),
            ("Groups for this provider", b" \r", false),
            (MODELS, b"\r", false),
            (ADDRESSES, b"\r", false),
            (
                "Which provider is this in Fusiform's list? Leave empty if unsure.",
                b"\r",
                false,
            ),
            ("Save these provider settings and continue?", b"\r", false),
        ],
    );
    assert!(!screen.contains("Enter API key"), "{screen}");
    assert!(!screen.contains(NO_FREE_CHECK), "{screen}");
    let store = fixture.store();
    assert!(store.registered_providers().unwrap().is_empty());
    assert!(store.list_meta().unwrap().is_empty());
    assert_eq!(store.audit_tip().unwrap(), before);
}

#[test]
fn login_other_catalog_replacement_uses_the_rows_probe_without_replace_advice() {
    let fixture = Fixture::new();
    seed_login_key(&fixture, "apikey:zai:work");
    let mut command = fixture.command(&["login"]);
    command.env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    let (status, screen) = terminal_cli::run(
        command,
        &[
            (LOGIN_PICKER, b"Other API key provider\r", false),
            (PROVIDER_NAME, b"zai:work\r", false),
            ("Replace it?", b"y\r", false),
            ("Enter API key for", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert!(!screen.contains(VALUE));
    assert!(status.success(), "{screen}");
    assert!(screen.contains("Validating API key..."), "{screen}");
    assert!(screen.contains("API key is valid."), "{screen}");
    assert!(
        screen.contains("logged in and replaced apikey:zai:work"),
        "{screen}"
    );
    for absent in ["--replace", "Groups for this provider", NO_FREE_CHECK] {
        assert!(!screen.contains(absent), "{screen}");
    }
    let store = fixture.store();
    assert_eq!(store.meta("apikey:zai:work").unwrap().record_version, 2);
    assert_eq!(
        store.get("apikey:zai:work").unwrap().payload.expose(),
        VALUE.as_bytes()
    );
    assert!(store.registered_providers().unwrap().is_empty());
}

#[test]
fn login_other_unvalidated_catalog_row_warns_before_the_key_and_keeps_the_note_after_it() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["login"],
        &[
            (LOGIN_PICKER, b"Other API key provider\r", false),
            (PROVIDER_NAME, b"searxng:work\r", false),
            ("Enter API key for", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    let warning = screen.find(NO_FREE_CHECK).unwrap();
    let prompt = screen.find("Enter API key for").unwrap();
    let note = screen
        .find("NOTE: storing this API key without checking it:")
        .unwrap();
    assert!(warning < prompt && prompt < note, "{screen}");
    assert!(!screen.contains("Validating API key"), "{screen}");
    assert!(
        screen.contains("logged in and stored apikey:searxng:work"),
        "{screen}"
    );
    assert!(fixture.store().registered_providers().unwrap().is_empty());
}

#[test]
fn login_other_picker_lists_every_existing_row_before_other() {
    let fixture = Fixture::new();
    let names: Vec<_> = [
        "Anthropic (Claude Pro/Max)",
        "ChatGPT (Codex subscription)",
        "xAI (Grok)",
        "GitHub Copilot",
        "Kimi Code",
        "Meta Muse (coding subscription)",
        "Google Gemini CLI (Code Assist)",
        "Antigravity (Gemini 3)",
        "Cursor",
        "Devin",
        "Snowflake Cortex",
        "DigitalOcean GenAI",
        "Notion",
        "Linear",
        "Atlassian",
        "Canva",
        "Stripe",
        "Vercel",
        "Figma",
        "Supabase",
        "Slack",
    ]
    .into_iter()
    .chain(
        credentials_core::catalog::API_KEY_PROVIDERS
            .iter()
            .map(|row| row.display_name),
    )
    // The gateway entry sits between the catalog rows and Other, so the cursor must
    // step past it too before Enter lands on Other.
    .chain(["Company AI gateway (LiteLLM, Portkey, Cloudflare)"])
    .collect();
    let mut steps: Vec<(&str, &[u8], bool)> = names
        .iter()
        .map(|name| (*name, b"\x1b[B".as_slice(), false))
        .collect();
    steps.extend([
        ("Other API key provider…", b"\r".as_slice(), false),
        (PROVIDER_NAME, b"pickeronly\r".as_slice(), false),
        ("Groups for this provider", b"\r".as_slice(), false),
        (MODELS, b"\r".as_slice(), false),
        (ADDRESSES, b"\r".as_slice(), false),
        (
            "Which provider is this in Fusiform's list? Leave empty if unsure.",
            b"\r".as_slice(),
            false,
        ),
        (
            "Save these provider settings and continue?",
            b"\r".as_slice(),
            false,
        ),
    ]);
    let screen = fixture.terminal(&["login"], &steps);
    for name in names.into_iter().chain(["Other API key provider…"]) {
        assert!(screen.contains(name), "missing picker row {name}: {screen}");
    }
    assert!(fixture.store().list_meta().unwrap().is_empty());
}

#[test]
fn google_key_note_is_on_its_own_line_above_login_key_prompt() {
    let fixture = Fixture::new();
    let mut command = fixture.command(&["login", "--provider", "google", "--id", "apikey:google"]);
    command.env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    let screen = fixture.terminal_from(
        command,
        &[("Enter API key for", b"google-key-note-canary\r", true)],
    );
    assert_note_above_prompt(&screen, "Enter API key for");
    assert_eq!(
        fixture
            .store()
            .get("apikey:google")
            .unwrap()
            .payload
            .expose(),
        b"google-key-note-canary"
    );
}

#[test]
fn google_key_note_is_above_key_prompt_from_the_login_picker() {
    let fixture = Fixture::new();
    let mut command = fixture.command(&["login"]);
    command.env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    let screen = fixture.terminal_from(
        command,
        &[
            (LOGIN_PICKER, b"Google AI Studio\r", false),
            ("Enter API key for", b"google-picker-note-canary\r", true),
        ],
    );
    assert_note_above_prompt(&screen, "Enter API key for");
    assert_eq!(
        fixture
            .store()
            .get("apikey:google")
            .unwrap()
            .payload
            .expose(),
        b"google-picker-note-canary"
    );
}

#[test]
fn google_key_note_is_above_value_prompt_for_put_with_and_without_id() {
    let fixture = Fixture::new();
    let screen = fixture.terminal(
        &["put", "--id", "apikey:google"],
        &[("Value (hidden)", format!("{VALUE}\r").as_bytes(), true)],
    );
    assert_note_above_prompt(&screen, "Value (hidden)");

    let interactive = Fixture::new();
    let screen = interactive.terminal(
        &["put"],
        &[
            ("Credential kind", b"\r", false),
            ("Provider name", b"google\r", false),
            ("Continue storing it unchecked?", b"y\r", false),
            ("Value (hidden)", format!("{VALUE}\r").as_bytes(), true),
        ],
    );
    assert_note_above_prompt(&screen, "Value (hidden)");
}

#[test]
fn google_key_note_is_not_printed_for_key_files_at_a_terminal() {
    let fixture = Fixture::new();
    let path = fixture.0.join("google-note-file.key");
    std::fs::write(&path, VALUE).unwrap();
    let path = path.to_str().unwrap();

    let screen = fixture.terminal(
        &["put", "--id", "apikey:google", "--payload-file", path],
        &[],
    );
    assert!(!screen.contains(GOOGLE_KEY_NOTE), "{screen}");

    let mut command = fixture.command(&[
        "login",
        "--provider",
        "google",
        "--id",
        "apikey:google:file",
        "--payload-file",
        path,
    ]);
    command.env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    let (status, screen) = terminal_cli::run(command, &[]);
    assert!(status.success(), "login from file failed: {screen}");
    assert!(!screen.contains(GOOGLE_KEY_NOTE), "{screen}");
}

const GOOGLE_KEY_NOTE: &str = "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.";

fn assert_note_above_prompt(screen: &str, prompt: &str) {
    // Dialoguer wraps the line in cursor-show escapes and carriage returns.
    let clean = strip_ansi(screen).replace('\r', "\n");
    let lines: Vec<&str> = clean
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let notes: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == GOOGLE_KEY_NOTE)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(notes.len(), 1, "expected one note line: {screen}");
    let index = notes[0];
    assert!(
        lines
            .get(index + 1)
            .is_some_and(|line| line.contains(prompt)),
        "note is not right above {prompt}: {screen}"
    );
}

fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for code in chars.by_ref() {
                if ('@'..='~').contains(&code) {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn login_other_help_names_login_as_the_provider_key_entry_point() {
    let fixture = Fixture::new();
    for (verb, expected) in [
        ("put", "Use ck auth login to add a provider key"),
        ("login", "Other API key provider…"),
        ("login", "your Google Workspace or Slack OAuth client id"),
    ] {
        let output = fixture.command(&[verb, "--help"]).output().unwrap();
        assert!(output.status.success());
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(expected), "{help}");
        assert!(
            help.lines().all(|line| line.chars().count() <= 80),
            "{help}"
        );
    }
}
