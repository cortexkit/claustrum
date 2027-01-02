//! End-to-end tests of the offline admin CLI binary.
//!
//! Drives the real `ck-auth` process against a temp vault dir with an
//! operator key path (so no keychain is touched), exercising the structural
//! master-key proof and the audit chain end-to-end: bootstrap a key, put a
//! credential, mint a handle, list + verify the audit chain. Also proves the
//! single-writer lease makes admin writes mutually exclusive with a held lease.

#[path = "support/payload_file.rs"]
mod payload_file;
use payload_file::payload_file;

use std::path::PathBuf;
use std::process::{Command, Stdio};

use base64::Engine;
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::key::MasterKey;
use credentials_core::record::CredentialKind;
use credentials_core::store::EncryptedStore;
use ring::signature::{UnparsedPublicKey, ED25519};

mod common;
use common::tmp_root;

#[path = "support/sync_conflict_fixture.rs"]
mod sync_conflict_fixture;
#[path = "support/sync_conflict_listing_cli.rs"]
mod sync_conflict_listing_cli;

/// Point this suite at a specific `ck-auth` instead of the one cargo just built.
///
/// `CARGO_BIN_EXE_*` resolves per-profile and cargo rebuilds before running, so
/// `cargo test` -- with or without `--release` -- always drives a binary produced for
/// the test run, never a staged one. A green suite is therefore evidence about the
/// SOURCE and none at all about the bytes being shipped.
///
/// That matters most for THIS binary. `ck-auth` is what an operator reaches for during
/// an incident and the only thing that takes the single-writer lease to mutate the
/// vault, so a broken artifact is discovered while trying to repair something else.
/// `scripts/release-build.sh` sets this after staging.
const CLI_BIN_ENV: &str = "CRED_CLI_BIN";

/// Ends a wait that would never end. It isn't a measurement: a machine that runs two test
/// programs at once may take seconds to start one more process.
const HANG_GUARD: std::time::Duration = std::time::Duration::from_secs(60);

#[path = "support/isolated_cli.rs"]
mod isolated_cli;

#[path = "support/secret_multi_host_cli.rs"]
mod secret_multi_host_cli;

#[path = "support/secret_desktop_cli.rs"]
mod secret_desktop_cli;

#[path = "support/secret_fleet_listing_cli.rs"]
mod secret_fleet_listing_cli;

#[path = "support/events_cli.rs"]
mod events_cli;

#[path = "support/gateway_put_cli.rs"]
mod gateway_put_cli;

#[path = "support/charge_basis_note_cli.rs"]
mod charge_basis_note_cli;

#[path = "support/generate_hex_put_cli.rs"]
mod generate_hex_put_cli;

#[cfg(all(unix, debug_assertions))]
#[path = "support/create_collision_cli.rs"]
mod create_collision_cli;

#[path = "support/put_bodies_cli.rs"]
mod put_bodies_cli;

#[path = "support/flow_pin_replace_cli.rs"]
mod flow_pin_replace_cli;

#[path = "support/gateway_list_cli.rs"]
mod gateway_list_cli;

#[path = "support/declared_grants_cli.rs"]
mod declared_grants_cli;
#[path = "support/remote_grant_reach_cli.rs"]
mod remote_grant_reach_cli;

#[cfg(debug_assertions)]
#[path = "support/operator_audit.rs"]
mod operator_audit;

fn cli() -> Command {
    let mut command = cli_binary();
    isolated_cli::isolate(&mut command);
    command
}

fn local_incarnation(data_dir: &std::path::Path, id: &str) -> String {
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .unwrap();
    let incarnation: String = sqlite
        .with_conn(|conn| {
            conn.query_row(
                "SELECT incarnation FROM credentials WHERE credential_id = ?1",
                [id],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(incarnation.len(), 32);
    incarnation
}

/// Dropping the isolation from `cli()` would let a test that omits `--data-dir` open the
/// developer's real vault and read its master key.
#[test]
fn every_cli_command_runs_in_the_isolated_home() {
    isolated_cli::assert_isolated(&cli());
}

#[test]
fn offline_writer_reopens_the_daemon_owned_store() {
    let vault = GrantCliVault::new("daemon-owned-offline-writer");
    let mut daemon_descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    };
    drop(open_sqlite(&daemon_descriptor).expect("open the supervisor's vault descriptor"));

    vault.bootstrap();
    let put = vault.run(&[
        "put",
        "--id",
        "apikey:offline-owner-test",
        "--payload-file",
        &payload_file("fixture"),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );

    daemon_descriptor.storage_namespace = "other".into();
    let Err(error) = open_sqlite(&daemon_descriptor) else {
        panic!("a writer with the wrong namespace opened the daemon-owned store");
    };
    assert!(
        matches!(error, cortexkit_store::StoreError::OwnershipMismatch { .. }),
        "{error}"
    );
}

#[test]
fn put_rejects_inline_payload_without_echoing_it_and_names_safe_inputs() {
    let vault = GrantCliVault::new("inline-payload-refused");
    vault.bootstrap();
    for payload_args in [
        vec!["--payload", "dummy-inline-secret"],
        vec!["--payload=dummy-inline-secret"],
    ] {
        let mut args = vec!["put", "--id", "apikey:inline"];
        args.extend(payload_args);
        let out = vault.run(&args);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("--payload-file") && stderr.contains("hidden interactive prompt"),
            "{stderr}"
        );
        assert!(!stderr.contains("dummy-inline-secret"), "{stderr}");
    }
    let listed = vault.run(&["list"]);
    assert!(listed.status.success());
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("apikey:inline"));
}

fn cli_binary() -> Command {
    // REFUSES a bad override rather than falling back: a typo that silently tested the
    // cargo-built binary would report exactly the green the caller was hoping for.
    match std::env::var_os(CLI_BIN_ENV) {
        Some(raw) => {
            let path = PathBuf::from(raw);
            assert!(
                path.is_file(),
                "{CLI_BIN_ENV} points at {} which is not a file — refusing to fall back \
                 to the cargo-built binary, because a silent fallback would report the \
                 staged artifact as verified when it was never run",
                path.display()
            );
            dev_command(ckdev_binary(path))
        }
        None => dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth"))),
    }
}

fn write_operator_master_key(path: &std::path::Path, hex: &str) {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .unwrap()
        .write_all(hex.as_bytes())
        .unwrap();
}

#[test]
fn cli_honours_env_key_path_and_the_shared_record_without_overrides() {
    let root = tmp_root("key-source-env");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    let out = cli()
        .args(["bootstrap", "--data-dir"])
        .arg(&data_dir)
        .env("CK_MASTER_KEY_PATH", &key_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = cli()
        .args([
            "put",
            "--id",
            "operator:source",
            "--payload-file",
            &payload_file("test-secret"),
            "--data-dir",
        ])
        .arg(&data_dir)
        .env("CK_MASTER_KEY_PATH", &key_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let source =
        credentials_core::resolver::key_source_with_overrides(&data_dir, None, None).unwrap();
    assert_eq!(
        source,
        credentials_core::resolver::KeySource::OperatorPath {
            path: key_path
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap()
                .join("master.key")
        }
    );
    for (flag, env) in [
        (None, None),
        (Some(&key_path), None),
        (None, Some(&key_path)),
    ] {
        let mut command = cli();
        command
            .args(["list", "--data-dir"])
            .arg(&data_dir)
            .env_remove("CK_MASTER_KEY_PATH");
        if let Some(path) = flag {
            command.arg("--key-path").arg(path);
        }
        if let Some(path) = env {
            command.env("CK_MASTER_KEY_PATH", path);
        }
        let out = command.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let other_path = root.join("other.key");
    let out = cli()
        .args(["list", "--data-dir"])
        .arg(&data_dir)
        .env("CK_MASTER_KEY_PATH", &other_path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(
        error.contains("key-source records")
            && error.contains("master.key")
            && error.contains("other.key"),
        "{error}"
    );
}

#[test]
fn cli_migrates_a_legacy_file_vault_only_after_successful_load() {
    let root = tmp_root("key-source-migrate");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    let out = cli()
        .args(["bootstrap", "--data-dir"])
        .arg(&data_dir)
        .arg("--key-path")
        .arg(&key_path)
        .env_remove("CK_MASTER_KEY_PATH")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_file(data_dir.join("key-source")).unwrap();
    let missing = root.join("missing.key");
    let out = cli()
        .args([
            "put",
            "--id",
            "operator:migrated",
            "--payload-file",
            &payload_file("test-secret"),
            "--data-dir",
        ])
        .arg(&data_dir)
        .env("CK_MASTER_KEY_PATH", missing)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!data_dir.join("key-source").exists());
    let out = cli()
        .args([
            "put",
            "--id",
            "operator:migrated",
            "--payload-file",
            &payload_file("test-secret"),
            "--data-dir",
        ])
        .arg(&data_dir)
        .env("CK_MASTER_KEY_PATH", &key_path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(data_dir.join("key-source").is_file());
}

/// Both documented orders of a global flag must reach the same vault.
///
/// The verb is positional and is read before the flags, so a flag written BEFORE it
/// would be taken as the verb itself and produce "unexpected argument '<path>' for
/// '--data-dir'" -- a message naming the flag as a verb, from an invocation the help
/// text presents as correct. Nothing about the parser is visible to a caller, so the
/// two orders have to be equivalent rather than one of them being a rule to learn.
///
/// Driven through the real binary, because the ordering fix lives in argv handling
/// before dispatch: a unit test calling the helper directly passes whether or not
/// anything invokes it.
/// A github_app deposit must NOT land as a static record.
///
/// Static is what `put` builds for every other kind, and it is precisely wrong here:
/// `credential.get` would serve the PEM verbatim, and a consumer putting newline-laden
/// key material into an HTTP header fails before the wire. That is the failure plexus
/// hit on 2026-08-17, and this asserts the SHAPE that prevents it rather than the CLI's
/// success message -- "created" printed identically for the broken shape.
/// Bootstrap is idempotent, and a real key-store failure is still a failure.
///
/// THE SECOND ARM IS THE POINT. Making a rerun succeed is easy and would be actively
/// dangerous on its own: `CliError::MasterKey(_)` maps all 13 MasterKeyError variants to
/// exit 4, so an installer that learns to tolerate 4 tolerates a LOCKED KEYCHAIN too and
/// enables the module with no key. That is not hypothetical -- it was proposed as a
/// repair on a fresh macOS VM over SSH, 2026-09-03, where the login keychain was locked.
///
/// So this pins the pair: rerun exits 0 AND names the same key_id (proving it is the
/// existing key rather than a silently reprovisioned one), while an unusable key path
/// still exits non-zero.
/// The `ck` dispatcher's opt-in probe, all four clauses.
///
/// Until this answers, `ck auth …` refuses as "not a command" and this binary vanishes
/// from `ck --help` — so the contract is load-bearing in a way nothing local reveals,
/// and every clause below is enforced by a consumer in another repo.
///
/// It must also answer WITHOUT touching config, a vault or the network: a headline that
/// needed the store to be readable would fail the probe on exactly the hosts where an
/// operator most needs `ck auth` to exist. Asserted by running it with a data-dir that
/// does not exist.
#[test]
fn the_ck_domain_probe_answers_with_one_line_and_needs_nothing() {
    let mut c = cli();
    c.arg("--ck-domain");
    let out = c.output().expect("run ck-auth --ck-domain");
    assert!(
        out.status.success(),
        "the probe must exit 0 or `ck auth` stops being a command: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "exactly one non-empty line is the contract; got {lines:?}"
    );
    assert!(
        !lines[0].trim().is_empty(),
        "the single line is the headline shown beside the domain in `ck --help`"
    );

    // STRICT MATCH IS INTENTIONAL: the dispatcher invokes exactly `ck-auth --ck-domain`
    // and nothing else, so `--ck-domain` appearing ANYWHERE in a longer command line
    // must NOT be treated as a probe. Loosening it would let the flag shadow a real verb
    // and silently print a headline where an operator asked for work.
    //
    // My first version of this test asserted the opposite -- that the probe survives an
    // extra `--data-dir` -- and failed. The test was wrong, not the code.
    let mut c2 = cli();
    c2.arg("--ck-domain")
        .arg("--data-dir")
        .arg("/definitely/not/a/dir");
    let out2 = c2
        .output()
        .expect("run ck-auth with --ck-domain plus another flag");
    assert!(
        !String::from_utf8_lossy(&out2.stdout).contains(lines[0]),
        "a longer command line must not answer the probe: {}",
        String::from_utf8_lossy(&out2.stdout)
    );

    // AND IT NEEDS NOTHING: the arm above ran with no vault, no config and no lease in
    // the ambient environment, which is the property that matters -- a headline
    // requiring a readable store would fail the probe on exactly the hosts where an
    // operator most needs `ck auth` to exist.
}

#[test]
#[cfg(target_os = "linux")]
fn failed_colocated_bootstrap_leaves_a_fresh_native_vault() {
    let root = tmp_root("bootstrap-retry-native");
    let data_dir = root.join("vault");
    let colocated = data_dir.join("master.key");
    let external = root.join("master.key");
    let run = |key_path: Option<&std::path::Path>| {
        let mut command = cli();
        // `cli()` points the session bus at a missing socket, so the Secret Service is
        // unreachable here even on a desktop. Removing the variable instead would let
        // zbus fall back to the user's real bus. systemd-creds is missing likewise.
        command.args(["bootstrap", "--data-dir"]).arg(&data_dir);
        if let Some(path) = key_path {
            command.arg("--key-path").arg(path);
        }
        command.output().expect("run ck-auth bootstrap")
    };

    let refused = run(Some(&colocated));
    assert!(!refused.status.success());
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("forbidden co-location"), "{error}");
    assert!(data_dir.join("store.db").is_file());
    assert!(!colocated.exists());
    assert!(!data_dir.join("key-source").exists());

    // `cli()` leaves neither a keyring nor systemd's credentials, so a password is left.
    let native = run(None);
    let error = String::from_utf8_lossy(&native.stderr);
    assert_eq!(
        native.status.code(),
        Some(50),
        "the never-keyed store must still count as a new vault: {error}"
    );
    assert!(!data_dir.join("key-source").exists());

    let file = run(Some(&external));
    assert!(
        file.status.success(),
        "{}",
        String::from_utf8_lossy(&file.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(data_dir.join("key-source")).unwrap(),
        format!(
            "version:1\nfile:{}\n",
            external.canonicalize().unwrap().display()
        )
    );
}

#[test]
fn bootstrap_is_idempotent_but_a_real_key_store_failure_is_not() {
    let root = tmp_root("bootstrap-idem");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |dir: &std::path::Path, key: &std::path::Path| {
        let mut c = cli();
        c.arg("bootstrap")
            .arg("--data-dir")
            .arg(dir)
            .arg("--key-path")
            .arg(key);
        c.output().expect("run ck-auth bootstrap")
    };

    let first = run(&data_dir, &key_path);
    assert!(
        first.status.success(),
        "first bootstrap failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_out = String::from_utf8_lossy(&first.stdout).to_string();
    let id = first_out
        .split("key_id ")
        .nth(1)
        .and_then(|t| t.split(')').next())
        .expect("first bootstrap names a key_id")
        .to_string();

    let second = run(&data_dir, &key_path);
    let second_out = String::from_utf8_lossy(&second.stdout).to_string();
    assert!(
        second.status.success(),
        "a rerun must succeed -- an already-provisioned vault IS bootstrap's \
         postcondition: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        second_out.contains("already provisioned"),
        "the rerun must say it changed nothing: {second_out}"
    );
    assert!(
        second_out.contains(&id),
        "the rerun must name the SAME key_id ({id}), or it may have reprovisioned: \
         {second_out}"
    );

    // The control: tolerance must not extend past the already-provisioned case.
    let broken = run(
        &root.join("v2"),
        std::path::Path::new("/definitely/not/a/dir/key"),
    );
    assert!(
        !broken.status.success(),
        "an unusable key store must STILL fail; if this passes, an installer that \
         tolerates bootstrap's exit code will enable a vault with no key: {}",
        String::from_utf8_lossy(&broken.stdout)
    );
}

/// The GitHub App arms reach a stand-in GitHub API through `CK_AUTH_TEST_LOGIN_WIRE`,
/// which only debug `test-support` builds read. A staged release `ck-auth` compiles that
/// redirect out and would call the real GitHub API, so these arms verify the source and
/// skip, saying why, when `CRED_CLI_BIN` points at a staged artifact.
#[cfg(debug_assertions)]
fn skips_staged_github_api(name: &str) -> bool {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!(
            "SKIPPING {name}: {CLI_BIN_ENV} is set, and this arm needs the debug-only \
             GitHub API redirect that release builds omit"
        );
        return true;
    }
    false
}

#[cfg(debug_assertions)]
#[test]
fn a_github_app_deposit_lands_oauth_shaped_rather_than_static() {
    if skips_staged_github_api("a_github_app_deposit_lands_oauth_shaped_rather_than_static") {
        return;
    }
    let rig = tmp_root("github-app-put");
    std::fs::create_dir_all(&rig).unwrap();
    let key = rig.join("master.key");
    write_operator_master_key(&key, &"11".repeat(32));
    let data_dir = rig.join("vault");
    let pem = rig.join("app.pem");
    std::fs::write(&pem, github_app_oauth().refresh_token.expose()).unwrap();
    let mut installations = github_app_installations();
    installations[0]["app_slug"] = serde_json::json!("probe");
    installations[0]["client_id"] = serde_json::json!("Iv23TESTCLIENT");
    let server = GithubAppServer::new(vec![(200, installations)]);

    let run = |args: &[&str]| {
        let out = cli()
            .env("CK_AUTH_TEST_LOGIN_WIRE", server.wire())
            .args([
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--key-path",
                key.to_str().unwrap(),
            ])
            .args(args)
            .output()
            .expect("cli runs");
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    run(&["bootstrap"]);
    let (stdout, stderr) = run(&[
        "put",
        "--id",
        "github_app:probe",
        "--payload-file",
        pem.to_str().unwrap(),
        "--client-id",
        "Iv23TESTCLIENT",
    ]);
    assert!(
        stdout.contains("created"),
        "deposit failed: {stdout}{stderr}"
    );

    // `usable` renders the record KIND, which is the observable separating the two
    // shapes: an oauth row mints on get, a static row serves its bytes forever.
    let (listed, _) = run(&["usable"]);
    let row = listed
        .lines()
        .find(|l| l.contains("github_app:probe"))
        .unwrap_or_else(|| panic!("no github_app row in:\n{listed}"));
    assert!(
        row.contains("oauth"),
        "a github_app deposit must be oauth-shaped so it can mint; got: {row}"
    );
    let rows = credentials_core::store::list_meta_read_only(&data_dir.join("store.db")).unwrap();
    let (_, meta) = rows
        .iter()
        .find(|(id, _)| id == "github_app:probe")
        .unwrap();
    assert!(meta.provider_ids.is_empty());

    // Both refusals: a github_app record with no client_id could never mint, so it must
    // not be creatable at all, and client_id is meaningless on a static kind.
    let (_, e1) = run(&[
        "put",
        "--id",
        "apikey:x",
        "--payload-file",
        &payload_file("y"),
        "--client-id",
        "z",
    ]);
    assert!(e1.contains("only to a github_app"), "got: {e1}");
    let (_, e2) = run(&[
        "put",
        "--id",
        "github_app:y",
        "--payload-file",
        pem.to_str().unwrap(),
    ]);
    assert!(e2.contains("needs --client-id"), "got: {e2}");
    server.finish();

    let _ = std::fs::remove_dir_all(&rig);
}

#[cfg(debug_assertions)]
fn github_app_oauth() -> credentials_core::oauth::OAuthCredential {
    credentials_core::oauth::OAuthCredential {
        access_token: String::new().into(),
        refresh_token: include_str!(
            "../../credentials-core/tests/fixtures/github_app/test_private_key.pem"
        )
        .to_owned()
        .into(),
        expires_at_ms: Some(0),
        token_url: String::new(),
        client_id: Some("Iv23lilSfNz1vScb8un3".into()),
        client_secret: None,
        mcp_token_auth: None,
        service_resource: None,
        scopes: Vec::new(),
    }
}

#[cfg(debug_assertions)]
fn github_app_installations() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../credentials-core/tests/fixtures/github_app/installations.json"
    ))
    .unwrap()
}

#[cfg(debug_assertions)]
struct GithubAppServer {
    url: String,
    done: std::sync::mpsc::Receiver<()>,
}

#[cfg(debug_assertions)]
impl GithubAppServer {
    fn new(responses: Vec<(u16, serde_json::Value)>) -> Self {
        Self::with_before_reply(responses, || {})
    }

    fn with_before_reply(
        responses: Vec<(u16, serde_json::Value)>,
        before_reply: impl Fn() + Send + 'static,
    ) -> Self {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/app/installations",
            listener.local_addr().unwrap()
        );
        let (tx, done) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(120)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), "GET /app/installations HTTP/1.1");
                let mut authenticated = false;
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    authenticated |= line
                        .to_ascii_lowercase()
                        .starts_with("authorization: bearer ");
                }
                assert!(authenticated, "discovery must use an App JWT");
                before_reply();
                let body = serde_json::to_vec(&body).unwrap();
                write!(
                    stream,
                    "HTTP/1.1 {status} Fixture\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
            }
            tx.send(()).unwrap();
        });
        Self { url, done }
    }

    fn wire(&self) -> String {
        serde_json::json!({"github_app_installations_url": self.url}).to_string()
    }

    fn finish(self) {
        self.done
            .recv_timeout(std::time::Duration::from_secs(120))
            .expect("installations requests completed");
    }
}

#[cfg(debug_assertions)]
#[test]
fn verify_github_apps_releases_the_wal_snapshot_before_contacting_github() {
    if skips_staged_github_api(
        "verify_github_apps_releases_the_wal_snapshot_before_contacting_github",
    ) {
        return;
    }
    let vault = GrantCliVault::new("github-app-verify-snapshot");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let record = credentials_core::record::VaultRecord::new_oauth(
        "operator",
        "github_app",
        github_app_oauth(),
        Vec::new(),
    );
    store.create("github_app:plex-alfonso", &record).unwrap();
    let (notify, entered) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let server =
        GithubAppServer::with_before_reply(vec![(200, github_app_installations())], move || {
            notify.send(()).unwrap();
            resume.recv().unwrap();
        });
    let child = cli()
        .env("CK_AUTH_TEST_LOGIN_WIRE", server.wire())
        .arg("verify-github-apps")
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    entered.recv_timeout(HANG_GUARD).unwrap();
    store.create("github_app:other", &record).unwrap();
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    conn.busy_timeout(std::time::Duration::ZERO).unwrap();
    let busy: i64 = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    release.send(()).unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    server.finish();
    assert_eq!(busy, 0, "GitHub requests must not pin the WAL checkpoint");
}

#[cfg(debug_assertions)]
#[test]
fn github_app_deposit_refusals_store_nothing() {
    if skips_staged_github_api("github_app_deposit_refusals_store_nothing") {
        return;
    }
    let vault = GrantCliVault::new("github-app-refusals");
    vault.bootstrap();
    assert!(vault
        .run(&[
            "put",
            "--id",
            "apikey:seed",
            "--payload-file",
            &payload_file("seed")
        ])
        .status
        .success());
    let pem = vault.root.join("app.pem");
    std::fs::write(&pem, github_app_oauth().refresh_token.expose()).unwrap();
    let mut several = github_app_installations();
    let second = several[0].clone();
    several.as_array_mut().unwrap().push(second);
    for (status, body, message) in [
        (200, github_app_installations(), "the App's GitHub slug is `plex-alfonso` but this record is `github_app:wrong`; deposit it again as `github_app:plex-alfonso`"),
        (200, serde_json::json!([]), "GitHub returned no installation for this App client_id"),
        (200, several, "this App is installed on 2 accounts"),
        (503, serde_json::json!({"message": "unavailable"}), "the App's GitHub slug couldn't be checked"),
    ] {
        let before = std::fs::read(vault.data_dir.join("store.db")).unwrap();
        let server = GithubAppServer::new(vec![(status, body)]);
        let out = cli().env("CK_AUTH_TEST_LOGIN_WIRE", server.wire())
            .args(["put", "--id", "github_app:wrong", "--client-id", "Iv23lilSfNz1vScb8un3", "--payload-file"])
            .arg(&pem).arg("--data-dir").arg(&vault.data_dir).arg("--key-path").arg(&vault.key_path).output().unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(String::from_utf8_lossy(&out.stderr).contains(message));
        assert_eq!(std::fs::read(vault.data_dir.join("store.db")).unwrap(), before);
        server.finish();
    }
    // A closed loopback listener is a real connection failure, not an HTTP refusal.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let wire = serde_json::json!({"github_app_installations_url": format!("http://{}/app/installations", listener.local_addr().unwrap())}).to_string();
    drop(listener);
    let out = cli()
        .env("CK_AUTH_TEST_LOGIN_WIRE", wire)
        .args([
            "put",
            "--id",
            "github_app:wrong",
            "--client-id",
            "Iv23lilSfNz1vScb8un3",
            "--payload-file",
        ])
        .arg(&pem)
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("the App's GitHub slug couldn't be checked")
    );
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert!(matches!(
        store.get("github_app:wrong"),
        Err(credentials_core::store::StoreOpError::NotFound)
    ));
}

#[cfg(debug_assertions)]
#[test]
fn verify_github_apps_reports_mismatch_without_writing_under_writer_lease() {
    if skips_staged_github_api(
        "verify_github_apps_reports_mismatch_without_writing_under_writer_lease",
    ) {
        return;
    }
    let vault = GrantCliVault::new("github-app-verify");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let record = credentials_core::record::VaultRecord::new_oauth(
        "operator",
        "github_app",
        github_app_oauth(),
        Vec::new(),
    );
    // Seed a legacy misnamed record directly: checked deposits can no longer create it.
    for id in ["github_app:plex-alfonso", "github_app:wrong"] {
        store.create(id, &record).unwrap();
    }
    let tip = store.audit_tip().unwrap();
    let snapshot =
        || ["store.db", "store.db-wal"].map(|name| std::fs::read(vault.data_dir.join(name)).ok());
    let before = snapshot();
    let server = GithubAppServer::new(vec![
        (200, github_app_installations()),
        (200, github_app_installations()),
    ]);
    let out = cli()
        .env("CK_AUTH_TEST_LOGIN_WIRE", server.wire())
        .arg("verify-github-apps")
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "github_app:plex-alfonso\tplex-alfonso\tok\ngithub_app:wrong\tplex-alfonso\tmismatch\n"
    );
    server.finish();
    assert_eq!(
        snapshot(),
        before,
        "verification must leave the store byte-identical"
    );
    assert_eq!(store.audit_tip().unwrap(), tip);
    for id in ["github_app:plex-alfonso", "github_app:wrong"] {
        assert_eq!(store.get(id).unwrap().record_version, 1);
        assert!(store.read_intent(id).unwrap().is_none());
    }
}

#[cfg(debug_assertions)]
#[test]
fn verify_github_apps_reports_installation_failures_and_exits_zero_only_for_ok() {
    if skips_staged_github_api(
        "verify_github_apps_reports_installation_failures_and_exits_zero_only_for_ok",
    ) {
        return;
    }
    let vault = GrantCliVault::new("github-app-verify-statuses");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let record = credentials_core::record::VaultRecord::new_oauth(
        "operator",
        "github_app",
        github_app_oauth(),
        Vec::new(),
    );
    store.create("github_app:plex-alfonso", &record).unwrap();
    let mut several = github_app_installations();
    let second = several[0].clone();
    several.as_array_mut().unwrap().push(second);
    let mut missing_slug = github_app_installations();
    missing_slug[0].as_object_mut().unwrap().remove("app_slug");
    for (code, body, slug, status) in [
        (200, serde_json::json!([]), "-", "not installed"),
        (200, several, "-", "several installations"),
        (503, serde_json::json!({}), "-", "unreachable"),
        (200, missing_slug, "-", "unreachable"),
        (200, github_app_installations(), "plex-alfonso", "ok"),
    ] {
        let server = GithubAppServer::new(vec![(code, body)]);
        let out = cli()
            .env("CK_AUTH_TEST_LOGIN_WIRE", server.wire())
            .arg("verify-github-apps")
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .output()
            .unwrap();
        assert_eq!(out.status.success(), status == "ok");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("github_app:plex-alfonso\t{slug}\t{status}\n")
        );
        server.finish();
    }
}

#[test]
fn a_global_flag_before_the_verb_reaches_the_same_vault_as_one_after_it() {
    let root = tmp_root("flag-order");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let mut boot = cli();
    boot.arg("bootstrap")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--key-path")
        .arg(&key_path);
    assert!(boot.output().expect("bootstrap").status.success());

    // Flags AFTER the verb: the form that has always worked.
    let mut after = cli();
    after
        .arg("list")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--key-path")
        .arg(&key_path);
    let after = after.output().expect("list, flags after verb");

    // Flags BEFORE the verb: the form the help text documents.
    let mut before = cli();
    before
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--key-path")
        .arg(&key_path)
        .arg("list");
    let before = before.output().expect("list, flags before verb");

    assert!(
        before.status.success(),
        "a global flag before the verb must not be read as the verb; got: {}",
        String::from_utf8_lossy(&before.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&before.stdout),
        String::from_utf8_lossy(&after.stdout),
        "both orders must address the same vault and print the same inventory"
    );

    let _ = std::fs::remove_dir_all(&root);
}

struct GrantCliVault {
    root: credentials_core::test_support::TestTempDir,
    data_dir: PathBuf,
    key_path: PathBuf,
}

impl GrantCliVault {
    fn new(tag: &str) -> Self {
        let root = tmp_root(tag);
        let data_dir = root.join("vault");
        let key_path = root.join("master.key");
        std::fs::create_dir_all(&data_dir).expect("vault directory");
        Self {
            root,
            data_dir,
            key_path,
        }
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        let out = cli()
            .args(args)
            .arg("--data-dir")
            .arg(&self.data_dir)
            .arg("--key-path")
            .arg(&self.key_path)
            .output()
            .expect("run ck-auth");
        // No test here expects ck-auth to die by a signal. Under host load a killed
        // child otherwise surfaces as a caller's bare `!success()` with empty stderr,
        // which reads like a CLI refusal; naming the signal here tells the two apart.
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(signal) = out.status.signal() {
                panic!("ck-auth {args:?} was killed by signal {signal}, not refused");
            }
        }
        out
    }

    /// Gives the vault its key. Its store has every schema step done, so the test's next
    /// command doesn't run them.
    fn bootstrap(&self) {
        self.bootstrap_without_schema();
        credentials_core::test_support::write_ready_store(&self.data_dir);
    }

    /// What `ck auth bootstrap` alone leaves.
    fn bootstrap_without_schema(&self) {
        let out = self.run(&["bootstrap"]);
        assert!(
            out.status.success(),
            "bootstrap failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for GrantCliVault {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn keyless_list_warns_about_sync_duplicates_only_after_sync_activity() {
    let vault = GrantCliVault::new("keyless-sync-advisory");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    store
        .create(
            "apikey:local-only",
            &credentials_core::VaultRecord::new_static(
                credentials_core::CredentialKind::ApiKey,
                "local-only fixture",
                b"fixture".to_vec(),
                None,
            ),
        )
        .unwrap();
    drop(store);

    let check_keyless_lists = |expected| {
        let saved = vault.root.join("saved.key");
        std::fs::rename(&vault.key_path, &saved).unwrap();
        for args in [&["list"][..], &["secret", "list"][..]] {
            let output = vault.run(args);
            assert!(output.status.success(), "{args:?}: {output:?}");
            let text = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                text.lines()
                    .any(|line| line == "Sync duplicates can't be shown without the master key."),
                expected,
                "{args:?}: {text}"
            );
        }
        std::fs::rename(saved, &vault.key_path).unwrap();
    };

    check_keyless_lists(false);
    sync_conflict_fixture::apply_copy(&open_leased_store(&vault.data_dir, &vault.key_path), 0);
    check_keyless_lists(true);
}

#[test]
fn sync_cli_reports_metadata_and_refuses_a_missing_pick() {
    let vault = GrantCliVault::new("sync-cli-status");
    vault.bootstrap();
    let pick = vault.run(&[
        "sync",
        "resolve",
        "--id",
        "credential:opaque:example",
        "--keep",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ]);
    assert_eq!(pick.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&pick.stderr).contains("not_found/permanent"));
    let out = vault.run(&["sync", "status", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["health"], "ok");
    assert_eq!(report["owned_items"], 0);
    assert_eq!(report["peers"], serde_json::json!([]));
    let plain = vault.run(&["sync", "status"]);
    assert!(plain.status.success());
    assert!(String::from_utf8_lossy(&plain.stdout).starts_with("sync: ok\n"));
}

#[test]
fn sync_cli_shows_a_missing_key_as_a_condition_not_a_refusal() {
    use credentials_core::store::SyncTransportCondition;

    let vault = GrantCliVault::new("sync-cli-missing-key");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    store
        .record_sync_transport_condition(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "pair",
            SyncTransportCondition::KeyMissing,
            || true,
        )
        .unwrap();
    drop(store);

    let json = vault.run(&["sync", "status", "--json"]);
    assert!(json.status.success());
    let report: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["health"], "ok");
    assert_eq!(
        report["peers"][0]["conditions"],
        serde_json::json!(["key_missing"])
    );
    assert_eq!(report["peers"][0]["refusal_counts"], serde_json::json!({}));

    let plain = vault.run(&["sync", "status"]);
    assert!(plain.status.success());
    let text = String::from_utf8(plain.stdout).unwrap();
    assert!(text.starts_with("sync: ok\n"));
    assert!(text.lines().any(|line| line == "  conditions: key_missing"));
    assert!(!text.contains("key_missing:"));
}

#[test]
fn usable_reports_an_unsupported_refresh_adapter_separately() {
    let vault = GrantCliVault::new("usable-unsupported-adapter");
    vault.bootstrap();
    let raw = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    })
    .unwrap();
    EncryptedStore::migrate(&raw).unwrap();
    let key = credentials_core::resolver::resolve(
        &credentials_core::resolver::ResolverConfig {
            data_dir: vault.data_dir.clone(),
            source: credentials_core::resolver::KeySource::OperatorPath {
                path: vault.key_path.clone(),
            },
        },
        None,
    )
    .unwrap();
    let store = EncryptedStore::open(raw, key).unwrap();
    for (id, adapter) in [
        ("oauth:unknown", "unknown-fixture"),
        ("oauth:known", "anthropic"),
        ("oauth:digitalocean", "digitalocean"),
        ("oauth:devin", "devin"),
    ] {
        let record = credentials_core::record::VaultRecord::new_oauth(
            "test",
            adapter,
            credentials_core::oauth::OAuthCredential {
                access_token: "expired".to_owned().into(),
                refresh_token: "sample".to_owned().into(),
                expires_at_ms: Some(0),
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            b"test-material".to_vec(),
        );
        store.create(id, &record).unwrap();
    }
    drop(store);
    let result = vault.run(&["usable"]);
    assert!(result.status.success());
    let stdout = String::from_utf8(result.stdout).unwrap();
    let unknown = stdout
        .lines()
        .find(|line| line.contains("oauth:unknown"))
        .unwrap();
    assert!(unknown.contains("unsupported refresh configuration"));
    assert!(!unknown.contains("refreshes on next get"));
    assert!(stdout
        .lines()
        .any(|line| line.contains("oauth:known") && line.contains("refreshes on next get")));
    // These two providers never renew a login: its end is no fault of the configuration.
    for (id, provider) in [
        ("oauth:digitalocean", "digitalocean"),
        ("oauth:devin", "devin"),
    ] {
        let line = stdout.lines().find(|line| line.contains(id)).unwrap();
        assert!(
            line.ends_with(&format!(
                "ended on 1970-01-01. Sign in again: \
                 ck auth login --provider {provider} --id {id} --replace"
            )),
            "{line}"
        );
    }
    let summary = stdout
        .lines()
        .find(|line| line.contains("serviceable: "))
        .unwrap();
    assert!(summary.contains("serviceable: 1 "), "{summary}");
    assert!(summary.contains("stranded: 0 "), "{summary}");
    assert!(
        summary.ends_with("unsupported refresh configuration: 1   sign in again: 2"),
        "{summary}"
    );
}

/// The same command shortly before the end of such a login, beside a one-year Claude token
/// and a login that is about to be renewed, which keep their words.
#[test]
fn usable_says_when_a_login_that_cannot_be_renewed_ends() {
    let vault = GrantCliVault::new("usable-login-ends");
    vault.bootstrap();
    let end = chrono::Utc::now().timestamp_millis() + 3_600_000;
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    for (id, adapter, refresh_token) in [
        ("oauth:anthropic:renewed", "anthropic", "sample"),
        ("oauth:anthropic:year", "anthropic", ""),
        ("oauth:devin", "devin", "access"),
        ("oauth:digitalocean", "digitalocean", ""),
    ] {
        let record = credentials_core::record::VaultRecord::new_oauth(
            "test",
            adapter,
            credentials_core::oauth::OAuthCredential {
                access_token: "access".to_owned().into(),
                refresh_token: refresh_token.to_owned().into(),
                expires_at_ms: Some(end),
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            b"access".to_vec(),
        );
        store.create(id, &record).unwrap();
    }
    store
        .set_providers_audited(
            "oauth:anthropic:year",
            credentials_core::store::SetProvidersMode::Set,
            &["anthropic".into()],
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::SetProviders,
            ),
        )
        .unwrap();
    drop(store);
    let date = credentials_core::health::token_end_date_utc(end);

    let result = vault.run(&["usable"]);
    assert!(result.status.success());
    let usable = String::from_utf8(result.stdout).unwrap();
    let line = |text: &str, id: &str| {
        text.lines()
            .find(|line| line.contains(id))
            .unwrap()
            .to_owned()
    };
    for provider in ["devin", "digitalocean"] {
        let line = line(&usable, &format!("oauth:{provider}"));
        assert!(
            line.ends_with(&format!(
                "works until {date} and can't be renewed. Then sign in again: \
                 ck auth login --provider {provider} --id oauth:{provider} --replace"
            )),
            "{line}"
        );
    }
    for id in ["oauth:anthropic:renewed", "oauth:anthropic:year"] {
        let line = line(&usable, id);
        assert!(line.contains("access good for "), "{line}");
    }
    assert!(usable.contains("serviceable: 4 "), "{usable}");
    assert!(!usable.contains("sign in again: 0"), "{usable}");

    let result = vault.run(&["status"]);
    assert!(result.status.success());
    let status = String::from_utf8(result.stdout).unwrap();
    for id in ["oauth:anthropic:year", "oauth:devin", "oauth:digitalocean"] {
        let line = line(&status, id);
        assert!(line.ends_with(&format!("  token ends {date}")), "{line}");
    }
    assert!(!line(&status, "oauth:anthropic:renewed").contains("token ends"));
}

#[test]
fn rotation_labels_preexisting_corruption_separately() {
    let vault = GrantCliVault::new("rotation-corruption-label");
    vault.bootstrap();
    for id in ["apikey:previous", "apikey:new"] {
        assert!(vault
            .run(&[
                "put",
                "--id",
                id,
                "--payload-file",
                &payload_file("fixture")
            ])
            .status
            .success());
    }
    {
        let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
        conn.execute_batch(
            "UPDATE credentials SET envelope = X'00' WHERE credential_id IN ('apikey:previous', 'apikey:new');
             UPDATE credentials SET state = 'corrupt' WHERE credential_id = 'apikey:previous';"
        ).unwrap();
    }
    let result = vault.run(&["rotate-master-key"]);
    assert!(result.status.success());
    let stderr = String::from_utf8(result.stderr).unwrap();
    let new = stderr
        .lines()
        .find(|line| line.contains("quarantined as corrupt"))
        .unwrap();
    assert!(new.contains("apikey:new"));
    assert!(!new.contains("apikey:previous"));
    assert!(stderr
        .lines()
        .any(|line| line.contains("already corrupt") && line.contains("apikey:previous")));
}

#[test]
fn cli_review_minted_bearer_is_stdout_only() {
    let vault = GrantCliVault::new("mint-streams");
    vault.bootstrap();
    assert!(vault
        .run(&[
            "put",
            "--id",
            "apikey:streams",
            "--payload-file",
            &payload_file("fixture")
        ])
        .status
        .success());
    let minted = vault.run(&["mint-handle", "--id", "apikey:streams"]);
    assert!(minted.status.success());
    let stdout = String::from_utf8(minted.stdout).unwrap();
    let raw = stdout.trim();
    assert!(raw.starts_with("ckh_"));
    assert_eq!(stdout, format!("{raw}\n"));
    assert!(!String::from_utf8_lossy(&minted.stderr).contains(raw));
}

#[test]
fn recognized_flags_are_not_swallowed_and_help_remains_a_payload_filename() {
    let vault = GrantCliVault::new("flag-boundaries");
    vault.bootstrap();
    std::fs::write(vault.root.join("--help"), b"fixture-payload").unwrap();
    let run = |args: &[&str]| cli().current_dir(&vault.root).args(args).output().unwrap();
    for (args, flag) in [
        (
            vec!["remove", "--data-dir", "--subc", "--id", "apikey:fixture"],
            "--data-dir",
        ),
        (vec!["--data-dir", "--subc", "bootstrap"], "--data-dir"),
        (
            vec!["login", "--provider", "openai", "--id", "--replace"],
            "--id",
        ),
    ] {
        let out = run(&args);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains(&format!("{flag} requires a value")));
    }
    let status = cli()
        .current_dir(&vault.root)
        .args([
            "put",
            "--id",
            "apikey:fixture",
            "--payload-file",
            "--help",
            "--data-dir",
        ])
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .output()
        .unwrap();
    assert!(status.status.success());
    assert!(String::from_utf8_lossy(&status.stdout).contains("created apikey:fixture"));
}

#[cfg(unix)]
#[test]
fn non_utf8_payload_path_is_a_usage_refusal_not_a_panic() {
    use std::os::unix::ffi::OsStrExt;
    let out = cli()
        .args(["put", "--id", "apikey:fixture", "--payload-file"])
        .arg(std::ffi::OsStr::from_bytes(b"input-\xff"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("arguments must be valid UTF-8"));
    assert!(!error.contains("panicked"));
}

#[test]
fn snowflake_logout_without_matching_credentials_reports_no_change() {
    let vault = GrantCliVault::new("logout-no-snowflake");
    vault.bootstrap();
    let out = vault.run(&["logout", "--provider", "snowflake"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("nothing changed"));
}

#[test]
fn invalid_snowflake_id_is_a_usage_error_before_login() {
    let vault = GrantCliVault::new("invalid-snowflake-id");
    vault.bootstrap();
    let out = vault.run(&[
        "login",
        "--provider",
        "snowflake",
        "--id",
        "oauth:snowflake:org/work",
        "--no-browser",
    ]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing ran, nothing changed."));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Use this URL"));
}

#[test]
fn cli_review_payload_filename_is_not_a_replacement_flag() {
    let vault = GrantCliVault::new("flag-filename");
    vault.bootstrap();
    assert!(vault
        .run(&[
            "put",
            "--id",
            "apikey:filename",
            "--payload-file",
            &payload_file("original")
        ])
        .status
        .success());
    std::fs::write(vault.root.join("--replace"), b"replacement").unwrap();
    let run = |replace: bool| {
        let mut command = cli();
        command
            .current_dir(&vault.root)
            .args([
                "put",
                "--id",
                "apikey:filename",
                "--payload-file",
                "--replace",
            ])
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path);
        if replace {
            command.arg("--replace");
        }
        command.output().unwrap()
    };
    let before = vault.run(&["list", "--json"]).stdout;
    let refused = run(false);
    assert_eq!(
        refused.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
    assert_eq!(vault.run(&["list", "--json"]).stdout, before);
    let replaced = run(true);
    assert!(
        replaced.status.success(),
        "{}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    assert!(String::from_utf8_lossy(&replaced.stdout)
        .contains("replaced apikey:filename (unconditional)"));
    assert_ne!(vault.run(&["list", "--json"]).stdout, before);
}

#[test]
fn cli_review_trailing_value_flags_refuse_before_put() {
    for flag in [
        "--expires-ms",
        "--kind",
        "--expected-hash",
        "--client-id",
        "--provider-id",
    ] {
        let vault = GrantCliVault::new("missing-value");
        vault.bootstrap();
        let before = vault.run(&["list", "--json"]).stdout;
        let out = vault.run(&[
            "put",
            "--id",
            "apikey:missing",
            "--payload-file",
            &payload_file("fixture"),
            flag,
        ]);
        assert_eq!(out.status.code(), Some(1), "{flag}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!("{flag} requires a value")),
            "{flag}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(vault.run(&["list", "--json"]).stdout, before, "{flag}");
    }
}

fn cli_review_help(verb: &str) -> String {
    let out = cli().args(["help", verb]).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn cli_review_bootstrap_runbook_describes_idempotent_success() {
    let text = include_str!("../../../docs/operator-runbook.md");
    assert!(!text.contains("a second bootstrap is refused"));
    assert!(text.contains("already provisioned") && text.contains("exit 0"));
}

#[test]
fn cli_review_grants_help_describes_lease_free_fallback() {
    let text = cli_review_help("grants");
    assert!(
        text.contains("lease-free") && text.contains("local metadata"),
        "{text}"
    );
    assert!(!text.contains("offline lease path"));
}

#[test]
fn cli_review_transfer_help_describes_offline_recovery() {
    let text = cli_review_help("transfer");
    assert!(
        text.contains("init --replace can recover offline"),
        "{text}"
    );
    assert!(text.contains("existing key must be off active"), "{text}");
    assert!(text.contains("init --self"), "{text}");
}

#[test]
fn cli_review_revoke_help_names_enrolled_principals_and_selectors() {
    let text = cli_review_help("revoke-grant");
    assert!(text.contains("<id|reserved:id|enrolled:name>"), "{text}");
    let out = cli().arg("help").output().unwrap();
    let top = String::from_utf8(out.stdout).unwrap();
    let row = top
        .lines()
        .find(|line| line.trim_start().starts_with("revoke-grant "))
        .unwrap();
    assert!(row.contains("exact/category/audience"), "{row}");
    assert!(!row.contains("prefix"), "{row}");
}

#[test]
fn cli_review_put_help_distinguishes_shell_whitespace() {
    let text = cli_review_help("put");
    assert!(!text.contains("same bytes as $(cat file)"));
    assert!(text.contains("Unlike shell command substitution"), "{text}");
    assert!(text.contains("spaces and tabs"), "{text}");
}

#[test]
fn cli_review_version_is_documented_as_standalone() {
    for flag in ["--version", "-V"] {
        let output = cli().arg(flag).output().unwrap();
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).starts_with("ck-auth "));
        let output = cli().args(["status", flag]).output().unwrap();
        assert_eq!(output.status.code(), Some(1));
    }
    let out = cli().arg("help").output().unwrap();
    let top = String::from_utf8(out.stdout).unwrap();
    let globals = top
        .split_once("GLOBAL FLAGS\n")
        .unwrap()
        .1
        .split("\n\n")
        .next()
        .unwrap();
    assert!(!globals.contains("--version"), "{globals}");
    assert!(top.contains("ck auth --version (or -V)"), "{top}");
}

fn grant_row_fields<'a>(stdout: &'a str, credential_prefix: &str) -> Vec<&'a str> {
    stdout
        .lines()
        .find(|line| line.contains(credential_prefix))
        .unwrap_or_else(|| panic!("grant row for {credential_prefix} missing from:\n{stdout}"))
        .split_whitespace()
        .collect()
}

#[test]
fn snowflake_provider_logout_retires_every_account() {
    let rig = GrantCliVault::new("snowflake-logout");
    rig.bootstrap();
    let payload = rig.root.join("payload");
    std::fs::write(&payload, b"fixture-key").unwrap();
    for id in [
        "oauth:snowflake:org-a",
        "oauth:snowflake:org-b",
        "apikey:deepseek",
    ] {
        let out = rig.run(&[
            "put",
            "--id",
            id,
            "--kind",
            "api_key",
            "--payload-file",
            payload.to_str().unwrap(),
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let out = rig.run(&["logout", "--provider", "snowflake"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status = rig.run(&["status"]);
    let text = String::from_utf8_lossy(&status.stdout);
    for id in ["oauth:snowflake:org-a", "oauth:snowflake:org-b"] {
        assert!(
            text.lines()
                .any(|line| line.contains(id) && line.contains("retired")),
            "{text}"
        );
    }
    assert!(
        text.lines()
            .any(|line| line.contains("apikey:deepseek") && line.contains("active")),
        "{text}"
    );
}

#[test]
fn kem_replace_reports_replacement_not_creation() {
    let rig = GrantCliVault::new("kem-replace-message");
    rig.bootstrap();
    assert!(rig
        .run(&["mint-kem-key", "--id", "kem:operator"])
        .status
        .success());
    let out = rig.run(&["mint-kem-key", "--id", "kem:operator", "--replace"]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("replaced kem:operator"));
}

/// Setup makes a computer's first alert key with this command, so its root has to come from
/// here too, and with it a new one at every `--replace`.
#[test]
fn mint_kem_key_makes_a_push_root_for_an_alert_key_only_and_never_prints_it() {
    let rig = GrantCliVault::new("kem-push-root");
    write_operator_master_key(&rig.key_path, &"11".repeat(32));
    rig.bootstrap();
    let mint = |args: &[&str]| {
        let out = rig.run(&[&["mint-kem-key", "--id"], args].concat());
        assert!(out.status.success(), "{out:?}");
        format!("{out:?}")
    };
    let phone = [7; 16];
    let first = mint(&["kem:mac-push:1"]);
    mint(&["kem:operator"]);
    let read = || {
        let store = open_operator_sign_cli_store(&rig);
        assert!(store.get("kem:operator").unwrap().push_root.is_none());
        let keys = store.push_sender_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert!(keys[0].has_secret());
        (
            store.get("kem:mac-push:1").unwrap(),
            store.push_phone_secrets(&phone).unwrap(),
        )
    };
    let (record, secrets) = read();
    let root = record.push_root.as_ref().unwrap().expose().clone();
    let hex: String = root.iter().map(|byte| format!("{byte:02x}")).collect();
    let replaced = mint(&["kem:mac-push:1", "--replace"]);
    for text in [&first, &replaced, &format!("{:?}", rig.run(&["list"]))] {
        assert!(
            !text.contains(&hex) && !text.contains("push_root"),
            "{text}"
        );
    }
    let (after, new_secrets) = read();
    assert_ne!(after.payload, record.payload);
    assert_ne!(
        after.push_root, record.push_root,
        "a new key has its own root"
    );
    assert_ne!(new_secrets[0].psk, secrets[0].psk);
}

// BOTH ARMS, because the fix and the defect it replaced are each correct for one of them.
// The restatement exists so a refusal buried under a verb's help page still reads as a
// refusal in a tailed transcript. It was firing unconditionally, so a one-line refusal
// printed the same sentence twice with a blank line between. Assert the buried form KEEPS
// its restatement and the short form does not grow one -- with only the second arm,
// restoring the unconditional version passes.
#[test]
fn a_one_line_refusal_says_it_once_and_a_buried_one_is_restated() {
    let short = cli()
        .args(["mint-handle"])
        .output()
        .expect("run mint-handle");
    assert!(
        !short.status.success(),
        "mint-handle with no --id must refuse"
    );
    let short_err = String::from_utf8_lossy(&short.stderr);
    assert_eq!(
        short_err.matches("--id is required").count(),
        1,
        "a one-line refusal must say it once; twice reads as two failures:\n{short_err}"
    );
    assert!(
        !short_err.contains("nothing ran, nothing changed"),
        "nothing buried this refusal, so the restatement is pure echo:\n{short_err}"
    );

    // The arm the restatement was written for: a usage error that prints the verb's whole
    // help page, so the first line is scrolled away by the time the reader reaches the end.
    let buried = cli()
        .args(["list", "--nonsense"])
        .output()
        .expect("run list with a bad flag");
    assert!(!buried.status.success(), "an unknown flag must refuse");
    let buried_err = String::from_utf8_lossy(&buried.stderr);
    assert!(
        buried_err.lines().count() > 3,
        "precondition: this arm only means something if a help page follows:\n{buried_err}"
    );
    assert!(
        buried_err.contains("nothing ran, nothing changed"),
        "a refusal buried under a help page must be restated at the end:\n{buried_err}"
    );
}

// THE DEFECT THIS DEFENDS was a fixed `{:<24}` prefix column against a real 26-character
// prefix: that one row's last two columns shifted right while every other row stayed put.
// A table with one offset row reads as a fault in the VALUE rather than in the layout --
// it cost a false "this prefix is truncated" alarm before the store settled it.
//
// Asserted as EQUAL COLUMN STARTS rather than equal line lengths: the trailing column is
// deliberately unpadded, so line length legitimately varies with its content.
#[test]
fn grants_columns_hold_their_positions_when_a_prefix_is_wider_than_the_others() {
    let home = tmp_root("grants_wide_prefix");
    let data_dir = home.join("vault");
    let key = home.join("master.key");
    std::fs::create_dir_all(&data_dir).expect("data dir");

    let run = |args: &[&str]| -> (bool, String, String) {
        let out = cli()
            .args([
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--key-path",
                key.to_str().unwrap(),
            ])
            .args(args)
            .output()
            .expect("cli runs");
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    let (ok, _, err) = run(&["bootstrap"]);
    assert!(ok, "bootstrap failed: {err}");

    // One short prefix and one deliberately wider than the fixed width this replaced.
    for (principal, prefix) in [
        ("short-p", "apikey:x"),
        ("long-p", "apikey:artificial-analysis"),
    ] {
        let (ok, _, err) = run(&[
            "grant",
            "--principal",
            principal,
            "--selector-kind",
            "exact",
            "--selector",
            prefix,
            "--operation",
            "read",
        ]);
        assert!(ok, "grant for {principal} failed: {err}");
    }

    let (ok, stdout, err) = run(&["grants"]);
    assert!(ok, "grants failed: {err}");
    let rows: Vec<&str> = stdout.lines().filter(|l| l.contains("apikey:")).collect();
    assert_eq!(rows.len(), 2, "expected both grants to render:\n{stdout}");

    // The operation column starts at the same offset in both rows, or the wide prefix
    // pushed it. Measured on the rendered line, which is what a reader sees.
    let op_at: Vec<usize> = rows
        .iter()
        .map(|r| r.rfind("read").expect("every row carries its operation"))
        .collect();
    assert_eq!(
        op_at[0], op_at[1],
        "a wider prefix shifted the columns after it:\n{stdout}"
    );

    let header = stdout.lines().next().unwrap_or("");
    assert!(
        header.contains("SELECTOR KIND") && header.contains("SELECTOR") && header.contains("OP"),
        "the table needs a header; two short lowercase columns are otherwise unlabelled:\n{stdout}"
    );
}

// `invalidate` MUST NOT CLAIM IT STOPPED A CREDENTIAL IT DID NOT TOUCH.
//
// The admin op has always sent `state_changed`, with a comment at the site saying it rides
// the wire so the CLI can tell an operator whether the call did anything. The CLI read only
// `handles_revoked` -- which cannot stand in, because a credential with no handles reports
// zero whether it was live or already dead. So `invalidate --id apikey:does-not-exist`
// printed "invalidated apikey:does-not-exist".
//
// Same false-assurance shape as revoke-handle, and the sibling verb `logout` already
// reported it correctly. The data was provided for exactly this purpose and never consumed.
#[test]
fn invalidate_does_not_claim_success_when_nothing_changed() {
    let root = tmp_root("invalidate-noop");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let base = |c: &mut std::process::Command| {
        c.args(["--data-dir", data_dir.to_str().unwrap()])
            .args(["--key-path", key_path.to_str().unwrap()]);
    };

    let mut boot = cli();
    base(&mut boot);
    assert!(
        boot.arg("bootstrap")
            .output()
            .expect("bootstrap")
            .status
            .success(),
        "bootstrap failed"
    );

    // A credential that never existed: the verb succeeds (invalidation is idempotent by
    // design) but must SAY that nothing changed.
    let mut ghost = cli();
    base(&mut ghost);
    let out = ghost
        .arg("invalidate")
        .args(["--id", "apikey:does-not-exist"])
        .output()
        .expect("invalidate ghost");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.contains("nothing changed"),
        "invalidate claimed success on a credential that does not exist:\n{said}"
    );
    assert!(
        !said.contains("invalidated apikey:does-not-exist;"),
        "invalidate printed its success line for a no-op:\n{said}"
    );
}

// A KIND-PREFIXED `--principal` IS REFUSED, BECAUSE THE GRANT IT WOULD CREATE IS DEAD.
//
// The daemon looks a grant up by ("reserved", module_id) with the BARE id from the route
// bind. A grant stored as `reserved:broca` can never match a bind whose module_id is
// `broca`, so every scoped read from that consumer is refused -- as the anti-enumeration
// `not_found`, which is indistinguishable from the credential not existing. Meanwhile
// `ck auth grants` shows a row that looks entirely correct.
//
// Found by exercising the mutating verbs on a scratch vault: the confirmation line read
// `granted reserved:reserved:probe-consumer`, and the doubling was the only tell.
//
// Both verbs are checked. revoke-grant takes the same flag and would otherwise accept a
// spelling that can never match the row it means to remove -- reporting success while
// leaving the grant in place, which is the worse direction for a revocation.
#[test]
fn grant_verbs_accept_the_canonical_reserved_spelling_and_refuse_other_kinds() {
    let root = tmp_root("grant-principal");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    std::fs::create_dir_all(&data_dir).expect("data dir");

    let boot = cli()
        .args(["--data-dir", data_dir.to_str().unwrap()])
        .args(["--key-path", key_path.to_str().unwrap()])
        .arg("bootstrap")
        .output()
        .expect("bootstrap");
    assert!(boot.status.success(), "bootstrap failed");

    for verb in ["grant", "revoke-grant"] {
        let accepted = cli()
            .args(["--data-dir", data_dir.to_str().unwrap()])
            .args(["--key-path", key_path.to_str().unwrap()])
            .arg(verb)
            .args(["--principal", "reserved:probe"])
            .args(["--selector-kind", "exact", "--selector", "apikey:"])
            .args(["--operation", "read"])
            .output()
            .expect("run canonical verb");
        assert!(accepted.status.success(), "{verb} rejected reserved:<id>");

        for principal in ["direct:probe", "reserved:bad|principal"] {
            let refused = cli()
                .args(["--data-dir", data_dir.to_str().unwrap()])
                .args(["--key-path", key_path.to_str().unwrap()])
                .arg(verb)
                .args(["--principal", principal])
                .args(["--selector-kind", "exact", "--selector", "apikey:"])
                .args(["--operation", "read"])
                .output()
                .expect("run refused verb");
            assert!(!refused.status.success(), "{verb} accepted {principal}");
        }
    }
}

/// Flags the parser KNOWS but deliberately does not advertise, because knowing them is
/// how the operator gets a useful refusal instead of a generic one.
///
/// `--prefix` is the only member. It is refused with a message naming its replacement
/// and explaining why a former prefix is a category rather than an exact selector; that
/// message is only reachable if the flag is in the accept-list, since an unknown
/// argument dies earlier with text that says nothing about the migration.
///
/// This list must stay SHORT and each entry must be genuinely refused. A flag parked
/// here that still WORKS is an undocumented working flag, which is the exact defect the
/// caller of this function exists to catch.
const KNOWN_BUT_UNADVERTISED: &[(&str, &str)] =
    &[("grant", "--prefix"), ("revoke-grant", "--prefix")];

/// A VERB WITH POSITIONAL SUBCOMMANDS IS ACTUALLY INVOCABLE.
///
/// `reject_unknown_args` runs BEFORE dispatch and refuses any argument that is not a
/// declared flag, so a verb whose first argument is a bare subcommand is unusable unless
/// that subcommand is named in its exemption. `enroll` shipped exactly that way and the
/// entire suite stayed green: every help and flag test drives FLAGS, and nothing invoked
/// `ck auth enroll list`. It failed on the live daemon at the first probe of a migration
/// window.
///
/// Asserts the argument check ACCEPTS the subcommand — not that the command succeeds,
/// which needs a vault. A refusal naming the subcommand as unexpected is the defect.
#[test]
fn verbs_with_positional_subcommands_accept_them_before_dispatch() {
    for (verb, subs) in [(
        "enroll",
        &["list", "approve", "deny", "revoke", "reissue"][..],
    )] {
        for sub in subs {
            let output = cli().args([verb, sub]).output().expect("run");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !stderr.contains(&format!("unexpected argument '{sub}'")),
                "{verb} {sub}: the argument check ate the subcommand, so the verb cannot \
                 be invoked at all: {stderr}"
            );
        }
    }
}

/// EVERY DISPATCHABLE VERB IS IN THE TOP-LEVEL VERB TABLE.
///
/// This exists because `enroll` shipped dispatchable and undiscoverable, and the whole
/// existing battery of help checks stayed green: they iterate HAND-KEPT verb lists, so a
/// new verb joins no check by being written. It was reachable by anyone who already knew
/// the word, which is the population that does not need a table.
///
/// The verb list here is derived from the DISPATCHER, not typed, so the next verb cannot
/// repeat it. The extractor's own floor guards the derivation: a broken scan yields few
/// verbs and fails rather than passing on an empty set.
#[test]
fn every_dispatchable_verb_appears_in_the_top_level_verb_table() {
    let src = include_str!("../../claustrum-cli/src/lib.rs");
    // Anchored on the dispatcher, whose arms ARE the dispatchable set. Reading the
    // source rather than a list is the point: a hand-kept list is what let `enroll` ship
    // undiscoverable while every help check stayed green.
    let start = src
        .find("match command.as_str() {")
        .expect("the dispatcher match must be findable");
    let body = &src[start..];
    let end = body
        .find("\n    }")
        .expect("dispatcher match must terminate");
    let mut verbs: Vec<String> = Vec::new();
    for line in body[..end].lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix('"') else {
            continue;
        };
        let Some((verb, tail)) = rest.split_once('"') else {
            continue;
        };
        if tail.trim_start().starts_with("=>")
            && !verb.is_empty()
            && !verbs.contains(&verb.to_string())
        {
            verbs.push(verb.to_string());
        }
    }
    assert!(
        verbs.len() >= 20,
        "extractor found only {} verbs; a broken scan would pass this vacuously",
        verbs.len()
    );
    // Offline recovery dispatches before normal global resolution can inspect the key source.
    let before_dispatch = src[..start]
        .split_once("fn run_args(")
        .expect("run_args must contain the dispatcher")
        .1;
    let offline_verbs: Vec<_> = before_dispatch
        .lines()
        .filter_map(|line| line.trim().strip_prefix("if command == \""))
        .filter_map(|rest| rest.split_once('"').map(|(verb, _)| verb))
        .filter(|verb| *verb != "help")
        .collect();
    assert!(
        offline_verbs.contains(&"recovery-key"),
        "missing pre-custody dispatch scan"
    );
    verbs.extend(offline_verbs.into_iter().map(str::to_string));

    let rendered = cli().arg("help").output().expect("top-level help");
    let table = String::from_utf8_lossy(&rendered.stdout).to_string();
    let missing: Vec<&String> = verbs
        .iter()
        .filter(|verb| {
            !table
                .lines()
                .any(|line| line.trim_start().starts_with(&format!("{verb} ")))
        })
        .collect();
    assert!(
        missing.is_empty(),
        "dispatchable but absent from the verb table, so only someone who already knows \
         the word can find them: {missing:?}"
    );
}

fn accepted_help_flags(verb: &str) -> Vec<String> {
    if let Some((source, subcommand)) = verb
        .strip_prefix("recovery-key ")
        .map(|subcommand| {
            (
                include_str!("../../claustrum-cli/src/cli_support/recovery_cli.rs"),
                subcommand,
            )
        })
        .or_else(|| {
            verb.strip_prefix("sync ").map(|subcommand| {
                (
                    include_str!("../../claustrum-cli/src/cli_support/sync_cli.rs"),
                    subcommand,
                )
            })
        })
    {
        let table = source.split_once("fn flag_spec(").unwrap().1;
        let arm = table
            .split_once(&format!("\"{subcommand}\" => ("))
            .expect("the flag table contains the help subcommand")
            .1
            .split_once("),")
            .expect("the flag spec closes its tuple")
            .0;
        return arm
            .split('"')
            .filter(|token| token.starts_with("--"))
            .map(str::to_string)
            .collect();
    }
    if verb == "ssh-key" {
        return include_str!("../../claustrum-cli/src/lib.rs")
            .split_once("fn parse_ssh_key_op(")
            .unwrap()
            .1
            .split_once("fn parse_ssh_key_target(")
            .unwrap()
            .0
            .split('"')
            .filter(|token| token.starts_with("--"))
            .map(str::to_string)
            .collect();
    }
    // `secret` keeps its per-verb flag tables beside the parser that reads them, keyed by
    // the sub-verb name rather than by the whole two-word verb, so they are read there:
    // `put_flags` and `REVOKE_FLAGS` are exactly the set its page must document.
    if verb == "secret" {
        let src = include_str!("../../claustrum-cli/src/cli_support/secret_cli.rs");
        // `put_flags` is a function whose body is the table; `REVOKE_FLAGS` is a constant
        // whose literal is closed by the `]` at the end of its own line. Reading each up
        // to its closing `]` therefore gives exactly the entries, with no prose and no
        // neighbouring code.
        let put_body = src
            .split_once("fn put_flags() -> &'static [&'static str] {")
            .expect("the put flag table")
            .1;
        let put_table = put_body
            .split_once("\n]")
            .or_else(|| put_body.split_once("]"))
            .map(|(table, _)| table)
            .unwrap_or(put_body);
        let revoke_body = src
            .split_once("const REVOKE_FLAGS: &[&str] = &[")
            .expect("the revoke flag table")
            .1;
        let revoke_table = revoke_body
            .split_once("]\n")
            .map(|(table, _)| table)
            .unwrap_or(revoke_body);
        let mut out: Vec<String> = Vec::new();
        for table in [put_table, revoke_table] {
            for token in table.split('"').map(str::trim) {
                if token.starts_with("--")
                    && token.len() > 2
                    && !token.contains(' ')
                    && !out.contains(&token.to_string())
                {
                    out.push(token.to_string());
                }
            }
        }
        return out;
    }
    let src = include_str!("../../claustrum-cli/src/lib.rs");
    let mut out: Vec<String> = Vec::new();
    for (idx, _) in src.match_indices("=> &[") {
        // The arm pattern is everything from the previous newline up to the fat arrow.
        let line_start = src[..idx].rfind('\n').map(|n| n + 1).unwrap_or(0);
        let pattern = &src[line_start..idx];
        if !pattern.contains(&format!("\"{verb}\"")) {
            continue;
        }
        let rest = &src[idx + "=> &[".len()..];
        let to = rest.find(']').expect("unterminated accept-list");
        for token in rest[..to].split('"') {
            if token.starts_with("--") && !out.contains(&token.to_string()) {
                out.push(token.to_string());
            }
        }
    }
    out.retain(|flag| !KNOWN_BUT_UNADVERTISED.contains(&(verb, flag.as_str())));
    out
}

/// `--prefix` is REFUSED with a message that names its replacement, and the refusal is
/// only reachable because the flag stays in the parser's accept-list.
///
/// Both halves matter and they pull against each other: drop it from the accept-list and
/// an operator typing the old flag gets a generic unknown-argument error that says
/// nothing about the migration; alias it to `exact` and the command SUCCEEDS while
/// granting nothing, because `apikey:` reached seventeen credentials as a prefix and
/// names none of them exactly. Refusing-but-known is the only arrangement where the
/// operator's belief and the stored row cannot diverge.
#[test]
fn the_retired_prefix_flag_refuses_with_a_message_that_routes_to_its_replacement() {
    let vault = GrantCliVault::new("retired-prefix-flag");
    vault.bootstrap();
    for verb in ["grant", "revoke-grant"] {
        let output = vault.run(&[
            verb,
            "--principal",
            "reserved:probe",
            "--prefix",
            "apikey:",
            "--operation",
            "read",
        ]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success(),
            "{verb} must refuse --prefix, not accept it"
        );
        assert!(
            stderr.contains("--prefix is gone"),
            "{verb}: the refusal must name the retired flag: {stderr}"
        );
        assert!(
            stderr.contains("--selector-kind category"),
            "{verb}: and must route a former family to a category, since aliasing it to \
             exact would grant nothing: {stderr}"
        );
    }
}

// EVERY FLAG THE PARSER ACCEPTS IS NAMED ON ITS HELP PAGE. This is the defence for the
// help-page reformat: a page can be rewritten for shape without silently dropping a flag,
// because a dropped flag is undiscoverable -- the parser still takes it, so nothing fails,
// and the operator simply never learns it exists.
//
// Drives the real binary rather than reading source strings, because the defect is in what
// RENDERS. The flag table is read from the parser's own accept-list, so this cannot drift
// the way a hand-kept list would.
#[test]
fn every_verb_names_on_its_help_page_each_flag_its_parser_accepts() {
    // Read the accept-lists from the CLI source rather than keeping a second copy here.
    //
    // TWO SHAPES AND TWO LISTS, both found by this test failing on its own first draft:
    //   "import" => &[...]                        value-taking flags
    //   "import" => &["--replace", ...]           boolean flags, a SEPARATE arm
    //   "grant" | "revoke-grant" => &[...]        one arm serving two verbs
    // A `find()` for a single `"verb" => &[` takes the first list and silently ignores the
    // second, which is how the first draft reported "8 of 8 named" while checking only the
    // value flags. Collect from EVERY arm whose pattern names the verb.
    let accepted = accepted_help_flags;

    assert!(
        accepted("login").iter().any(|flag| flag == "--no-browser"),
        "login's headless browser control must stay in the parser accept-list"
    );

    let verbs = [
        "import",
        "put",
        "mint-signing-key",
        "login",
        "grant",
        "set-identity",
        "set-category",
        "set-providers",
        "reclassify",
        "revoke-handle",
    ];
    let mut total = 0usize;

    for verb in verbs {
        let flags = accepted(verb);
        assert!(
            flags.len() >= 2,
            "extractor found {} flags for {verb}; a broken scan passes this vacuously",
            flags.len()
        );

        let help = cli().args(["help", verb]).output().expect("run help");
        assert!(help.status.success(), "help {verb} failed");
        let page = String::from_utf8_lossy(&help.stdout);

        let missing: Vec<&String> = flags
            .iter()
            .filter(|f| !page.contains(f.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "`ck auth help {verb}` never names {missing:?}. The parser accepts them, so a \
             dropped flag fails nothing and is simply undiscoverable:\n{page}"
        );
        total += flags.len();
    }

    // ANCHOR against the extractor narrowing. The first draft matched one arm per verb and
    // reached 24; both arms reach more. A future refactor that splits an arm must not
    // quietly reduce coverage.
    assert!(
        total >= 30,
        "only {total} flags checked across {} verbs; the extractor has narrowed",
        verbs.len()
    );

    // *** AND THE OTHER DIRECTION: NO USAGE BLOCK NAMES A FLAG THE PARSER REFUSES. ***
    //
    // The arm above catches a flag that EXISTS and is undocumented -- invisible, because
    // nothing fails and the operator simply never learns it. This one catches a flag that is
    // DOCUMENTED AND DOES NOT EXIST, which fails loudly in the worst possible place: the
    // operator reads the page, types what it says, and is refused by the tool that just told
    // them to.
    //
    // SCOPED TO THE USAGE BLOCK (everything before the first blank line), which is a real
    // boundary rather than a heuristic. Prose below it legitimately names OTHER verbs' flags:
    // `ck auth help logout` suggests `ck auth login --provider <p> --replace`, and --replace
    // is genuinely not a logout flag. Measured: that line is the ONLY false positive a
    // whole-page scan produces today, and scoping removes it without having to reason about
    // which verb a mention belongs to.
    //
    // Global flags are excluded -- every page may name them, and no per-verb list holds them.
    let global = [
        "--data-dir",
        "--subc",
        "--key-path",
        "--version",
        "--help",
        "--yes",
    ];
    let mut usage_blocks = 0usize;

    for verb in verbs {
        let flags = accepted(verb);
        let help = cli().args(["help", verb]).output().expect("run help");
        let page = String::from_utf8_lossy(&help.stdout);
        let usage = page.split("\n\n").next().unwrap_or("");
        usage_blocks += 1;

        let mut phantom: Vec<String> = Vec::new();
        for token in usage.split_whitespace() {
            let flag: String = token
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .to_string();
            if !flag.starts_with("--") || flag.len() < 4 {
                continue;
            }
            if flags.contains(&flag) || global.contains(&flag.as_str()) {
                continue;
            }
            if !phantom.contains(&flag) {
                phantom.push(flag);
            }
        }
        assert!(
            phantom.is_empty(),
            "`ck auth help {verb}` usage block names {phantom:?}, which the parser REFUSES. \
             An operator typing what the page says gets an unexpected-argument error:\n{usage}"
        );
    }

    assert_eq!(
        usage_blocks,
        verbs.len(),
        "the phantom-flag arm did not reach every verb"
    );
}

// THE RUNBOOK'S SAMPLE OUTPUT MUST MATCH WHAT THE BINARY PRINTS. A sample block in a
// document is a claim about behaviour, and it goes stale silently: I changed the `events`
// renderer and the runbook's example kept its old column layout with nothing failing. An
// operator reading a stale sample learns a column order that no longer exists.
//
#[test]
fn grants_help_describes_the_read_only_inventory() {
    let out = cli()
        .args(["help", "grants"])
        .output()
        .expect("run grants help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("ck auth grants"));
    assert!(stdout.contains("principal kind"));
    assert!(stdout.contains("creation time"));
    assert!(stdout.contains("no grants"));
}

#[test]
fn offline_grants_lists_a_newly_minted_grant_with_creation_time() {
    let vault = GrantCliVault::new("grants-created");
    vault.bootstrap();

    let created = vault.run(&[
        "grant",
        "--principal",
        "agent",
        "--selector-kind",
        "exact",
        "--selector",
        "operator:",
        "--operation",
        "read",
    ]);
    assert!(
        created.status.success(),
        "grant failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );

    let listed = vault.run(&["grants"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.status.success(), "grants failed: {stdout}");
    let fields = grant_row_fields(&stdout, "operator:");
    assert_eq!(
        &fields[..5],
        &["reserved", "agent", "exact", "operator:", "read"],
        "grant rows must expose each requested column: {stdout}"
    );
    // 8 = the five above + REACHES + the timestamp's two columns. The reach column was
    // added after a grant naming a category no credential carried rendered identically
    // to a working one; this count is what stops it being dropped by a tidy-up.
    assert_eq!(
        fields.len(),
        8,
        "expected five identity columns, REACHES, and a two-column timestamp: {stdout}"
    );
    // 0, and correctly: this fixture grants the selector `operator:`, and no credential
    // in the scratch vault is literally named that. It is prefix-SHAPED, which under
    // byte-equality `exact` reaches nothing — so the fixture is itself an instance of the
    // defect the column exists to expose, and asserting 1 here would have been me
    // expecting the old prefix semantics.
    assert_eq!(
        fields[5], "0",
        "a prefix-shaped exact selector matching no credential id reaches nothing: {stdout}"
    );
    assert!(
        fields[6].len() == 10 && fields[6].as_bytes()[4] == b'-' && fields[6].as_bytes()[7] == b'-',
        "creation date must use the CLI time-column format: {stdout}"
    );
    assert!(
        fields[7].len() == 8 && fields[7].as_bytes()[2] == b':' && fields[7].as_bytes()[5] == b':',
        "creation time must use the CLI time-column format: {stdout}"
    );
}

#[test]
fn grants_keep_read_and_sign_rows_separate_and_sort_by_prefix_then_operation() {
    let vault = GrantCliVault::new("grants-operations");
    vault.bootstrap();

    for (prefix, operation) in [("z:", "sign"), ("z:", "read"), ("a:", "sign")] {
        let created = vault.run(&[
            "grant",
            "--principal",
            "agent",
            "--selector-kind",
            "exact",
            "--selector",
            prefix,
            "--operation",
            operation,
        ]);
        assert!(
            created.status.success(),
            "grant {prefix} {operation} failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );
    }

    let listed = vault.run(&["grants"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.status.success(), "grants failed: {stdout}");
    let rows: Vec<Vec<&str>> = stdout
        .lines()
        .filter(|line| line.contains("reserved"))
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(rows.len(), 3, "every grant needs its own row: {stdout}");
    assert_eq!(&rows[0][..5], &["reserved", "agent", "exact", "a:", "sign"]);
    assert_eq!(&rows[1][..5], &["reserved", "agent", "exact", "z:", "read"]);
    assert_eq!(&rows[2][..5], &["reserved", "agent", "exact", "z:", "sign"]);
}

/// One principal holding every selector kind and operation must still list.
///
/// The CLI refuses a grant inventory that does not arrive in stable order, and it checks
/// that order on the TEXT of each field. A store that sorted by enum declaration order
/// instead (exact before category, open after sign) passed every single-kind test and
/// took `ck auth grants` and `ck auth status` down on the live vault, where one module
/// holds exact and category grants side by side. Multiple selector kinds and operations
/// on the same selector exercise the producer's order and the consumer's check together.
#[test]
fn grants_list_when_one_principal_holds_every_selector_kind_and_operation() {
    let vault = GrantCliVault::new("grants-mixed-kinds");
    vault.bootstrap();

    for (kind, selector, operation) in [
        ("exact", "z:", "read"),
        ("category", "llm-provider", "read"),
        ("exact", "a:", "open"),
        ("exact", "a:", "sign"),
        ("exact", "a:", "list"),
        ("category", "browser-session", "deposit"),
        ("audience", "cortexkit-runners", "account_token"),
        ("exact", "kem:push", "seal"),
        ("exact", "github_app:sample", "policy_token"),
    ] {
        let created = vault.run(&[
            "grant",
            "--principal",
            "agent",
            "--selector-kind",
            kind,
            "--selector",
            selector,
            "--operation",
            operation,
        ]);
        assert!(
            created.status.success(),
            "grant {kind} {selector} {operation} failed: {}",
            String::from_utf8_lossy(&created.stderr)
        );
    }

    let listed = vault.run(&["grants"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.status.success(),
        "grants refused a mixed inventory: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let rows = stdout
        .lines()
        .filter(|line| line.contains("reserved"))
        .count();
    assert_eq!(rows, 9, "every grant needs its own row: {stdout}");
}

#[test]
fn bus_seal_grants_use_the_same_allowlist_offline() {
    let vault = GrantCliVault::new("bus-seal-grants");
    vault.bootstrap();
    for (principal, operation, allowed) in [
        ("reserved:callosum", "read", true),
        ("reserved:ckbus", "open", true),
        ("reserved:engram", "open", true),
        ("reserved:callosum", "open", false),
        ("reserved:other", "open", false),
        ("reserved:engram", "seal", false),
        ("reserved:ckbus", "account_token", false),
        ("reserved:engram", "policy_token", false),
    ] {
        let output = vault.run(&[
            "grant",
            "--principal",
            principal,
            "--selector-kind",
            "exact",
            "--selector",
            "kem:bus-seal:1",
            "--operation",
            operation,
        ]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.success(),
            allowed,
            "{principal} {operation}: {stderr}"
        );
        if !allowed {
            assert!(stderr.contains("fleet_key_reserved"), "{stderr}");
        }
    }
}

/// Running the same `grant` twice is a no-op that succeeds, so setup scripts can re-run.
/// It used to exit 1 with "credential already exists", which named the wrong object and
/// forced callers to list grants to tell an existing grant from a real failure.
#[test]
fn repeating_an_identical_grant_succeeds_and_leaves_one_row() {
    let vault = GrantCliVault::new("grants-repeat");
    vault.bootstrap();
    let args = [
        "grant",
        "--principal",
        "scratchmod",
        "--selector-kind",
        "category",
        "--selector",
        "llm-provider",
        "--operation",
        "read",
    ];
    let first = vault.run(&args);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // The confirmation line is followed by the reach line; the scratch vault has no
    // credentials, so this grant reaches none.
    assert_eq!(
        String::from_utf8_lossy(&first.stdout).trim_end(),
        "granted reserved:scratchmod read category:llm-provider\n  reaches 0 credentials"
    );

    let second = vault.run(&args);
    assert!(
        second.status.success(),
        "a repeated identical grant must succeed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&second.stdout).trim_end(),
        "already granted (no change) reserved:scratchmod read category:llm-provider\n  \
         reaches 0 credentials"
    );

    let listed = vault.run(&["grants"]);
    assert!(listed.status.success());
    let stdout = String::from_utf8_lossy(&listed.stdout);
    let rows = stdout
        .lines()
        .filter(|line| line.contains("scratchmod"))
        .count();
    assert_eq!(rows, 1, "a repeated grant must not add a row: {stdout}");
}

/// The metadata-only `list` operation goes through the operator's whole grant loop:
/// created by `grant`, rendered by `grants` under its own name, removed by
/// `revoke-grant`. A CLI or admin-op parser that still knew only the older operations
/// would refuse at the first step, and a listing parser that did would refuse the whole
/// inventory at the second.
#[test]
fn a_list_grant_round_trips_through_grant_grants_and_revoke_grant() {
    let vault = GrantCliVault::new("grants-list-op");
    vault.bootstrap();
    let args = |verb: &'static str| {
        [
            verb,
            "--principal",
            "router",
            "--selector-kind",
            "category",
            "--selector",
            "llm-provider",
            "--operation",
            "list",
        ]
    };
    let created = vault.run(&args("grant"));
    assert!(
        created.status.success(),
        "grant --operation list failed: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&created.stdout).lines().next(),
        Some("granted reserved:router list category:llm-provider")
    );

    let listed = vault.run(&["grants"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.status.success(),
        "grants refused a list row: {}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let rows: Vec<Vec<&str>> = stdout
        .lines()
        .filter(|line| line.contains("reserved"))
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(rows.len(), 1, "one grant, one row: {stdout}");
    assert_eq!(
        &rows[0][..5],
        &["reserved", "router", "category", "llm-provider", "list"]
    );

    let revoked = vault.run(&args("revoke-grant"));
    assert!(
        revoked.status.success(),
        "revoke-grant --operation list failed: {}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    let listed = vault.run(&["grants"]);
    assert!(listed.status.success());
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).trim(),
        "no grants",
        "a revoked list grant must no longer be listed"
    );
}

#[test]
fn revoked_grant_disappears_from_the_grants_listing() {
    let vault = GrantCliVault::new("grants-revoked");
    vault.bootstrap();
    let created = vault.run(&[
        "grant",
        "--principal",
        "agent",
        "--selector-kind",
        "exact",
        "--selector",
        "operator:",
        "--operation",
        "read",
    ]);
    assert!(created.status.success());
    assert!(String::from_utf8_lossy(&vault.run(&["grants"]).stdout).contains("operator:"));

    let revoked = vault.run(&[
        "revoke-grant",
        "--principal",
        "agent",
        "--selector-kind",
        "exact",
        "--selector",
        "operator:",
        "--operation",
        "read",
    ]);
    assert!(
        revoked.status.success(),
        "revoke failed: {}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    let listed = vault.run(&["grants"]);
    assert!(listed.status.success());
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).trim(),
        "no grants",
        "a revoked grant must no longer be listed"
    );
}

#[test]
fn empty_grants_prints_an_explicit_no_grants_line() {
    let vault = GrantCliVault::new("grants-empty");
    vault.bootstrap();

    let listed = vault.run(&["grants"]);
    assert!(listed.status.success());
    assert_eq!(
        String::from_utf8_lossy(&listed.stdout).trim(),
        "no grants",
        "an empty grant table must not be silent"
    );
}

#[test]
fn bootstrap_put_mint_audit_end_to_end() {
    let root = tmp_root("e2e");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    // bootstrap a master key.
    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    let out = c.output().expect("run bootstrap");
    assert!(
        out.status.success(),
        "bootstrap: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // put an api_key credential.
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("operator:db")
        .arg("--payload-file")
        .arg(payload_file("sk-secret"));
    global(&mut c);
    let out = c.output().expect("run put");
    assert!(
        out.status.success(),
        "put: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // mint a handle for it: stdout is the raw handle.
    let mut c = cli();
    c.arg("mint-handle").arg("--id").arg("operator:db");
    global(&mut c);
    let out = c.output().expect("run mint-handle");
    assert!(
        out.status.success(),
        "mint: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let handle = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert!(handle.starts_with("ckh_"), "raw handle on stdout: {handle}");

    // verify-audit: the chain (put + mint_handle entries) must be intact.
    let mut c = cli();
    c.arg("verify-audit");
    global(&mut c);
    let out = c.output().expect("run verify-audit");
    assert!(
        out.status.success(),
        "verify-audit: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("intact"));

    // audit list shows the operations with the offline-cli actor.
    let mut c = cli();
    c.arg("audit");
    global(&mut c);
    let out = c.output().expect("run audit");
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(listing.contains("put"), "audit lists the put: {listing}");
    assert!(
        listing.contains("mint_handle"),
        "audit lists the mint: {listing}"
    );
    assert!(listing.contains("offline-cli"), "actor recorded: {listing}");

    // list shows the credential id + its active state (no secrets, no decrypt).
    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let out = c.output().expect("run list");
    assert!(
        out.status.success(),
        "list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = String::from_utf8_lossy(&out.stdout);
    assert!(rows.contains("operator:db"), "list names the id: {rows}");
    assert!(rows.contains("active"), "list shows state: {rows}");
    assert!(
        !rows.contains("sk-secret"),
        "list must never print the payload: {rows}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn ssh_enrollment_cli_replaces_targets_denies_while_off_and_mint_replace_unmarks() {
    let root = tmp_root("ssh-enrollment");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    write_operator_master_key(&key_path, &"11".repeat(32));
    let run = |args: &[&str]| {
        cli()
            .args([
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--key-path",
                key_path.to_str().unwrap(),
            ])
            .args(args)
            .output()
            .unwrap()
    };
    let success = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let id = "signing:cli-ssh";
    success(&["mint-signing-key", "--id", id]);
    let off = run(&["ssh-key", "allow", id, "--target", "root@[::1]:22"]);
    assert!(!off.status.success());
    assert!(String::from_utf8_lossy(&off.stderr).contains("secret_local_programs_disabled"));
    success(&["secret", "local-programs", "on"]);
    let first = success(&[
        "ssh-key",
        "allow",
        id,
        "--target",
        "root@[::1]:22",
        "--target",
        "[2001:db8::1]",
    ]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&first).unwrap(),
        serde_json::json!({"targets":[{"host":"2001:db8::1"},{"host":"::1","port":22,"user":"root"}]})
    );
    let second = success(&["ssh-key", "allow", id, "--target", "192.0.2.1"]);
    assert_eq!(second, "{\"targets\":[{\"host\":\"192.0.2.1\"}]}\n");
    success(&["secret", "local-programs", "off"]);
    assert_eq!(success(&["ssh-key", "deny", id]), "{\"targets\":[]}\n");
    success(&["secret", "local-programs", "on"]);
    success(&["ssh-key", "allow", id, "--target", "[::1]"]);
    let db = data_dir.join("store.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    let incarnation: String = conn
        .query_row(
            "SELECT incarnation FROM credentials WHERE credential_id=?1",
            [id],
            |r| r.get(0),
        )
        .unwrap();
    conn.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256) VALUES ('ssh-grant',?1,?2,'aft','session','scope','scope','hour',9999999999999,1,'hash')", rusqlite::params![id,incarnation]).unwrap();
    drop(conn);
    success(&["mint-signing-key", "--id", id, "--replace"]);
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([0x11; 32])).unwrap();
    assert!(store.get(id).unwrap().agent_ssh.is_none());
    assert_eq!(store.credential_incarnation(id).unwrap(), incarnation);
    let conn = rusqlite::Connection::open(&db).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM secret_grants WHERE secret_name=?1",
            [id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let audit = store.read_audit(None).unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|r| r.op == "ssh_key_agent_allow")
            .count(),
        3
    );
    assert_eq!(
        audit
            .iter()
            .filter(|r| r.op == "ssh_key_agent_deny")
            .count(),
        1
    );
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn ssh_enrollment_cli_rejects_unbracketed_ipv6_and_malformed_targets_before_access() {
    for target in [
        "::1",
        "2001:db8::1:22",
        "root@::1",
        "root@2001:db8::1:22",
        "[::1",
        "[::1]tail",
        "[::1]:0",
        "[::1]:65536",
        "[::1]:",
        "[::1]:+22",
        "-root@[::1]",
        "root@@[::1]",
        "EXAMPLE.COM",
        "example.com.",
    ] {
        let out = cli()
            .args(["ssh-key", "allow", "signing:ssh", "--target", target])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{target}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("SSH target"),
            "{target}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    for args in [
        vec!["ssh-key", "deny", "signing:ssh", "--target", "[::1]"],
        vec!["ssh-key", "allow", "signing:ssh"],
        vec![
            "ssh-key",
            "allow",
            "signing:ssh",
            "--target",
            "[::1]",
            "--target",
            "[::1]",
        ],
    ] {
        let out = cli().args(&args).output().unwrap();
        assert!(!out.status.success(), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("ssh-key"));
    }
}

#[test]
fn ssh_enrollment_cli_help_explains_replacement_brackets_and_the_setting() {
    for args in [["help", "ssh-key"], ["ssh-key", "--help"]] {
        let out = cli().args(args).output().unwrap();
        assert!(out.status.success());
        let help = String::from_utf8(out.stdout).unwrap();
        for text in [
            "ssh-key allow",
            "ssh-key deny",
            "--target",
            "replaces",
            "Bracket IPv6",
            "local-programs on",
        ] {
            assert!(help.contains(text), "{text}: {help}");
        }
        assert!(help.lines().all(|line| line.chars().count() <= 80));
    }
}

/// A minted signing key is stored under the signing kind, can sign, and publishes the
/// matching public key. Inspecting the decrypted record and verifying the signature
/// proves the command's output is tied to the stored key rather than only its text.
#[test]
fn mint_signing_key_custodies_a_usable_key_and_prints_its_public_half() {
    let root = tmp_root("mint-signing-key");
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    write_operator_master_key(&key_path, &"11".repeat(32));

    let run = |args: &[&str]| {
        cli()
            .args([
                "--data-dir",
                data_dir.to_str().expect("data dir utf8"),
                "--key-path",
                key_path.to_str().expect("key path utf8"),
            ])
            .args(args)
            .output()
            .expect("run CLI")
    };

    let first = run(&["mint-signing-key", "--id", "signing:agent-assertion:7"]);
    assert!(
        first.status.success(),
        "first mint: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_stdout = String::from_utf8_lossy(&first.stdout);
    let first_public = first_stdout
        .lines()
        .find_map(|line| line.strip_prefix("public_key_hex "))
        .expect("mint must print public key hex")
        .to_string();
    let first_key_id = first_stdout
        .lines()
        .find_map(|line| line.strip_prefix("key_id "))
        .expect("mint must print key id")
        .to_string();
    assert_eq!(first_public.len(), 64, "Ed25519 public keys are 32 bytes");
    assert_eq!(first_key_id.len(), 16, "key_id is eight digest bytes");
    assert!(
        !first_stdout.contains("PRIVATE KEY"),
        "the private PEM must never reach command output"
    );

    // Create-only is the safe default: an operator must explicitly acknowledge an
    // overwrite because an existing generation may already have signed artifacts.
    let duplicate = run(&["mint-signing-key", "--id", "signing:agent-assertion:7"]);
    assert!(
        !duplicate.status.success(),
        "minting an existing id without --replace must refuse"
    );

    let replacement = run(&[
        "mint-signing-key",
        "--id",
        "signing:agent-assertion:7",
        "--replace",
    ]);
    assert!(
        replacement.status.success(),
        "replacement mint: {}",
        String::from_utf8_lossy(&replacement.stderr)
    );
    let replacement_stdout = String::from_utf8_lossy(&replacement.stdout);
    let public_hex = replacement_stdout
        .lines()
        .find_map(|line| line.strip_prefix("public_key_hex "))
        .expect("replacement must print public key hex");
    let key_id = replacement_stdout
        .lines()
        .find_map(|line| line.strip_prefix("key_id "))
        .expect("replacement must print key id");
    assert_ne!(
        first_public, public_hex,
        "a replacement must generate a fresh key pair, not reprint the old public key"
    );

    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_sqlite(&descriptor).expect("open minted vault");
    EncryptedStore::migrate(&sqlite).expect("migrate minted vault");
    let vault = EncryptedStore::open(sqlite, MasterKey::from_bytes([0x11; 32]))
        .expect("open minted vault with operator key");
    let record = vault
        .get("signing:agent-assertion:7")
        .expect("read minted signing record");
    assert_eq!(record.kind, CredentialKind::SigningKey);
    assert_eq!(
        record.record_version, 2,
        "rotation must advance the version"
    );

    let payload = b"canonical JSON bytes";
    let signature = credentials_core::signing::sign_ed25519(
        std::str::from_utf8(record.payload.expose()).expect("mint stores PEM"),
        payload,
    )
    .expect("the minted record must be usable by credential.sign");
    let public: Vec<u8> = (0..public_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&public_hex[i..i + 2], 16).expect("public hex"))
        .collect();
    let raw_signature = base64::engine::general_purpose::STANDARD
        .decode(signature.signature_b64)
        .expect("signature base64");
    UnparsedPublicKey::new(&ED25519, &public)
        .verify(payload, &raw_signature)
        .expect("printed public key must verify the stored key's signature");
    assert_eq!(
        signature.key_id, key_id,
        "key id derives from the public key"
    );

    let wrong_method = run(&["mint-signing-key", "--id", "apikey:cannot-sign"]);
    assert!(
        !wrong_method.status.success()
            && String::from_utf8_lossy(&wrong_method.stderr).contains("requires an id beginning"),
        "minting under a non-signing method must refuse"
    );
    let bypass = run(&[
        "put",
        "--id",
        "signing:agent-assertion:unsafe",
        "--payload-file",
        &payload_file("not-a-key"),
    ]);
    assert!(
        !bypass.status.success()
            && String::from_utf8_lossy(&bypass.stderr).contains("mint-signing-key"),
        "generic put must not create a signing id with a non-signing record kind"
    );

    drop(vault);
    let _ = std::fs::remove_dir_all(&root);
}

const PUBLIC_KEY_TEST_ID: &str = "signing:public-lookup:1";

fn minted_public_key_lines(vault: &GrantCliVault, replace: bool) -> Vec<u8> {
    let mut args = vec!["mint-signing-key", "--id", PUBLIC_KEY_TEST_ID];
    if replace {
        args.push("--replace");
    }
    let output = vault.run(&args);
    assert!(output.status.success(), "minting the signing key failed");
    let prefix = if replace { "replaced" } else { "created" };
    let first_line = format!("{prefix} {PUBLIC_KEY_TEST_ID}\n");
    output
        .stdout
        .strip_prefix(first_line.as_bytes())
        .unwrap()
        .to_vec()
}

#[test]
fn public_key_matches_mint_and_replacement_without_a_writer_lease_or_private_material() {
    let vault = GrantCliVault::new("public-key-offline");
    vault.bootstrap();
    let public_key = || vault.run(&["public-key", "--id", PUBLIC_KEY_TEST_ID]);
    let first = minted_public_key_lines(&vault, false);
    let read = public_key();
    assert!(
        read.status.success(),
        "public-key could not read the minted key"
    );
    assert!(
        read.stdout == first,
        "public-key output differs from mint output"
    );

    let replacement = minted_public_key_lines(&vault, true);
    assert!(
        replacement != first,
        "replacement must change the public key"
    );
    let leased = open_leased_store(&vault.data_dir, &vault.key_path);
    let before = leased.audit_tip().unwrap();
    let record = leased.get(PUBLIC_KEY_TEST_ID).unwrap();
    let pem = std::str::from_utf8(record.payload.expose()).unwrap();
    let b64 = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect::<String>();
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .unwrap();
    let der_hex: String = der.iter().map(|byte| format!("{byte:02x}")).collect();
    let read = public_key();
    for stream in [&read.stdout, &read.stderr] {
        for private in [
            der.as_slice(),
            der_hex.as_bytes(),
            b64.as_bytes(),
            pem.as_bytes(),
        ] {
            assert!(
                !stream
                    .windows(private.len())
                    .any(|window| window == private),
                "private key material reached process output"
            );
        }
    }
    assert!(
        read.status.success(),
        "public-key must not need the writer lease"
    );
    assert!(
        read.stdout == replacement,
        "public-key did not read the current key"
    );
    assert!(read.stderr.is_empty());
    assert_eq!(leased.audit_tip().unwrap(), before);
}

#[test]
fn public_key_refuses_missing_non_signing_quarantined_and_unreadable_records() {
    let vault = GrantCliVault::new("public-key-refusals");
    vault.bootstrap();
    let empty = vault.run(&["public-key", "--id", "signing:missing:1"]);
    assert_eq!(empty.status.code(), Some(1));
    assert!(empty.stdout.is_empty());
    assert!(String::from_utf8_lossy(&empty.stderr).contains("credential not found"));

    minted_public_key_lines(&vault, false);
    assert!(vault
        .run(&[
            "put",
            "--id",
            "opaque:lookup",
            "--payload-file",
            &payload_file("test payload")
        ])
        .status
        .success());
    assert!(vault
        .run(&["mint-kem-key", "--id", "kem:lookup"])
        .status
        .success());

    let assert_refused = |id, reason| {
        let out = vault.run(&["public-key", "--id", id]);
        assert_eq!(out.status.code(), Some(1), "unexpected status for {id}");
        assert!(
            out.stdout.is_empty(),
            "refusal unexpectedly printed to stdout"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(reason),
            "wrong refusal for {id}: expected {reason}"
        );
    };
    assert_refused("signing:missing:1", "credential not found");
    assert_refused("opaque:lookup", "credential is not a signing key");
    assert_refused("kem:lookup", "credential is not a signing key");

    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    conn.execute(
        "UPDATE credentials SET envelope = x'00' WHERE credential_id = ?1",
        [PUBLIC_KEY_TEST_ID],
    )
    .unwrap();
    let leased = open_leased_store(&vault.data_dir, &vault.key_path);
    let before = leased.audit_tip().unwrap();
    assert_refused(PUBLIC_KEY_TEST_ID, "envelope decrypt failed");
    let state: String = conn
        .query_row(
            "SELECT state FROM credentials WHERE credential_id = ?1",
            [PUBLIC_KEY_TEST_ID],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        state, "active",
        "read failure must not quarantine the record"
    );
    assert_eq!(leased.audit_tip().unwrap(), before);

    leased.quarantine(PUBLIC_KEY_TEST_ID).unwrap();
    let before = leased.audit_tip().unwrap();
    assert_refused(PUBLIC_KEY_TEST_ID, "credential is quarantined (corrupt)");
    assert_eq!(leased.audit_tip().unwrap(), before);
}

#[test]
fn public_key_online_uses_the_admin_operation_and_matches_offline() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("public-key-online");
    vault.bootstrap();
    let mint = minted_public_key_lines(&vault, false);
    let offline = vault.run(&["public-key", "--id", PUBLIC_KEY_TEST_ID]);
    assert!(offline.status.success());
    let peer = ProviderRoutePeer::start(&vault);
    let online = vault.run(&[
        "public-key",
        "--id",
        PUBLIC_KEY_TEST_ID,
        "--subc",
        peer.connection.to_str().unwrap(),
    ]);
    assert!(online.status.success());
    assert!(online.stderr.is_empty());
    assert!(online.stdout == offline.stdout && online.stdout == mint);
    assert_eq!(
        peer.observed.lock().unwrap().as_slice(),
        &[serde_json::json!({
            "op": "admin.signing_public_key", "v": 2, "id": PUBLIC_KEY_TEST_ID,
        })]
    );
}

fn assert_minted_signature_audit_policy(enabled: bool) {
    let root = tmp_root(if enabled {
        "mint-audit-on"
    } else {
        "mint-audit-off"
    });
    let data_dir = root.join("vault");
    let key_path = root.join("master.key");
    write_operator_master_key(&key_path, &"11".repeat(32));
    let mut command = cli();
    command.args([
        "--data-dir",
        data_dir.to_str().unwrap(),
        "--key-path",
        key_path.to_str().unwrap(),
        "mint-signing-key",
        "--id",
        "signing:publish:1",
    ]);
    if enabled {
        command.arg("--audit-each-signature");
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "mint: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    let vault = EncryptedStore::open(sqlite, MasterKey::from_bytes([0x11; 32])).unwrap();
    let record = vault.get("signing:publish:1").unwrap();
    assert_eq!(
        record.audit_each_signature, enabled,
        "mint must seal the chosen audit policy"
    );
    assert_eq!(record.kind, CredentialKind::SigningKey);
    assert_eq!(
        vault
            .read_audit(None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "sign")
            .count(),
        0,
        "mint is not a signature"
    );
    drop(vault);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn mint_signing_key_with_audit_each_signature_seals_the_opt_in() {
    assert_minted_signature_audit_policy(true);
}

#[test]
fn mint_signing_key_without_audit_each_signature_leaves_auditing_disabled() {
    assert_minted_signature_audit_policy(false);
}

#[test]
fn mint_signing_key_advertises_audit_each_signature_in_help_and_flags_table() {
    assert!(accepted_help_flags("mint-signing-key").contains(&"--audit-each-signature".to_string()));
    assert!(!accepted_help_flags("mint-kem-key").contains(&"--audit-each-signature".to_string()));
    for args in [["help", "mint-signing-key"], ["mint-signing-key", "--help"]] {
        let output = cli().args(args).output().unwrap();
        assert!(output.status.success());
        let page = String::from_utf8(output.stdout).unwrap();
        let (synopsis, rest) = page.split_once("\n\n").expect("help synopsis");
        let flags = rest.split_once("\n\n").expect("flag table").0;
        assert!(synopsis.contains("[--audit-each-signature]"));
        assert!(flags
            .lines()
            .any(|line| line.starts_with("  --audit-each-signature  ")));
        assert!(page.contains("off by default"));
    }
}

fn operator_sign_cli_vault(tag: &str) -> GrantCliVault {
    let vault = GrantCliVault::new(tag);
    write_operator_master_key(&vault.key_path, &"11".repeat(32));
    vault.bootstrap();
    let mint = vault.run(&[
        "mint-signing-key",
        "--id",
        "signing:machine:1",
        "--operator-sign",
    ]);
    assert!(
        mint.status.success(),
        "{}",
        String::from_utf8_lossy(&mint.stderr)
    );
    vault
}

fn open_operator_sign_cli_store(vault: &GrantCliVault) -> EncryptedStore {
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    };
    EncryptedStore::open(
        open_sqlite(&descriptor).unwrap(),
        MasterKey::from_bytes([0x11; 32]),
    )
    .unwrap()
}

fn operator_sign_stdout(output: &std::process::Output) -> &str {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "success is exactly one JSON line");
    assert!(text.ends_with('\n'));
    text
}

#[test]
fn operator_sign_cli_returns_exact_json_and_seals_mandatory_auditing() {
    use ring::signature::{UnparsedPublicKey, ED25519};
    use std::io::Write;
    use std::process::Stdio;

    // Mirror ck-account's machine signer: published readers reject unknown fields.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Signature<'a> {
        key_id: &'a str,
        public_key_hex: &'a str,
        signature_hex: &'a str,
    }

    let vault = operator_sign_cli_vault("operator-sign-json");
    let store = open_operator_sign_cli_store(&vault);
    let record = store.get("signing:machine:1").unwrap();
    assert!(record.operator_sign);
    assert!(
        record.audit_each_signature,
        "operator signing must imply bus signature auditing"
    );
    drop(store);

    let payload = b"challenge\0\xff \n";
    let path = vault.root.join("challenge.bin");
    std::fs::write(&path, payload).unwrap();
    let file_output = vault.run(&[
        "sign",
        "--id",
        "signing:machine:1",
        "--payload-file",
        path.to_str().unwrap(),
    ]);
    let mut child = cli()
        .args(["sign", "--id", "signing:machine:1", "--payload-file", "-"])
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let stdin_output = child.wait_with_output().unwrap();
    for output in [&file_output, &stdin_output] {
        let text = operator_sign_stdout(output);
        let Signature {
            key_id,
            public_key_hex,
            signature_hex,
        } = serde_json::from_str(text).expect("ck-account must accept the default sign reply");
        assert_eq!(
            text,
            format!(
                "{{\"key_id\":\"{key_id}\",\"public_key_hex\":\"{public_key_hex}\",\"signature_hex\":\"{signature_hex}\"}}\n"
            ),
            "the default reply must preserve the published key order and bytes"
        );
        let decode = |value: &str, len: usize| {
            assert_eq!(value.len(), len);
            assert!(value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            (0..len)
                .step_by(2)
                .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let public = decode(public_key_hex, 64);
        UnparsedPublicKey::new(&ED25519, &public)
            .verify(payload, &decode(signature_hex, 128))
            .unwrap();
        assert_eq!(
            key_id,
            credentials_core::signing::key_id_for_public(&public)
        );
    }
    assert_eq!(
        file_output.stdout, stdin_output.stdout,
        "stdin preserves exact bytes"
    );
    let store = open_operator_sign_cli_store(&vault);
    let rows = store.read_audit(None).unwrap();
    let signatures: Vec<_> = rows.iter().filter(|row| row.op == "sign").collect();
    assert_eq!(signatures.len(), 2);
    assert!(signatures.iter().all(|row| row.actor == "offline-cli"));
    // The audit listing carries that row's payload hash as its final column.
    let expected_hash: String = credentials_core::store::payload_hash(payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(expected_hash.len(), 64);
    assert!(expected_hash
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let audit_output = vault.run(&["audit"]);
    assert!(
        audit_output.status.success(),
        "{}",
        String::from_utf8_lossy(&audit_output.stderr)
    );
    let audit_text = String::from_utf8_lossy(&audit_output.stdout);
    for row in signatures {
        let seq = row.seq;
        let line = audit_text
            .lines()
            .find(|line| {
                let mut columns = line.split_whitespace();
                columns.next().and_then(|column| column.parse().ok()) == Some(seq)
                    && columns.next() == Some("sign")
                    && columns.next() == Some("signing:machine:1")
            })
            .unwrap_or_else(|| panic!("audit must list the sign row {seq}: {audit_text}"));
        assert!(
            line.ends_with(&expected_hash),
            "the sign row must end with its payload hash: {line}"
        );
    }
}

#[test]
fn operator_sign_cli_audit_seq_adds_only_the_committed_row_seq() {
    let vault = operator_sign_cli_vault("operator-sign-audit-seq");
    let path = vault.root.join("challenge.bin");
    std::fs::write(&path, b"challenge\0\xff \n").unwrap();
    let mut args = vec![
        "sign",
        "--id",
        "signing:machine:1",
        "--payload-file",
        path.to_str().unwrap(),
    ];
    let default_output = vault.run(&args);
    args.push("--audit-seq");
    let flagged_output = vault.run(&args);

    let store = open_operator_sign_cli_store(&vault);
    let rows = store.read_audit(None).unwrap();
    let signatures: Vec<_> = rows.iter().filter(|row| row.op == "sign").collect();
    assert_eq!(signatures.len(), 2);
    let seq = signatures.iter().map(|row| row.seq).max().unwrap();
    let default_fields = operator_sign_stdout(&default_output)
        .strip_prefix('{')
        .expect("default stdout starts with a JSON object");
    assert_eq!(
        operator_sign_stdout(&flagged_output),
        format!("{{\"audit_seq\":{seq},{default_fields}"),
        "the opt-in must only add the seq of the second signature's audit row"
    );
}

#[test]
fn operator_sign_cli_refuses_keys_minted_without_the_flag() {
    let vault = GrantCliVault::new("operator-sign-refused");
    vault.bootstrap();
    assert!(vault
        .run(&["mint-signing-key", "--id", "signing:unflagged:1"])
        .status
        .success());
    let path = vault.root.join("challenge.bin");
    std::fs::write(&path, b"challenge").unwrap();
    let output = vault.run(&[
        "sign",
        "--id",
        "signing:unflagged:1",
        "--payload-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "a refusal must return no signature"
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("key is not marked for operator signing")
    );
}

#[test]
fn operator_sign_cli_help_and_flags_are_discoverable() {
    assert!(accepted_help_flags("mint-signing-key").contains(&"--operator-sign".to_string()));
    assert!(!accepted_help_flags("mint-kem-key").contains(&"--operator-sign".to_string()));
    assert_eq!(
        accepted_help_flags("sign"),
        ["--id", "--payload-file", "--audit-seq"]
    );
    for args in [["help", "sign"], ["sign", "--help"]] {
        let output = cli().args(args).output().unwrap();
        assert!(output.status.success());
        let page = String::from_utf8(output.stdout).unwrap();
        assert!(page.starts_with("ck auth sign --id <id> --payload-file <path> [--audit-seq]\n"));
        assert!(page.contains("- reads stdin"));
        assert!(page.contains("signature_hex"));
        assert!(page.contains("audit_seq"));
        assert!(page.contains("plain SHA-256"));
        assert!(page.contains("Signed bytes are published with the signature"));
    }
    let output = cli().args(["help", "mint-signing-key"]).output().unwrap();
    let page = String::from_utf8(output.stdout).unwrap();
    assert!(page.contains("[--operator-sign]"));
    assert!(page
        .lines()
        .any(|line| line.starts_with("  --operator-sign  ")));
    assert!(page.contains("implies --audit-each-signature"));
    let output = cli().arg("help").output().unwrap();
    assert!(String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.trim_start().starts_with("sign ") && line.contains("--audit-seq")));
}

#[test]
fn version_reports_the_built_cli_without_configuration() {
    let out = cli()
        .arg("--version")
        .output()
        .expect("run ck-auth --version");
    assert!(
        out.status.success(),
        "version: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The package version alone was the WHOLE assertion here, which is what let the
    // flag ship answering "is this ck-auth" rather than "which ck-auth": the constant
    // it pinned has not moved in the project's lifetime, so the test passed no matter
    // what code was inside. Now it must also carry the revision field.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stdout = stdout.trim();

    // Shape, not value. The revision is a property of the BINARY UNDER TEST, and under
    // CRED_CLI_BIN that is a staged artifact stamped with a real commit while this test
    // was compiled unstamped -- so asserting equality with the test's own BUILD_REV
    // would fail on exactly the artifact the override exists to verify, and would be
    // asserting the test's build rather than the binary's.
    let rest = stdout
        .strip_prefix(&format!("ck-auth {} (", env!("CARGO_PKG_VERSION")))
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or_else(|| panic!("unexpected --version shape: {stdout}"));
    assert!(
        !rest.is_empty(),
        "the revision field must carry a value, even if it is `unknown`: {stdout}"
    );
    // Without an override this IS the test's own build, so the exact value is still
    // pinned in the ordinary run -- which is what keeps the field from silently
    // becoming a constant again.
    if std::env::var_os(CLI_BIN_ENV).is_none() {
        assert_eq!(rest, credentials_core::contract::BUILD_REV);
    }
}

/// `logout` stops serving reversibly (retire + revoke handles, row + audit kept).
/// `list` and `status` keep the parked row visible without turning it into a health
/// alarm.
#[test]
fn logout_retires_reversibly_without_degrading_health() {
    let root = tmp_root("logout");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    // bootstrap + put + mint a handle.
    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:x")
        .arg("--payload-file")
        .arg(payload_file("sk-x"));
    global(&mut c);
    assert!(c.output().unwrap().status.success());
    let mut c = cli();
    c.arg("mint-handle").arg("--id").arg("apikey:x");
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    // status before: ok, 1/1 serving.
    let mut c = cli();
    c.arg("status");
    global(&mut c);
    let out = c.output().expect("run status");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("vault: ok (1/1 serving)"), "pre-logout: {s}");

    // logout by --id (apikey:x is not a login provider).
    let mut c = cli();
    c.arg("logout").arg("--id").arg("apikey:x");
    global(&mut c);
    let out = c.output().expect("run logout");
    assert!(
        out.status.success(),
        "logout: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(
        s.contains("revoked 1 handle(s)"),
        "logout revokes the handle: {s}"
    );

    // status after: ok, the id is named as retired, and the ROW SURVIVES (not
    // deleted) — logout is reversible by design.
    let mut c = cli();
    c.arg("status");
    global(&mut c);
    let out = c.output().expect("run status after");
    let s = String::from_utf8_lossy(&out.stdout);
    assert!(s.contains("vault: ok (0/1 serving)"), "post-logout: {s}");
    assert!(
        s.contains("retired") && s.contains("apikey:x"),
        "the logged-out row survives as retired: {s}"
    );
    assert!(
        s.contains("retired: apikey:x"),
        "status names the intentionally parked id: {s}"
    );

    // `list` renders the retirement distinctly as well as `status`.
    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let out = c.output().expect("run list after logout");
    let list = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "list: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        list.contains("retired") && list.contains("apikey:x"),
        "list distinguishes the retired row: {list}"
    );

    // The audit chain survives and stays intact (logout appended, destroyed nothing).
    let mut c = cli();
    c.arg("verify-audit");
    global(&mut c);
    let out = c.output().expect("run verify-audit");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("intact"));

    let _ = std::fs::remove_dir_all(&root);
}

/// An antigravity import stores an identity a consumer can actually resolve.
///
/// The importer parses the account's email out of the plugin store and, before this
/// was fixed, dropped it. That is invisible from inside the vault: the record stores
/// and serves normally, and the only symptom is downstream, where a consumer joining
/// on `account_id` cannot distinguish two antigravity accounts and collapses them
/// into one unlabelled entry.
///
/// So the assertion is on `account_id`, not `email`. Populating `email` alone would
/// look like a fix, render a value, and leave the symptom exactly as it was --
/// antigravity access tokens are opaque, so there is no live claim to fall back on.
///
/// Driven through the real binary, because the capture happens at the CLI call site:
/// a core-level test of the parser passes whether or not anything stores what it
/// returns.
#[test]
fn an_antigravity_import_stores_a_resolvable_account_identity() {
    use credentials_core::resolver::{KeySource, ResolverConfig};
    use credentials_core::store::EncryptedStore;

    let root = tmp_root("ag-import");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    // The plugin's on-disk shape, with two accounts so the selected one is not also
    // the first -- a capture that always took accounts[0] would otherwise pass.
    let store_json = root.join("antigravity-accounts.json");
    std::fs::write(
        &store_json,
        br#"{"version":4,"activeIndex":1,"accounts":[
              {"email":"first@x.com","refreshToken":"1//0-aaa","projectId":"proj-a"},
              {"email":"active@x.com","refreshToken":"1//0-bbb","projectId":"proj-b"}
            ]}"#,
    )
    .unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };
    let mut boot = cli();
    boot.arg("bootstrap");
    global(&mut boot);
    assert!(boot.output().unwrap().status.success(), "bootstrap");

    let mut imp = cli();
    imp.arg("import")
        .arg("--source")
        .arg("antigravity")
        .arg("--id")
        .arg("antigravity:google")
        .arg("--json")
        .arg(&store_json);
    global(&mut imp);
    let out = imp.output().expect("run import");
    assert!(
        out.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Read the stored record back through the real decrypt path.
    let config = ResolverConfig {
        data_dir: data_dir.clone(),
        source: KeySource::OperatorPath {
            path: key_path.clone(),
        },
    };
    let key = credentials_core::resolver::resolve(&config, None).expect("resolve key");
    let sqlite = open_sqlite(&StorageDescriptor {
        // Same shape the other tests in this file use: the module id is imported
        // rather than spelled so a rename cannot silently point this at a different
        // store than the CLI just wrote to.
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .expect("open store");
    EncryptedStore::migrate(&sqlite).expect("migrate");
    let store = EncryptedStore::open(sqlite, key).expect("open vault");
    let record = store.get("antigravity:google").expect("read the record");

    assert_eq!(
        record.identity.account_id.as_deref(),
        Some("active@x.com"),
        "account_id is the field a consumer resolves identity from; without it the \
         record renders an email and still labels nothing"
    );
    assert_eq!(
        record.identity.email.as_deref(),
        Some("active@x.com"),
        "and the display field agrees with it"
    );
    assert!(
        record.identity.is_servable(),
        "the stored identity must satisfy the servable predicate"
    );
    // The identity must track the SELECTED account, not the store's first.
    assert!(
        record
            .oauth
            .as_ref()
            .unwrap()
            .refresh_token
            .expose()
            .starts_with("1//0-bbb"),
        "sanity: the active account's credential was the one imported"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn antigravity_import_prefers_explicit_account_id_and_only_overrides_source_email_when_requested() {
    use credentials_core::resolver::{KeySource, ResolverConfig};

    let root = tmp_root("ag-import-explicit-identity");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).expect("vault dir");
    std::fs::create_dir_all(key_path.parent().expect("key dir")).expect("key dir");
    let source = root.join("antigravity-accounts.json");
    std::fs::write(
        &source,
        br#"{"version":4,"activeIndex":0,"accounts":[{"email":"source@example.com","refreshToken":"1//0-source","projectId":"project"}]}"#,
    )
    .expect("write source");
    let run = |args: &[&str]| -> std::process::Output {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path)
            .output()
            .expect("run ck-auth")
    };
    let open_store = || {
        let key = credentials_core::resolver::resolve(
            &ResolverConfig {
                data_dir: data_dir.clone(),
                source: KeySource::OperatorPath {
                    path: key_path.clone(),
                },
            },
            None,
        )
        .expect("resolve key");
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .expect("open store");
        EncryptedStore::migrate(&sqlite).expect("migrate");
        EncryptedStore::open(sqlite, key).expect("open vault")
    };

    assert!(run(&["bootstrap"]).status.success(), "bootstrap");
    assert!(
        run(&[
            "import",
            "--source",
            "antigravity",
            "--id",
            "antigravity:google:source-email",
            "--json",
            source.to_str().expect("source path"),
            "--account-id",
            "acct-explicit",
        ])
        .status
        .success(),
        "explicit account import"
    );
    let store = open_store();
    let source_email = store
        .get("antigravity:google:source-email")
        .expect("record");
    assert_eq!(
        source_email.identity.account_id.as_deref(),
        Some("acct-explicit")
    );
    assert_eq!(
        source_email.identity.email.as_deref(),
        Some("source@example.com"),
        "the source email remains useful display metadata unless an operator overrides it"
    );
    drop(store);

    assert!(
        run(&[
            "import",
            "--source",
            "antigravity",
            "--id",
            "antigravity:google:operator-email",
            "--json",
            source.to_str().expect("source path"),
            "--account-id",
            "acct-operator",
            "--email",
            "operator@example.com",
        ])
        .status
        .success(),
        "operator email import"
    );
    let operator_email = open_store()
        .get("antigravity:google:operator-email")
        .expect("record");
    assert_eq!(
        operator_email.identity.account_id.as_deref(),
        Some("acct-operator")
    );
    assert_eq!(
        operator_email.identity.email.as_deref(),
        Some("operator@example.com")
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn import_and_set_identity_attach_sticky_account_metadata_without_replacing_secret_material() {
    use credentials_core::resolver::{KeySource, ResolverConfig};

    let root = tmp_root("import-identity");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).expect("vault dir");
    std::fs::create_dir_all(key_path.parent().expect("key dir")).expect("key dir");
    let source = root.join("auth.json");
    std::fs::write(
        &source,
        r#"{"refresh":"refresh-original","access":"opaque-original","expires":4102444800000}"#,
    )
    .expect("write source");

    let run = |args: &[&str]| -> std::process::Output {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path)
            .output()
            .expect("run ck-auth")
    };
    let open_record = || {
        let config = ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: key_path.clone(),
            },
        };
        let key = credentials_core::resolver::resolve(&config, None).expect("resolve key");
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .expect("open store");
        EncryptedStore::migrate(&sqlite).expect("migrate");
        EncryptedStore::open(sqlite, key).expect("open vault")
    };

    assert!(run(&["bootstrap"]).status.success(), "bootstrap");
    let imported = run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source.to_str().expect("source path"),
        "--account-id",
        "acct-import",
        "--email",
        "import@example.com",
        "--org-name",
        "Import Organization",
    ]);
    assert!(
        imported.status.success(),
        "import: {}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let no_provider = "no provider is saved with it";
    assert!(!String::from_utf8_lossy(&imported.stderr).contains(no_provider));
    let unknown_id = run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:antigravity",
        "--json",
        source.to_str().expect("source path"),
    ]);
    let note = String::from_utf8_lossy(&unknown_id.stderr);
    assert!(unknown_id.status.success(), "import: {note}");
    assert!(
        note.contains(no_provider)
            && note.contains("ck auth set-providers --id oauth:antigravity --set <provider>"),
        "routing never finds this sign-in, so the import has to say it: {note}"
    );
    let store = open_record();
    let imported_record = store.get("oauth:anthropic").expect("imported record");
    assert_eq!(
        imported_record.identity.account_id.as_deref(),
        Some("acct-import"),
        "the import flag must land in the identity field consumers resolve"
    );
    drop(store);

    let mut legacy = imported_record;
    legacy.identity.account_id = Some("acct\ncontrol".to_string());
    let key = credentials_core::resolver::resolve(
        &ResolverConfig {
            data_dir: data_dir.clone(),
            source: KeySource::OperatorPath {
                path: key_path.clone(),
            },
        },
        None,
    )
    .expect("resolve key for legacy envelope");
    let envelope = credentials_core::envelope::seal(
        &key,
        &legacy.encode().expect("encode legacy record"),
        &credentials_core::envelope::RecordBinding {
            credential_id: "oauth:anthropic",
            record_version: 1,
        },
    )
    .expect("seal legacy record");
    let conn = rusqlite::Connection::open(data_dir.join("store.db")).expect("open raw store");
    conn.execute(
        "UPDATE credentials SET envelope = ?1 WHERE credential_id = 'oauth:anthropic'",
        rusqlite::params![envelope],
    )
    .expect("seed legacy identity");
    let usable_legacy = run(&["usable"]);
    let usable_legacy_stdout = String::from_utf8_lossy(&usable_legacy.stdout);
    assert!(usable_legacy.status.success());
    assert!(usable_legacy_stdout.contains("account=<invalid>"));
    assert!(!usable_legacy_stdout.contains("acct\ncontrol"));
    assert!(usable_legacy_stdout.contains("unservable identity: 1"));

    let store = open_record();
    let material_fixture = credentials_core::record::VaultRecord::new_oauth(
        "fixture",
        "anthropic",
        credentials_core::oauth::OAuthCredential {
            access_token: "opaque-fixture-access".to_string().into(),
            refresh_token: "fixture-refresh-secret".to_string().into(),
            expires_at_ms: Some(4_102_444_800_000),
            token_url: "https://fixture.invalid/token".to_string(),
            client_id: Some("fixture-client".to_string()),
            client_secret: Some("test-client-secret".to_string().into()),
            mcp_token_auth: None,
            service_resource: None,
            scopes: vec!["scope-a".to_string(), "scope-b".to_string()],
        },
        b"opaque-fixture-access".to_vec(),
    );
    store
        .overwrite_unconditional_audited(
            "oauth:anthropic",
            &material_fixture,
            credentials_core::audit::AuditCtx::admin(credentials_core::audit::AuditOp::Import),
        )
        .expect("replace with field-complete OAuth fixture");
    let before_set = store.get("oauth:anthropic").expect("before set");
    drop(store);
    for verb in ["list", "status", "usable"] {
        let output = run(&[verb]);
        assert!(output.status.success(), "{verb}: {:?}", output.stderr);
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("test-client-secret"),
            "{verb} must not print the client secret"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("test-client-secret"));
    }
    let set = run(&[
        "set-identity",
        "oauth:anthropic",
        "--account-id",
        "acct-set",
        "--email",
        "set@example.com",
    ]);
    assert!(
        set.status.success(),
        "set-identity: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    let store = open_record();
    let after_set = store.get("oauth:anthropic").expect("after set");
    assert_eq!(
        after_set.payload, before_set.payload,
        "set-identity must not rotate payload"
    );
    assert_eq!(
        after_set.oauth, before_set.oauth,
        "set-identity must not replace OAuth material"
    );
    assert_eq!(after_set.identity.account_id.as_deref(), Some("acct-set"));
    assert!(
        store
            .read_audit(None)
            .expect("audit")
            .iter()
            .any(|entry| entry.op == "set_identity"),
        "identity-only writes must leave an audit entry"
    );
    drop(store);

    let usable = run(&["usable"]);
    let usable_stdout = String::from_utf8_lossy(&usable.stdout);
    assert!(
        usable.status.success(),
        "usable: {}",
        String::from_utf8_lossy(&usable.stderr)
    );
    assert!(
        usable_stdout
            .lines()
            .any(|line| line.contains("oauth:anthropic") && line.contains("account=acct-set")),
        "usable must show non-secret account identity presence: {usable_stdout}"
    );

    std::fs::write(
        &source,
        r#"{"refresh":"refresh-rotated","access":"opaque-rotated","expires":4102444800000}"#,
    )
    .expect("rotate source");
    let incarnation = local_incarnation(&data_dir, "oauth:anthropic");
    let replacement = run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source.to_str().expect("source path"),
        "--replace",
    ]);
    assert!(
        replacement.status.success(),
        "replace: {}",
        String::from_utf8_lossy(&replacement.stderr)
    );
    let sticky = open_record()
        .get("oauth:anthropic")
        .expect("sticky identity");
    assert_eq!(local_incarnation(&data_dir, "oauth:anthropic"), incarnation);
    assert_eq!(sticky.identity.account_id.as_deref(), Some("acct-set"));
    assert_eq!(
        sticky.oauth.as_ref().expect("OAuth").refresh_token.expose(),
        "refresh-rotated"
    );
    assert_eq!(
        sticky.oauth.as_ref().expect("OAuth").access_token.expose(),
        "opaque-rotated"
    );

    let cleared = run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source.to_str().expect("source path"),
        "--replace",
        "--clear-identity",
    ]);
    assert!(
        cleared.status.success(),
        "clear identity: {}",
        String::from_utf8_lossy(&cleared.stderr)
    );
    let cleared_record = open_record()
        .get("oauth:anthropic")
        .expect("cleared identity");
    assert!(
        cleared_record.identity.is_empty(),
        "--clear-identity must override sticky preservation"
    );
    assert_eq!(
        cleared_record
            .oauth
            .as_ref()
            .expect("OAuth")
            .refresh_token
            .expose(),
        "refresh-rotated"
    );
    assert_eq!(
        cleared_record
            .oauth
            .as_ref()
            .expect("OAuth")
            .access_token
            .expose(),
        "opaque-rotated"
    );

    assert!(
        run(&[
            "set-identity",
            "oauth:anthropic",
            "--account-id",
            "acct-to-clear",
        ])
        .status
        .success(),
        "set identity before clear"
    );
    assert!(
        run(&["set-identity", "oauth:anthropic", "--clear"])
            .status
            .success(),
        "set-identity --clear"
    );
    assert!(
        open_record()
            .get("oauth:anthropic")
            .expect("cleared by set-identity")
            .identity
            .is_empty(),
        "set-identity --clear must drop metadata without a source re-import"
    );

    let email_only = run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:other",
        "--json",
        source.to_str().expect("source path"),
        "--email",
        "missing-account@example.com",
    ]);
    assert!(
        !email_only.status.success(),
        "email without account_id must refuse"
    );
    assert!(
        String::from_utf8_lossy(&email_only.stderr).contains("--account-id is required"),
        "email-only refusal must name the missing field"
    );

    for invalid_value in ["", "account\ncontrol", &"x".repeat(257)] {
        let invalid_output = run(&[
            "set-identity",
            "oauth:anthropic",
            "--account-id",
            invalid_value,
        ]);
        assert!(
            !invalid_output.status.success(),
            "invalid account id {invalid_value:?} must refuse"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

/// `events` separates three outcomes an operator must not confuse.
///
/// "no events" and "this store cannot record events" would otherwise render the same,
/// and they call for different responses: the first means nothing has gone wrong, the
/// second means the recorder is not installed yet and an incident would leave no trace.
///
/// Also pins that the verb takes NO LEASE. The rows exist to explain a credential that
/// just failed, so requiring the daemon stopped would make the diagnostic unavailable
/// exactly when it is wanted.
#[test]
fn events_distinguishes_no_events_from_no_table_and_takes_no_lease() {
    let root = tmp_root("events");
    let data_dir = root.join("data");
    let key_path = root.join("secrets").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());
    // A write, so the schema (and with it the events table) is actually created.
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:e")
        .arg("--payload-file")
        .arg(payload_file("k"));
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    let mut c = cli();
    c.arg("events");
    global(&mut c);
    let out = c.output().expect("run events");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "events on a migrated vault must succeed"
    );
    assert!(
        text.contains("no authentication events recorded"),
        "an empty table must say so plainly; got: {text}"
    );

    // A store WITHOUT the table: the same command must say something different, because
    // "nothing recorded" and "nothing can be recorded" are different facts.
    let old = root.join("old");
    std::fs::create_dir_all(&old).unwrap();
    let conn = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: old.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .expect("open a bare store");
    drop(conn);

    let mut c = cli();
    c.arg("events").arg("--data-dir").arg(&old);
    let out = c.output().expect("run events on a pre-migration store");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "an absent table is a reportable state, not a failure"
    );
    assert!(
        text.contains("no authentication-event table yet"),
        "an absent table must be distinguishable from an empty one; got: {text}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `invalidate` reports what it actually did, and reaches the state it claims.
///
/// The verb exits 0 for a credential that does not exist -- measured -- printing
/// "invalidated <id>; revoked 0 handle(s)". So an exit status says nothing here, and
/// the observable that separates a real invalidation from a no-op is the reported
/// handle count together with the resulting lifecycle state.
///
/// The store layer's own test covers `invalidate_audited`. This covers the verb: that
/// the CLI reaches that path, that its count comes from the transaction rather than
/// being printed unconditionally, and that a consumer's handle stops resolving.
#[test]
fn invalidate_reports_the_handles_it_revoked_and_leaves_the_row_needing_reauth() {
    let root = tmp_root("invalidate");
    let data_dir = root.join("data");
    let key_path = root.join("secrets").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:inv")
        .arg("--payload-file")
        .arg(payload_file("k"));
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    for _ in 0..2 {
        let mut c = cli();
        c.arg("mint-handle").arg("--id").arg("apikey:inv");
        global(&mut c);
        assert!(c.output().unwrap().status.success());
    }

    let mut c = cli();
    c.arg("invalidate").arg("--id").arg("apikey:inv");
    global(&mut c);
    let out = c.output().expect("run invalidate");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "invalidate: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        report.contains("revoked 2 handle(s)"),
        "the count must come from the transaction, not be printed regardless; got: {report}"
    );

    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let rows = String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned();
    assert!(
        rows.contains("needs_reauth") && rows.contains("apikey:inv"),
        "the row must be left needing reauth: {rows}"
    );

    // The negative arm, and the reason the count above is the assertion rather than
    // the exit status: the same verb on an absent credential also succeeds.
    let mut c = cli();
    c.arg("invalidate").arg("--id").arg("apikey:never-existed");
    global(&mut c);
    let out = c.output().expect("run invalidate on an absent id");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "an absent id still exits 0");
    assert!(
        report.contains("revoked 0 handle(s)"),
        "a no-op must report zero, which is what makes the positive count meaningful; \
         got: {report}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `put --replace` is the routine static-key rotation path: it bumps
/// `record_version` (the consumer cache-invalidation signal) and keeps the
/// existing handle, exactly like `login --replace` does for an OAuth record.
///
/// Note the property under test belongs to the REPLACE APPLIER, not to `put`.
///
/// `put --replace` and `login --replace` both build a `StoreWithIdentityPolicy` admin
/// op, which dispatches to `overwrite_unconditional_with_identity_policy_audited`.
/// That updates the credential row and never
/// touches the handles table. So a consumer's handle surviving an operator's re-login
/// is this same guarantee, reached through the same code.
///
/// Worth saying because the name says `put`, so someone asking "does a re-login keep
/// my handle?" would not find it here. The OAuth login arm is not driven instead
/// because it needs a real provider exchange; this arm reaches the shared applier
/// offline.
#[test]
fn put_replace_rotates_a_static_key_bumping_version_and_keeping_the_handle() {
    let root = tmp_root("put-replace");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    // bootstrap + create the key + mint a handle for it.
    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:vast")
        .arg("--payload-file")
        .arg(payload_file("old-key"));
    global(&mut c);
    assert!(c.output().unwrap().status.success());
    let mut c = cli();
    c.arg("mint-handle").arg("--id").arg("apikey:vast");
    global(&mut c);
    let handle = String::from_utf8_lossy(&c.output().unwrap().stdout)
        .trim()
        .to_string();
    assert!(handle.starts_with("ckh_"));

    // The created record is at v1.
    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let rows = String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned();
    assert!(
        rows.contains("v1") && rows.contains("apikey:vast"),
        "created at v1: {rows}"
    );

    // A create-mode put on the SAME id must be refused (create-only default) — this
    // is why a dedicated rotation verb is needed at all.
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:vast")
        .arg("--payload-file")
        .arg(payload_file("new-key"));
    global(&mut c);
    assert!(
        !c.output().unwrap().status.success(),
        "a plain put on an existing id must fail (create-only)"
    );

    // put --replace rotates it: new payload, version bumps to v2, id stays active.
    let incarnation = local_incarnation(&data_dir, "apikey:vast");
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:vast")
        .arg("--payload-file")
        .arg(payload_file("new-key"))
        .arg("--replace");
    global(&mut c);
    let out = c.output().expect("run put --replace");
    assert!(
        out.status.success(),
        "put --replace: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(local_incarnation(&data_dir, "apikey:vast"), incarnation);

    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let rows = String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned();
    assert!(
        rows.contains("active         v2    apikey:vast"),
        "replace bumped the version and kept it active: {rows}"
    );

    // The handle SURVIVES the rotation, asserted on a COUNT rather than on an exit
    // status.
    //
    // `revoke-handle` succeeds for an unknown handle too -- measured: revoking a
    // never-minted string prints "revoked handle" and exits 0, deliberately, since
    // revocation is idempotent and must not confirm whether a handle exists. So
    // asserting that it succeeds proves nothing about the row surviving; it passes
    // just as well against a replace that orphaned every handle.
    //
    // `revoke-all-handles` reports the number it revoked, which is the signal that
    // distinguishes those cases: 1 if the replace kept the row, 0 if it did not.
    let mut c = cli();
    c.arg("revoke-all-handles").arg("--id").arg("apikey:vast");
    global(&mut c);
    let out = c.output().expect("run revoke-all-handles");
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "revoke-all-handles: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        report.contains("revoked 1 handle"),
        "the pre-rotation handle must still be live after the replace, so exactly one \
         is revoked here; got: {report}"
    );

    // --replace and --expected-hash are mutually exclusive.
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("apikey:vast")
        .arg("--payload-file")
        .arg(payload_file("z"))
        .arg("--replace")
        .arg("--expected-hash")
        .arg("00");
    global(&mut c);
    assert!(
        !c.output().unwrap().status.success(),
        "--replace and --expected-hash cannot be combined"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[derive(Debug, PartialEq, Eq)]
struct ReplacementSnapshot {
    kind: CredentialKind,
    version: u64,
    payload_digest: [u8; 32],
    handle_target: String,
    audit_tip: Option<(i64, String)>,
}

fn replacement_snapshot(store: &EncryptedStore, id: &str, handle: &str) -> ReplacementSnapshot {
    let record = store.get(id).unwrap();
    ReplacementSnapshot {
        kind: record.kind,
        version: record.record_version,
        payload_digest: credentials_core::store::payload_hash(record.payload.expose()),
        handle_target: store.resolve_handle(handle).unwrap(),
        audit_tip: store.audit_tip().unwrap(),
    }
}

fn seed_api_key_for_replacement(vault: &GrantCliVault, id: &str) -> (String, ReplacementSnapshot) {
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let record = credentials_core::record::VaultRecord::new_static(
        CredentialKind::ApiKey,
        "test",
        b"old-key".to_vec(),
        None,
    );
    store.create(id, &record).unwrap();
    drop(store);
    let minted = vault.run(&["mint-handle", "--id", id]);
    assert!(minted.status.success());
    let handle = String::from_utf8(minted.stdout).unwrap().trim().to_owned();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let snapshot = replacement_snapshot(&store, id, &handle);
    (handle, snapshot)
}

fn api_key_kind_mismatch(id: &str) -> String {
    format!("'{id}' holds a api_key; remove it first with ck auth remove --id {id} to store a different kind.")
}

#[test]
fn put_replace_refuses_a_kind_change_without_writing() {
    let vault = GrantCliVault::new("put-replace-kind-mismatch");
    let id = "apikey:vast";
    let (handle, before) = seed_api_key_for_replacement(&vault, id);

    let attempted = vault.run(&[
        "put",
        "--id",
        id,
        "--replace",
        "--kind",
        "opaque",
        "--payload-file",
        &payload_file("replacement"),
    ]);
    assert_eq!(
        attempted.status.code(),
        Some(1),
        "put --replace must refuse"
    );
    assert!(attempted.stdout.is_empty());
    assert!(String::from_utf8(attempted.stderr)
        .unwrap()
        .contains(&api_key_kind_mismatch(id)));
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert_eq!(replacement_snapshot(&store, id, &handle), before);
}

#[test]
fn offline_cas_replace_refuses_a_kind_change_without_writing() {
    let vault = GrantCliVault::new("offline-cas-kind-mismatch");
    let id = "apikey:vast";
    let (handle, before) = seed_api_key_for_replacement(&vault, id);
    let expected_hash = before
        .payload_digest
        .map(|byte| format!("{byte:02x}"))
        .concat();
    let attempted = vault.run(&[
        "put",
        "--id",
        id,
        "--expected-hash",
        &expected_hash,
        "--kind",
        "opaque",
        "--payload-file",
        &payload_file("replacement"),
    ]);
    assert_eq!(attempted.status.code(), Some(1));
    assert!(String::from_utf8(attempted.stderr)
        .unwrap()
        .contains(&api_key_kind_mismatch(id)));
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert_eq!(replacement_snapshot(&store, id, &handle), before);
}

#[test]
fn put_replace_repairs_an_unreadable_envelope() {
    let vault = GrantCliVault::new("put-replace-unreadable");
    let id = "apikey:vast";
    let (handle, before) = seed_api_key_for_replacement(&vault, id);
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    assert_eq!(
        conn.execute(
            "UPDATE credentials SET envelope = x'00', state = 'corrupt' WHERE credential_id = ?1",
            [id],
        )
        .unwrap(),
        1
    );
    drop(conn);
    let repaired = vault.run(&[
        "put",
        "--id",
        id,
        "--replace",
        "--payload-file",
        &payload_file("replacement"),
    ]);
    assert!(
        repaired.status.success(),
        "{}",
        String::from_utf8_lossy(&repaired.stderr)
    );
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let after = replacement_snapshot(&store, id, &handle);
    assert_eq!(after.kind, before.kind);
    assert_eq!(after.handle_target, id);
    assert_eq!(after.version, before.version + 1);
    assert_ne!(after.payload_digest, before.payload_digest);
    assert_ne!(after.audit_tip, before.audit_tip);
}

#[test]
fn import_replace_refuses_a_kind_change_without_writing() {
    let vault = GrantCliVault::new("import-replace-kind-mismatch");
    let id = "oauth:anthropic";
    let (handle, before) = seed_api_key_for_replacement(&vault, id);
    let source = vault.root.join("auth.json");
    std::fs::write(
        &source,
        r#"{"refresh":"refresh","access":"opaque","expires":4102444800000}"#,
    )
    .unwrap();
    let attempted = vault.run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        id,
        "--json",
        source.to_str().unwrap(),
        "--replace",
    ]);
    assert_eq!(attempted.status.code(), Some(1));
    assert!(String::from_utf8(attempted.stderr)
        .unwrap()
        .contains(&api_key_kind_mismatch(id)));
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert_eq!(replacement_snapshot(&store, id, &handle), before);
}

#[test]
fn oauth_login_replace_refuses_a_kind_change_without_writing() {
    if !cfg!(debug_assertions) || std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!("SKIPPING oauth_login_replace_refuses_a_kind_change_without_writing: needs the debug-only login wire");
        return;
    }
    let vault = GrantCliVault::new("login-replace-kind-mismatch");
    let id = "oauth:anthropic";
    let (handle, before) = seed_api_key_for_replacement(&vault, id);
    let (ok, output) =
        drive_anthropic_oauth_login(&vault.data_dir, &vault.key_path, &["--replace"]);
    assert!(!ok, "login --replace unexpectedly succeeded");
    assert!(output.contains(&api_key_kind_mismatch(id)), "{output}");
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert_eq!(replacement_snapshot(&store, id, &handle), before);
}

/// Cookie repair uses the same replacement machinery as static-key rotation, but the
/// captured header comes from a file and must remain a Cookie record with no expiry.
#[test]
fn cookie_put_replace_bumps_version_and_keeps_the_handle_live() {
    let root = tmp_root("cookie-replace");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    let global = |command: &mut Command| {
        command
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    let mut bootstrap = cli();
    bootstrap.arg("bootstrap");
    global(&mut bootstrap);
    assert!(bootstrap.output().expect("bootstrap").status.success());

    let payload_file = root.join("cookie.txt");
    std::fs::write(
        &payload_file,
        b" session=old=1; preference=space value; ending=%",
    )
    .expect("write captured cookie");
    let mut put = cli();
    put.arg("put")
        .arg("--id")
        .arg("cookie:qwencloud.com:work")
        .arg("--payload-file")
        .arg(&payload_file);
    global(&mut put);
    let output = put.output().expect("put cookie");
    assert!(
        output.status.success(),
        "cookie deposit: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut mint = cli();
    mint.arg("mint-handle")
        .arg("--id")
        .arg("cookie:qwencloud.com:work");
    global(&mut mint);
    assert!(mint.output().expect("mint handle").status.success());

    std::fs::write(
        &payload_file,
        b" session=new=2; preference=space value; ending=%",
    )
    .expect("write replacement cookie");
    let mut replace = cli();
    replace
        .arg("put")
        .arg("--id")
        .arg("cookie:qwencloud.com:work")
        .arg("--payload-file")
        .arg(&payload_file)
        .arg("--replace");
    global(&mut replace);
    let output = replace.output().expect("replace cookie");
    assert!(
        output.status.success(),
        "cookie replace: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut list = cli();
    list.arg("list");
    global(&mut list);
    let rows = String::from_utf8_lossy(&list.output().expect("list").stdout).into_owned();
    assert!(
        rows.contains("active         v2    cookie:qwencloud.com:work"),
        "replacement must bump the record version: {rows}"
    );

    // A cookie has no declarable expiry: the raw request header holds no Set-Cookie
    // attributes, so a timestamp here would be invented rather than captured.
    let mut expired = cli();
    expired
        .arg("put")
        .arg("--id")
        .arg("cookie:qwencloud.com:work")
        .arg("--payload-file")
        .arg(&payload_file)
        .arg("--expires-ms")
        .arg("1")
        .arg("--replace");
    global(&mut expired);
    let output = expired.output().expect("reject cookie expiry");
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("do not carry an expiry"),
        "cookie expiry must be refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `revoke-all-handles` reports the real count, unlike idempotent `revoke-handle`.
    // Revoking the original handle proves replacement kept that handle live.
    let mut revoke = cli();
    revoke
        .arg("revoke-all-handles")
        .arg("--id")
        .arg("cookie:qwencloud.com:work");
    global(&mut revoke);
    let output = revoke.output().expect("revoke handles");
    assert!(output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("revoked 1 handle"),
        "replacement must retain the minted handle"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// An empty manual capture must fail during the `put` operation rather than being
/// stored as a successful-but-useless credential response.
#[test]
fn cookie_put_refuses_a_zero_byte_payload_file() {
    let root = tmp_root("cookie-empty");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    std::fs::create_dir_all(&key_dir).expect("key dir");
    let global = |command: &mut Command| {
        command
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    let mut bootstrap = cli();
    bootstrap.arg("bootstrap");
    global(&mut bootstrap);
    assert!(bootstrap.output().expect("bootstrap").status.success());
    let payload_file = root.join("empty-cookie.txt");
    std::fs::write(&payload_file, []).expect("write empty capture");

    let mut put = cli();
    put.arg("put")
        .arg("--id")
        .arg("cookie:cursor.com")
        .arg("--payload-file")
        .arg(&payload_file);
    global(&mut put);
    let output = put.output().expect("put empty cookie");
    assert!(
        !output.status.success()
            && String::from_utf8_lossy(&output.stderr).contains("payload must not be empty"),
        "zero-byte capture must be refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn admin_write_refused_while_lease_held() {
    // The structural "while stopped" proof: hold the single-writer lease (as the
    // daemon would) and confirm an admin CLI write is refused with the
    // daemon-running exit code (3), not applied.
    let root = tmp_root("lease");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    // bootstrap first (no lease held yet).
    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    // Now hold the lease (simulating the running daemon). The namespace MUST match
    // the CLI's ("default", what subc delivers) — the lease key is
    // (module_id, backend, namespace), so a mismatched namespace would take a
    // DIFFERENT lock and the admin write would (wrongly) not be refused.
    let descriptor = StorageDescriptor {
        // Imported rather than spelled: this store must take the SAME lease lock the
        // CLI takes, and the lease key is (module_id, backend, namespace). A literal
        // here drifts silently on a module rename — the two sides then take DIFFERENT
        // locks, the admin write is no longer refused, and this test stops proving
        // mutual exclusion while still passing on its other assertions.
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let _held = open_sqlite(&descriptor).expect("hold the lease");

    // An admin put must now be refused with exit code 3 (daemon running).
    let mut c = cli();
    c.arg("put")
        .arg("--id")
        .arg("x")
        .arg("--payload-file")
        .arg(payload_file("y"));
    global(&mut c);
    let out = c.output().expect("run put while leased");
    assert!(
        !out.status.success(),
        "put must fail while the lease is held"
    );
    assert_eq!(out.status.code(), Some(3), "daemon-running exit code");

    // AND THE REFUSAL NAMES THE NO-DOWNTIME FIX. A caller hitting this has no reason
    // to know --subc exists: it lives under `help overrides`, which is exactly where
    // someone who does not know the flag's name will not look. A refusal that names
    // only "stop the daemon" pushes every routine repair through an outage, so the
    // remedy has to travel with the refusal rather than be findable from it.
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--subc"),
        "the refusal must name the flag that makes the write succeed; got: {stderr}"
    );
    assert!(
        stderr.contains("stop the daemon"),
        "and must still offer the offline path; got: {stderr}"
    );

    drop(_held);
    let _ = std::fs::remove_dir_all(&root);
}

/// Inventory reads must not contend with the daemon's single-writer lease.
///
/// Holding the real store lease reproduces the boot collision: these verbs have no live
/// module to answer, so each must fall back to plaintext read-only metadata rather than
/// trying to become a second writer. Comparing with the unlocked output also pins that
/// changing the transport does not change the report.
#[test]
fn read_only_inventory_verbs_succeed_while_exclusive_lease_is_held() {
    let vault = GrantCliVault::new("read-verbs-leased");
    vault.bootstrap();

    let put = vault.run(&[
        "put",
        "--id",
        "apikey:lease-reader",
        "--payload-file",
        &payload_file("secret"),
    ]);
    assert!(
        put.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&put.stderr)
    );
    let grant = vault.run(&[
        "grant",
        "--principal",
        "agent",
        "--selector-kind",
        "exact",
        "--selector",
        "apikey:",
        "--operation",
        "read",
    ]);
    assert!(
        grant.status.success(),
        "grant failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );

    let unlocked: Vec<(&str, std::process::Output)> = ["list", "grants", "status"]
        .into_iter()
        .map(|verb| (verb, vault.run(&[verb])))
        .collect();
    assert!(
        String::from_utf8_lossy(&unlocked[0].1.stdout).contains("apikey:lease-reader"),
        "list must render the seeded credential"
    );
    assert!(
        String::from_utf8_lossy(&unlocked[1].1.stdout).contains("reserved"),
        "grants must render the seeded grant"
    );
    assert!(
        String::from_utf8_lossy(&unlocked[2].1.stdout).contains("vault: ok (1/1 serving)"),
        "status must render the seeded vault health"
    );

    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    };
    let held = open_sqlite(&descriptor).expect("hold the daemon's exclusive lease");

    for (verb, expected) in unlocked {
        let actual = vault.run(&[verb]);
        assert!(
            actual.status.success(),
            "{verb} must remain usable while the writer lease is held: {}",
            String::from_utf8_lossy(&actual.stderr)
        );
        assert_eq!(
            actual.stdout, expected.stdout,
            "{verb} output changed when the writer lease was held"
        );
        assert_eq!(
            actual.stderr, expected.stderr,
            "{verb} diagnostics changed when the writer lease was held"
        );
    }

    drop(held);
}

/// The validation bypass must not exist in a shipped binary.
///
/// Test-only environment hatches must be compiled out of the operator binary. Some
/// simulate failed persistence and cleanup; one turns an invalid API key into a stored
/// credential while printing "API key is valid." Shipping any of them would put an
/// environment-controlled fault or validation bypass in the custody path.
///
/// Asserted against a real release build with `import-prompt-seam` enabled, rather
/// than by reading the `#[cfg]`, because
/// the claim is about the artifact: a later edit could move the gate, widen it, or add
/// a second read of the same var, and every one of those still reads correctly at the
/// source while shipping the hole.
///
/// The positive control is what makes the absence a measurement: a string known to be
/// present must be found by the identical pipeline, so a scan that silently finds
/// nothing (wrong path, unreadable file, broken pipe) fails here rather than passing as
/// a clean result.
#[test]
#[ignore = "builds the release profile; run explicitly or in the release gate"]
fn test_escape_hatches_are_absent_from_a_release_build() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace = manifest
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let built = common::nested_cargo()
        .args([
            "build",
            "--locked",
            "--release",
            "-p",
            "credentials-module",
            "--bin",
            "ck-auth",
            "--features",
            "import-prompt-seam",
        ])
        .current_dir(&manifest)
        .output()
        .expect("run cargo build");
    assert!(
        built.status.success(),
        "release build failed: {}",
        String::from_utf8_lossy(&built.stderr)
    );

    let exe = workspace.join("target/release/ck-auth");
    let bytes = std::fs::read(&exe).expect("read the release ck-auth");

    let find = |needle: &str| bytes.windows(needle.len()).any(|w| w == needle.as_bytes());

    // Positive control first: if this fails the scan is broken, not the binary clean.
    assert!(
        find("API key validation failed"),
        "positive control absent -- the scan cannot see strings it should find, so the \
         escape-hatch checks below would pass vacuously"
    );

    // THE POPULATION IS DERIVED FROM SOURCE, NOT LISTED HERE. A hardcoded list is a
    // guard that reads as covering what it has never looked at: it stays green for
    // every hatch added after it was written, and the day it matters is the day
    // someone added one. Reviewing a contributor's branch that introduced FOUR new
    // seam env vars against this test's ONE asserted string is what exposed the
    // shape -- the scan would have passed while shipping all four.
    //
    // The point is that the population follows source additions instead of relying on
    // a reviewer to remember a second hardcoded list.
    let hatches = shipped_test_hatch_env_names();

    // Floor: an extractor that silently matches nothing would make every assertion
    // below vacuous, and "zero hatches found" is indistinguishable from "scan broken".
    // The repo has had at least one since 2026-08-08 (c380352).
    assert!(
        !hatches.is_empty(),
        "derived zero test-hatch env names from source -- the extractor is broken, not \
         the source clean; this repo has carried at least one since c380352"
    );
    // Anchors: prove the extractor finds known instances from both the established
    // TEST convention and the SCRIPT convention used by interactive test drivers.
    for known in [
        "CORTEXKIT_TEST_BYPASS_VALIDATION",
        "CK_AUTH_IMPORT_PROMPT_SCRIPT",
    ] {
        assert!(
            hatches.iter().any(|h| h == known),
            "the extractor missed the known hatch {known}; it is reading something other \
             than the shipped source. Derived: {hatches:?}"
        );
    }

    for hatch in &hatches {
        assert!(
            !find(hatch),
            "test hatch {hatch} is present in the release ck-auth binary; it must be \
             compiled out under #[cfg(debug_assertions)] rather than gated at runtime"
        );
    }
}

/// A build that a test starts must not carry this test's package: ring's build script
/// watches these variables, and a changed one compiles ring and everything above it again.
#[test]
fn a_nested_cargo_build_does_not_carry_the_running_tests_package() {
    let cargo = common::nested_cargo();
    let removed: Vec<_> = cargo
        .get_envs()
        .filter(|(_, value)| value.is_none())
        .map(|(name, _)| name)
        .collect();
    for name in ["OUT_DIR", "CARGO_MANIFEST_DIR", "CARGO_PKG_NAME"] {
        assert!(std::env::var_os(name).is_some(), "Cargo sets {name}");
        assert!(removed.iter().any(|gone| *gone == name), "{name}");
    }
}

/// Every test-hatch env name in the SHIPPED source of the two crates.
///
/// WHAT THIS CAN AND CANNOT CLAIM, stated because a guard that implies completeness is
/// worse than none: it finds every hatch whose name carries `TEST`, `BYPASS`, `SEAM`,
/// or `SCRIPT`, which is this repo's convention. A hatch outside it is invisible
/// to it. The convention is therefore load-bearing, not cosmetic.
///
/// The scan is SHAPE-FREE -- it matches SCREAMING_CASE string literals rather than
/// `env::var(...)` call sites. An earlier env-var census here was written call-shaped
/// and returned a plausible six-name list that omitted `SUBC_LAUNCH_NONCE`, a name I had
/// been writing about all week; the shape-free pass found the real thirteen. A scan that
/// only sees one syntax reports honestly about that syntax and says nothing about the
/// rest.
///
/// `src/` only: a hatch named in `tests/` is test code and never reaches a binary.
fn shipped_test_hatch_env_names() -> Vec<String> {
    fn walk(dir: &std::path::Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for token in text.split('"') {
                    let looks_like_a_name = token.len() >= 4
                        && token
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                        && token.starts_with(|c: char| c.is_ascii_uppercase());
                    if looks_like_a_name
                        && ["TEST", "BYPASS", "SEAM", "SCRIPT"]
                            .iter()
                            .any(|keyword| token.contains(keyword))
                        && !out.iter().any(|existing| existing == token)
                    {
                        out.push(token.to_string());
                    }
                }
            }
        }
    }

    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let mut out = Vec::new();
    walk(&workspace.join("crates/claustrum-daemon/src"), &mut out);
    walk(&workspace.join("crates/claustrum-cli/src"), &mut out);
    walk(&workspace.join("crates/claustrum-outbound/src"), &mut out);
    walk(&workspace.join("crates/credentials-core/src"), &mut out);
    walk(&workspace.join("crates/claustrum-model/src"), &mut out);
    walk(&workspace.join("crates/claustrum-providers/src"), &mut out);
    out
}

/// The valid-key arm makes absence of the URL a meaningful ordering signal rather than
/// a flow that never reached URL construction for an unrelated reason.
#[test]
fn login_key_preflight_refuses_before_printing_the_authorize_url() {
    let root = tmp_root("login-key-preflight");
    let data_dir = root.join("vault");
    let key_dir = root.join("keys");
    std::fs::create_dir_all(&data_dir).expect("create vault dir");
    std::fs::create_dir_all(&key_dir).expect("create key dir");
    let missing_key_path = key_dir.join("missing-master.key");

    let run = |key_path: &std::path::Path| {
        let mut command = cli();
        command
            .arg("login")
            .arg("--provider")
            .arg("anthropic")
            .arg("--no-listener")
            .arg("--no-browser")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(key_path)
            .stdin(Stdio::null());
        command.output().expect("run anthropic login")
    };

    let refused = run(&missing_key_path);
    assert!(
        !refused.status.success(),
        "a missing master key must refuse"
    );
    let refused_stdout = String::from_utf8_lossy(&refused.stdout);
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused_stdout.contains("Use this URL"),
        "the browser flow must not start before the master key resolves: {refused_stdout}"
    );
    assert!(
        refused_stderr.contains("--key-path"),
        "the refusal must name the operator-key remedy: {refused_stderr}"
    );

    // Control: the same flow reaches the URL when only the key-resolution failure is
    // removed. Closed stdin then makes callback parsing fail without making a network call.
    let valid_key_path = key_dir.join("master.key");
    write_operator_master_key(&valid_key_path, &"17".repeat(32));
    let reached_browser_flow = run(&valid_key_path);
    assert!(
        !reached_browser_flow.status.success(),
        "empty callback input must stop before token exchange"
    );
    let control_stdout = String::from_utf8_lossy(&reached_browser_flow.stdout);
    assert!(
        control_stdout.contains("Use this URL"),
        "a valid key must reach the browser flow, or the negative assertion proves nothing: {control_stdout}"
    );
}

/// The operator who reported this had the browser on a SECOND computer, signed into
/// the account they wanted to custody. With `--no-listener` nothing holds
/// localhost:54545, so sending the browser there can only produce a failed page, and
/// the address bar of a failed page was all they had to carry back. Anthropic
/// registers a second redirect on the same OAuth app that renders the result as a
/// short `code#state`, so the no-listener authorize URL must ask for that one.
///
/// Asserted on the REAL process's stdout rather than on the builder, because the URL
/// the operator opens is the only thing the provider sees.
#[test]
fn login_without_a_listener_sends_anthropic_the_code_display_redirect() {
    let root = tmp_root("login-no-listener-redirect");
    let data_dir = root.join("vault");
    let key_dir = root.join("keys");
    std::fs::create_dir_all(&data_dir).expect("create vault dir");
    std::fs::create_dir_all(&key_dir).expect("create key dir");
    let key_path = key_dir.join("master.key");
    write_operator_master_key(&key_path, &"17".repeat(32));

    let mut command = cli();
    command
        .arg("login")
        .arg("--provider")
        .arg("anthropic")
        .arg("--no-listener")
        .arg("--no-browser")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--key-path")
        .arg(&key_path)
        .stdin(Stdio::null());
    // Closed stdin makes the pasted callback empty, so the flow stops at parsing
    // without making a network call — after printing everything under test here.
    let printed = String::from_utf8_lossy(&command.output().expect("run anthropic login").stdout)
        .into_owned();

    assert!(
        printed.contains("Use this URL"),
        "the flow must reach the browser step, or the assertions below prove nothing: {printed}"
    );
    assert!(
        printed
            .contains("redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback"),
        "with no listener the authorize URL must carry the code-display redirect: {printed}"
    );
    assert!(
        !printed.contains("54545"),
        "nothing is holding the loopback socket, so neither the URL nor the prompt may \
         send the operator there: {printed}"
    );
    assert!(
        printed.contains("code#state"),
        "the prompt must describe the artifact the page actually shows: {printed}"
    );
    assert!(
        !printed.contains("THIS machine"),
        "the listener wait banner belongs to the path where a listener bound: {printed}"
    );
}

#[test]
fn login_existence_preflight_refuses_before_printing_the_authorize_url() {
    let root = tmp_root("login-existence-preflight");
    let data_dir = root.join("vault");
    let key_dir = root.join("keys");
    std::fs::create_dir_all(&data_dir).expect("create vault dir");
    std::fs::create_dir_all(&key_dir).expect("create key dir");
    let key_path = key_dir.join("master.key");

    let global = |command: &mut Command| {
        command
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
    };

    let mut bootstrap = cli();
    bootstrap.arg("bootstrap");
    global(&mut bootstrap);
    let bootstrapped = bootstrap.output().expect("bootstrap vault");
    assert!(
        bootstrapped.status.success(),
        "bootstrap failed: {}",
        String::from_utf8_lossy(&bootstrapped.stderr)
    );

    let mut put = cli();
    put.arg("put")
        .arg("--id")
        .arg("oauth:anthropic")
        .arg("--payload-file")
        .arg(payload_file("existing-credential"));
    global(&mut put);
    let deposited = put.output().expect("deposit existing target");
    assert!(
        deposited.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&deposited.stderr)
    );

    let run_login = |id: Option<&str>, replace: bool| {
        let mut command = cli();
        command
            .arg("login")
            .arg("--provider")
            .arg("anthropic")
            .arg("--no-listener")
            .arg("--no-browser");
        if let Some(id) = id {
            command.arg("--id").arg(id);
        }
        if replace {
            command.arg("--replace");
        }
        global(&mut command);
        command
            .stdin(Stdio::null())
            .output()
            .expect("run anthropic login")
    };

    let refused = run_login(None, false);
    assert!(
        !refused.status.success(),
        "create mode must refuse an existing id"
    );
    let refused_stdout = String::from_utf8_lossy(&refused.stdout);
    let refused_stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused_stdout.contains("Use this URL"),
        "the browser flow must not start for a known collision: {refused_stdout}"
    );
    assert!(
        refused_stderr.contains("already holds a credential"),
        "the established collision advice must be preserved: {refused_stderr}"
    );

    let replacing = run_login(None, true);
    assert!(
        !replacing.status.success(),
        "empty callback input must stop the replacement before token exchange"
    );
    let control_stdout = String::from_utf8_lossy(&replacing.stdout);
    assert!(
        control_stdout.contains("Use this URL"),
        "replace on an existing id must reach the browser flow: {control_stdout}"
    );

    // ReplaceUnconditional is an update, not an upsert. Preserve its NotFound refusal
    // before asking the operator to authorize a credential the store cannot create.
    let missing_replace = run_login(Some("oauth:anthropic:missing"), true);
    assert!(!missing_replace.status.success());
    assert!(!String::from_utf8_lossy(&missing_replace.stdout).contains("Use this URL"));
    assert!(
        String::from_utf8_lossy(&missing_replace.stderr).contains("credential not found"),
        "replace on a nonexistent id must keep the store's established refusal: {}",
        String::from_utf8_lossy(&missing_replace.stderr)
    );
}

/// NOT RUNNABLE AGAINST A STAGED RELEASE ARTIFACT, deliberately on both sides.
///
/// This drives a real `login --provider zai`, which validates the key against the
/// provider's live endpoint. A debug build short-circuits that through
/// `CORTEXKIT_TEST_BYPASS_VALIDATION`; a release build COMPILES THE BYPASS OUT, so the
/// staged binary would attempt a genuine network call and fail.
///
/// Both halves are correct and the conflict is real, so it is skipped under
/// `CRED_CLI_BIN` rather than resolved by weakening either: shipping a validation
/// bypass in a release binary is the worse outcome by a wide margin, and a test that
/// silently passed by reaching a provider would be worse still.
///
/// This is the honest boundary of artifact verification: an arm that depends on a
/// debug-only seam verifies the SOURCE and cannot verify the SHIPPED BYTES. Recorded
/// here so the skip reads as a known limit rather than as flakiness.
#[test]
fn api_key_login_flow_integration() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!(
            "SKIPPING api_key_login_flow_integration: {CLI_BIN_ENV} is set, and this arm \
             needs the debug-only validation bypass that release builds omit"
        );
        return;
    }
    let root = tmp_root("api-key-login");
    let data_dir = root.join("data");
    let key_dir = root.join("secrets");
    std::fs::create_dir_all(&key_dir).unwrap();
    let key_path = key_dir.join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();

    let global = |c: &mut Command| {
        c.arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    };

    // bootstrap first.
    let mut c = cli();
    c.arg("bootstrap");
    global(&mut c);
    assert!(c.output().unwrap().status.success());

    // Create a temp file with a dummy key.
    let key_file = root.join("dummy.key");
    std::fs::write(&key_file, "sk-dummy-key\n").unwrap();

    // Run login --provider zai --payload-file <key_file>
    let mut c = cli();
    c.arg("login")
        .arg("--provider")
        .arg("zai")
        .arg("--no-browser")
        .arg("--payload-file")
        .arg(&key_file);
    global(&mut c);
    let out = c.output().expect("run login");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "login failed: stdout: {}, stderr: {}",
        stdout,
        stderr
    );
    assert!(stdout.contains("logged in and stored apikey:zai"));

    // Verify it is stored by listing.
    let mut c = cli();
    c.arg("list");
    global(&mut c);
    let out = c.output().expect("run list");
    let rows = String::from_utf8_lossy(&out.stdout);
    assert!(rows.contains("apikey:zai"));

    // Test that login --id apikey:zai:work passes the id rail
    let key_file2 = root.join("dummy2.key");
    std::fs::write(&key_file2, "sk-dummy-key-2\n").unwrap();
    let mut c = cli();
    c.arg("login")
        .arg("--provider")
        .arg("zai")
        .arg("--no-browser")
        .arg("--id")
        .arg("apikey:zai:work")
        .arg("--payload-file")
        .arg(&key_file2);
    global(&mut c);
    let out = c.output().expect("run login with labeled id");
    assert!(
        out.status.success(),
        "labeled id login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Test that login --id zai fails the id rail
    let mut c = cli();
    c.arg("login")
        .arg("--provider")
        .arg("zai")
        .arg("--no-browser")
        .arg("--id")
        .arg("zai")
        .arg("--payload-file")
        .arg(&key_file2);
    global(&mut c);
    let out = c.output().expect("run login with invalid id");
    assert!(!out.status.success(), "invalid id login should have failed");
    assert!(String::from_utf8_lossy(&out.stderr).contains("login --id must be"));

    let _ = std::fs::remove_dir_all(&root);
}

/// A Cloudflare Workers AI login keeps the token as the payload and the account id as
/// the record's identity `account_id`, the field the read surface serves to consumers.
/// It also refuses a malformed `--account-id`, and `--account-id` on a provider that
/// never asks for one, without storing anything.
///
/// Needs the debug-only validation bypass for the stored case, so it is skipped
/// against a staged release binary for the reason `api_key_login_flow_integration`
/// gives.
#[test]
fn cloudflare_workers_ai_login_stores_the_account_id_as_identity() {
    use credentials_core::resolver::{KeySource, ResolverConfig};
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!(
            "SKIPPING cloudflare_workers_ai_login_stores_the_account_id_as_identity: \
             {CLI_BIN_ENV} is set, and this arm needs the debug-only validation bypass"
        );
        return;
    }
    let root = tmp_root("cloudflare-login");
    let data_dir = root.join("data");
    let key_path = root.join("secrets").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();
    let token_file = root.join("cf.token");
    std::fs::write(&token_file, "cf-secret-token\n").unwrap();
    let account = "0123456789abcdef0123456789abcdef";

    let run = |args: &[&str]| -> std::process::Output {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .output()
            .expect("run ck-auth")
    };
    assert!(run(&["bootstrap"]).status.success(), "bootstrap");
    let token_path = token_file.to_str().unwrap();

    // A malformed account id is refused before anything else happens. Uppercase hex is
    // the likeliest mistake (copied from somewhere that upper-cases ids).
    let malformed = run(&[
        "login",
        "--provider",
        "cloudflare-workers-ai",
        "--payload-file",
        token_path,
        "--account-id",
        "0123456789ABCDEF0123456789ABCDEF",
    ]);
    let stderr = String::from_utf8_lossy(&malformed.stderr);
    assert!(
        !malformed.status.success(),
        "malformed account id was accepted"
    );
    assert!(stderr.contains("32 lowercase hexadecimal"), "{stderr}");
    assert!(
        !String::from_utf8_lossy(&malformed.stdout).contains("Validating"),
        "the probe must not start for a malformed account id"
    );

    // A provider without an account-id prompt refuses the flag.
    let wrong_provider = run(&[
        "login",
        "--provider",
        "zai",
        "--payload-file",
        token_path,
        "--account-id",
        account,
    ]);
    let stderr = String::from_utf8_lossy(&wrong_provider.stderr);
    assert!(
        !wrong_provider.status.success(),
        "zai accepted --account-id"
    );
    assert!(stderr.contains("--account-id does not apply"), "{stderr}");

    // So does a login that is not an API-key login at all, before any browser flow.
    let oauth = run(&[
        "login",
        "--provider",
        "anthropic",
        "--no-browser",
        "--no-listener",
        "--account-id",
        account,
    ]);
    let stderr = String::from_utf8_lossy(&oauth.stderr);
    assert!(!oauth.status.success(), "anthropic accepted --account-id");
    assert!(
        stderr.contains("--account-id does not apply to 'anthropic'"),
        "{stderr}"
    );

    let stored = run(&[
        "login",
        "--provider",
        "cloudflare-workers-ai",
        "--payload-file",
        token_path,
        "--account-id",
        account,
    ]);
    assert!(
        stored.status.success(),
        "login failed: {}",
        String::from_utf8_lossy(&stored.stderr)
    );
    assert!(String::from_utf8_lossy(&stored.stdout)
        .contains("logged in and stored apikey:cloudflare-workers-ai"));

    let config = ResolverConfig {
        data_dir: data_dir.clone(),
        source: KeySource::OperatorPath {
            path: key_path.clone(),
        },
    };
    let key = credentials_core::resolver::resolve(&config, None).expect("resolve key");
    let sqlite = open_sqlite(&StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    })
    .expect("open store");
    EncryptedStore::migrate(&sqlite).expect("migrate");
    let store = EncryptedStore::open(sqlite, key).expect("open vault");
    let record = store
        .get("apikey:cloudflare-workers-ai")
        .expect("stored record");
    assert_eq!(record.kind, CredentialKind::ApiKey);
    assert_eq!(record.payload.expose(), b"cf-secret-token");
    assert_eq!(record.identity.account_id.as_deref(), Some(account));
    assert_eq!(record.identity.email, None);
    // The two refused logins stored nothing.
    assert!(
        store.get("apikey:zai").is_err(),
        "the refused zai login stored a key"
    );
    drop(store);

    let _ = std::fs::remove_dir_all(&root);
}

/// The rotate verb's HAPPY PATH, end to end through the real binary.
///
/// The crash-cut suite proves the two-slot handover survives a SIGKILL at each cut,
/// but it drives a helper that re-implements the sequence -- parking between steps
/// requires them separated. So the sequence the CLI actually runs (heal, stage,
/// rewrap, promote, in that order) had no test at all: a verb nobody runs casually,
/// because it needs the daemon stopped, and whose first real exercise would be during
/// a key-compromise incident.
///
/// Asserts the four things an operator is relying on when they type it, each of which
/// can fail independently of the printed "rotated master key to ..." line:
///   1. records still decrypt (a rewrap that half-failed prints success too),
///   2. the audit chain still verifies ACROSS the re-seal,
///   3. handles survive, so consumers are not silently cut off,
///   4. a SECOND rotation works on the slot state the first one left behind.
///
/// WHAT PASS 2 DOES NOT PROVE, measured rather than assumed: it does not exercise the
/// heal. Deleting `heal_pending_rotation` leaves this test green, because after a
/// SUCCESSFUL rotation `promote` has already cleared `next`, so the heal is a no-op --
/// it only does work when a PRIOR rotation crashed between rewrap and promote. That
/// state needs a real SIGKILL to produce, and the crash-cut suite's
/// `double-heal-staged` cut is where it is proven. Deleting `promote` also leaves this
/// green, and correctly so: the next rotation's heal recovers exactly that state, which
/// is why the code calls promote hygiene rather than a safety step.
///
/// Recorded because the obvious reading of a two-pass loop is that it covers the
/// second-rotation guards, and it does not.
#[test]
fn the_rotate_verb_leaves_the_vault_usable_and_can_run_twice() {
    let root = tmp_root("rotate-happy");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };

    assert!(run(&["bootstrap"]).status.success());
    assert!(run(&[
        "put",
        "--id",
        "apikey:one",
        "--payload-file",
        &payload_file("secret-one")
    ])
    .status
    .success());
    let minted = run(&["mint-handle", "--id", "apikey:one"]);
    assert!(minted.status.success());
    let handle = String::from_utf8_lossy(&minted.stdout).trim().to_string();
    assert!(handle.starts_with("ckh_"), "minted: {handle}");

    for pass in 1..=2 {
        let out = run(&["rotate-master-key"]);
        assert!(
            out.status.success(),
            "rotation {pass} failed: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("rotated master key to key_id"),
            "rotation {pass} printed no new fingerprint"
        );

        // The record must still decrypt UNDER THE NEW KEY. `usable` is the only verb
        // that opens an envelope, so it is the one that can tell a real rewrap from a
        // rotation that reported success and left rows sealed under a key nobody holds.
        let scan = run(&["usable"]);
        let scan_out = String::from_utf8_lossy(&scan.stdout);
        assert!(scan.status.success(), "usable failed after rotation {pass}");
        assert!(
            scan_out.contains("serviceable: 1")
                && scan_out.contains("stranded: 0")
                && scan_out.contains("unreadable: 0"),
            "rotation {pass} left the record unreadable:\n{scan_out}"
        );

        // The chain spans the re-seal: the audit key is stored sealed and re-wrapped
        // with everything else, so a rotation that dropped it would break verification
        // of entries written before it.
        let verified = run(&["verify-audit"]);
        assert!(
            String::from_utf8_lossy(&verified.stdout).contains("intact"),
            "rotation {pass} broke the audit chain"
        );

        // Consumers hold handles and cannot distinguish a revoked one from an unknown
        // one, so a rotation that dropped them would read as an unexplained outage.
        // `revoke-all-handles` reports its count, which is the available proof the row
        // is still there without a live daemon to resolve against.
        let count = run(&["revoke-all-handles", "--id", "apikey:one"]);
        let count_out = String::from_utf8_lossy(&count.stdout);
        assert!(
            count_out.contains("revoked 1 handle"),
            "rotation {pass} lost the pre-rotation handle: {count_out}"
        );
        // Re-mint for the next pass, so pass 2 tests a handle that has itself crossed
        // a rotation.
        assert!(run(&["mint-handle", "--id", "apikey:one"]).status.success());
    }

    let _ = std::fs::remove_dir_all(&root);
}

/// Both binaries report their source revision, and the daemon does it WITHOUT a
/// supervisor.
///
/// `--version` used to print only the package version -- a constant that has not moved
/// in the project's lifetime, so it answered "is this ck-auth" and never "which one".
/// The daemon had no `--version` at all: asking it what it was required starting it,
/// which needs a connection file and a live supervisor, so the identity check depended
/// on the thing being identified already running correctly.
///
/// The daemon arm is the load-bearing one. Its flag is handled before the `--subc`
/// gate, and that ordering is invisible from the code below it: moving argument parsing
/// earlier, or making the gate stricter, would restore the old behaviour with nothing
/// else failing.
#[test]
fn both_binaries_report_a_build_revision_without_a_supervisor() {
    for label in ["ck-auth", "ck-claustrum"] {
        let mut cmd = match label {
            "ck-auth" => cli(),
            _ => dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-claustrum"))),
        };
        let out = cmd
            .arg("--version")
            .output()
            .unwrap_or_else(|e| panic!("run {label} --version: {e}"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{label} --version failed: {}{stdout}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.starts_with(label),
            "{label} --version must name the binary: {stdout}"
        );
        // The revision is present as its own field. An unstamped build says `unknown`,
        // which is the honest answer and still proves the field is wired -- the release
        // script is what fills it, and a missing field would read as a stamped build
        // whose revision happened not to print.
        assert!(
            stdout.contains('(') && stdout.contains(')'),
            "{label} --version must carry a revision field: {stdout}"
        );
    }
}

/// `verify-audit` runs against a vault whose lease is HELD, and discriminates.
///
/// It used to go through `open_for_admin`, which takes the single-writer lease, so the
/// tamper-evidence check required stopping the daemon. That is why it had never run on
/// the live store in six weeks: nobody takes the credential vault down for an integrity
/// check, and a mechanism nobody can afford to invoke provides evidence of nothing.
///
/// The lease arm is the load-bearing one. A regression to the lease-taking form would
/// be invisible in every ordinary test -- they all run against an idle vault -- and
/// would only surface when someone tried to verify a live one, which is exactly the
/// situation that never happens.
#[test]
fn verify_audit_reads_a_leased_vault_and_names_a_broken_chain() {
    let root = tmp_root("verify-leased");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };

    assert!(run(&["bootstrap"]).status.success());
    for i in 0..3 {
        assert!(run(&[
            "put",
            "--id",
            &format!("apikey:t{i}"),
            "--payload-file",
            &payload_file("secret")
        ])
        .status
        .success());
    }

    // THE ARM THAT MATTERS: hold the single-writer lease, exactly as the running
    // daemon does, and verify anyway.
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let _lease = open_sqlite(&descriptor).expect("take the lease as the daemon would");

    let held = run(&["verify-audit"]);
    let held_out = String::from_utf8_lossy(&held.stdout);
    assert!(
        held.status.success(),
        "verify-audit must work while the lease is held: {}{}",
        held_out,
        String::from_utf8_lossy(&held.stderr)
    );
    assert!(
        held_out.contains("intact"),
        "expected an intact chain, got: {held_out}"
    );

    // POSITIVE ARM FOR THE DETECTOR. "Intact" is only worth having if the check can
    // say BROKEN -- an implementation that always reported intact would satisfy every
    // assertion above.
    let db = data_dir.join("store.db");
    let conn = rusqlite::Connection::open(&db).expect("open to tamper");
    conn.execute("UPDATE audit_log SET actor = 'tampered' WHERE seq = 2", [])
        .expect("tamper one row");
    drop(conn);

    let broken = run(&["verify-audit"]);
    let stderr = String::from_utf8_lossy(&broken.stderr);
    assert!(
        !broken.status.success(),
        "a tampered chain must fail: {}",
        String::from_utf8_lossy(&broken.stdout)
    );
    assert!(
        stderr.contains("BROKEN at seq 2"),
        "the refusal must name WHERE the chain broke, so an operator knows what to \
         inspect: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `audit` reads a leased vault, and names WHY a row is flagged.
///
/// Two properties, both invisible until an operator needs them.
///
/// It used to take the single-writer lease, so the forensic log was unreadable while
/// the vault ran -- i.e. whenever anyone actually wanted it. Every column is plaintext,
/// so it needs neither the lease nor a master key.
///
/// And it rendered a bare "ALARM" for any flagged row. The alarm column is set on every
/// admin write BY DESIGN, so admin activity is loud: in the production vault 169 of 172
/// flagged rows are ordinary mints and revokes and 3 are the real detection signal.
/// Collapsing both into one word makes the routine 98% read as faults and buries the
/// thing an operator is scanning for.
#[test]
fn audit_reads_a_leased_vault_and_names_the_alarm_reason() {
    let root = tmp_root("audit-leased");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };

    assert!(run(&["bootstrap"]).status.success());
    assert!(run(&[
        "put",
        "--id",
        "apikey:one",
        "--payload-file",
        &payload_file("secret")
    ])
    .status
    .success());

    // Hold the lease exactly as the running daemon does.
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let _lease = open_sqlite(&descriptor).expect("take the lease as the daemon would");

    let out = run(&["audit"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "audit must read while the lease is held: {}{}",
        stdout,
        String::from_utf8_lossy(&out.stderr)
    );

    // The put is an admin write, so it is flagged -- and the row must say WHICH kind of
    // flag, not merely that there is one.
    assert!(
        stdout.contains("[admin_write]"),
        "a flagged row must name its reason, so routine admin activity is \
         distinguishable from a detection signal: {stdout}"
    );
    assert!(
        !stdout.contains(" ALARM"),
        "the bare ALARM marker collapses a routine admin write and a real anomaly into \
         one word: {stdout}"
    );
    // POSITIVE ARM: an implementation printing nothing at all would satisfy the
    // assertions above. The row itself has to be there.
    assert!(
        stdout.contains("apikey:one"),
        "the entry for the credential must be listed: {stdout}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// A refused verb must not advise a remedy that does not exist for it.
///
/// `rotate-master-key` and `bootstrap` have no admin op, so they can only run offline.
/// The lease refusal used to advise `--subc` for every verb -- following it lands on
/// the identical error, and an operator reasonably concludes the vault is broken. For
/// rotate that happens DURING A KEY COMPROMISE, which is the worst possible moment to
/// be sent through a door that is not there.
///
/// The two arms are asserted together because the fix is a discrimination, not a
/// wording change: making both say "offline only" would pass the first assertion and
/// break every mutation, which really can be committed through the running daemon.
#[test]
fn a_lease_refusal_advises_only_a_remedy_that_exists_for_that_verb() {
    let root = tmp_root("refusal-remedy");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };
    assert!(run(&["bootstrap"]).status.success());

    // Hold the lease exactly as the running daemon does.
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let _lease = open_sqlite(&descriptor).expect("take the lease as the daemon would");

    // NO ROUTE PATH: must say so, and must not point at --subc.
    let rotate = run(&["rotate-master-key"]);
    let rotate_err = String::from_utf8_lossy(&rotate.stderr);
    assert!(!rotate.status.success(), "rotate must refuse under a lease");
    assert!(
        rotate_err.contains("no route path"),
        "rotate has no admin op and must say so: {rotate_err}"
    );
    assert!(
        rotate_err.contains("--subc will NOT help"),
        "the refusal must rule out the remedy an operator would otherwise try: \
         {rotate_err}"
    );

    // ROUTE PATH EXISTS: the mutation arm must still offer --subc. Without this, a
    // "fix" that told every verb to go offline would pass the assertions above while
    // removing the zero-downtime path that 11 of 13 write verbs depend on.
    let put = run(&[
        "put",
        "--id",
        "apikey:one",
        "--payload-file",
        &payload_file("secret"),
    ]);
    let put_err = String::from_utf8_lossy(&put.stderr);
    assert!(
        !put.status.success(),
        "an offline put must refuse under a lease"
    );
    assert!(
        put_err.contains("--subc <connection-file>"),
        "a mutation CAN be committed through the running daemon, and the refusal must \
         say so: {put_err}"
    );
    assert!(
        !put_err.contains("no route path"),
        "a mutation must not be described as offline-only: {put_err}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `events` discloses that older rows were discarded, rather than presenting a trimmed
/// window as the whole history.
///
/// The per-credential cap is enforced by a silent DELETE, which is right -- an unbounded
/// diagnostic table on a path a hostile consumer can drive is a disk-exhaustion lever.
/// But it leaves a reader unable to tell "this is everything that happened" from "this
/// is what survived", and those close an investigation in opposite directions: the first
/// says the cause is not here, the second says the evidence is gone.
///
/// A peer hit the same shape tonight in a retention job that pruned 125,000 rows and
/// advanced a tamper-evident seal while logging only on error -- a successful first run
/// and a dead worker were indistinguishable.
#[test]
fn events_discloses_that_the_retention_cap_discarded_older_rows() {
    let root = tmp_root("events-cap");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };
    assert!(run(&["bootstrap"]).status.success());

    // NEGATIVE CONTROL, and it must be a credential WITH events but BELOW the cap.
    //
    // My first version used an EMPTY table, and a mutation that always warns survived
    // it: GROUP BY over zero rows returns nothing whatever the HAVING clause says, so
    // the control could not distinguish a correct check from one that fires
    // unconditionally. An empty-input control tests the input, not the predicate.

    // Alternate statuses to force separate rows past the cap. A flood of identical
    // reports must not count toward the cap more than once.
    {
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let raw = open_sqlite(&descriptor).expect("open");
        // bootstrap provisioned the KEY; the schema arrives on first open by the daemon
        // or CLI, so migrate before opening the vault here.
        credentials_core::store::EncryptedStore::migrate(&raw).expect("migrate");
        let key = credentials_core::resolver::resolve(
            &credentials_core::resolver::ResolverConfig {
                data_dir: data_dir.clone(),
                source: credentials_core::resolver::KeySource::OperatorPath {
                    path: key_path.clone(),
                },
            },
            None,
        )
        .expect("resolve");
        let store = credentials_core::store::EncryptedStore::open(raw, key).expect("vault");
        let rec = credentials_core::record::VaultRecord::new_static(
            credentials_core::record::CredentialKind::ApiKey,
            "test",
            b"secret".to_vec(),
            None,
        );
        store.create("apikey:flooded", &rec).expect("seed");
        // The below-cap sibling: it must NOT appear in the notice.
        store
            .create("apikey:quiet", &rec)
            .expect("seed the quiet one");
        for _ in 0..3 {
            store
                .record_auth_event(
                    "apikey:quiet",
                    credentials_core::store::AuthObservation {
                        kind: "consumer_report",
                        provider_status: Some(401),
                        detail: None,
                        reporter_source: None,
                        principal: None,
                    },
                    Some(1),
                )
                .expect("record a below-cap event");
        }
        for n in 0..(credentials_core::store::AUTH_EVENTS_PER_CREDENTIAL + 5) {
            store
                .record_auth_event(
                    "apikey:flooded",
                    credentials_core::store::AuthObservation {
                        kind: "consumer_report",
                        provider_status: Some(if n % 2 == 0 { 401 } else { 403 }),
                        detail: None,
                        reporter_source: None,
                        principal: None,
                    },
                    Some(1),
                )
                .expect("record an event");
        }
    }

    let out = run(&["events"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "events must succeed: {stdout}");
    assert!(
        stdout.contains("retention cap"),
        "a credential at the cap must be disclosed, so a trimmed window is not read as \
         the whole history: {stdout}"
    );
    // THE CONTROL THAT DISCRIMINATES: a credential with events but below the cap must
    // NOT be named. A check that fires unconditionally passes every other assertion.
    assert!(
        !stdout.contains("apikey:quiet"),
        "a credential below the cap must not be reported as having lost history -- a \
         notice that names everything tells an operator nothing: {stdout}"
    );
    assert!(
        stdout.contains("apikey:flooded"),
        "the notice must NAME which credential lost history -- 'some rows were \
         discarded' does not tell an operator whether it was the one they are \
         investigating: {stdout}"
    );

    let db = rusqlite::Connection::open(data_dir.join("store.db")).unwrap();
    db.execute(
        "UPDATE auth_events SET ts_ms = 15000000, last_seen_ms = 19500000 WHERE credential_id = 'apikey:quiet'",
        [],
    ).unwrap();
    let out = run(&["events", "--limit", "100"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "events must succeed: {stdout}");
    let quiet: Vec<_> = stdout
        .lines()
        .filter(|line| line.contains("apikey:quiet"))
        .collect();
    assert_eq!(quiet.len(), 1);
    assert!(
        quiet[0].ends_with("(3 times, 1970-01-01 04:10:00 to 1970-01-01 05:25:00)"),
        "{}",
        quiet[0]
    );
    assert!(
        stdout
            .lines()
            .any(|line| line.contains("apikey:flooded") && line.ends_with("applied=no")),
        "{stdout}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `usable` must not promise a refresh that the state makes unreachable.
///
/// An expired access token on an ACTIVE record genuinely does refresh on the next
/// get -- that is the routine state of a healthy credential. On a NEEDS_REAUTH
/// record the same material is inert: `EncryptedStore::get` refuses at the state
/// check, before decrypting and long before the engine could attempt a refresh.
/// There is no next get.
///
/// The old line said "refreshes on next get" for both, which is true of the MATERIAL
/// and false of the RECORD -- and it invites an operator to wait for a recovery that
/// cannot arrive. Live instance: one login read that way for five hours
/// while three sibling accounts refreshed normally around it.
///
/// Both arms asserted together, because the fix is a discrimination: making every
/// expired row say "unreachable" would satisfy the first assertion and lie about
/// every healthy credential in the vault.
#[test]
fn usable_does_not_promise_a_refresh_the_state_makes_unreachable() {
    let root = tmp_root("usable-unreachable");
    let data_dir = root.join("vault");
    let key_path = root.join("keys").join("master.key");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(key_path.parent().unwrap()).unwrap();

    let run = |args: &[&str]| -> std::process::Output {
        let mut c = cli();
        c.args(args)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--key-path")
            .arg(&key_path);
        c.output().expect("run ck-auth")
    };
    assert!(run(&["bootstrap"]).status.success());

    // Two OAuth records with EXPIRED access tokens and live refresh material. They
    // differ only in state, which is the whole point.
    {
        let descriptor = StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: data_dir.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let raw = open_sqlite(&descriptor).expect("open");
        credentials_core::store::EncryptedStore::migrate(&raw).expect("migrate");
        let key = credentials_core::resolver::resolve(
            &credentials_core::resolver::ResolverConfig {
                data_dir: data_dir.clone(),
                source: credentials_core::resolver::KeySource::OperatorPath {
                    path: key_path.clone(),
                },
            },
            None,
        )
        .expect("resolve");
        let store = credentials_core::store::EncryptedStore::open(raw, key).expect("vault");

        let expired_at = chrono_now_ms() - 60_000;
        for id in ["oauth:healthy", "oauth:dead"] {
            let rec = credentials_core::record::VaultRecord::new_oauth(
                "test",
                "anthropic",
                credentials_core::oauth::OAuthCredential {
                    access_token: "stale".to_string().into(),
                    refresh_token: "live-refresh-material".to_string().into(),
                    expires_at_ms: Some(expired_at),
                    token_url: "https://example.invalid/token".into(),
                    client_id: None,
                    client_secret: None,
                    mcp_token_auth: None,
                    service_resource: None,
                    scopes: Vec::new(),
                },
                b"stale".to_vec(),
            );
            store.create(id, &rec).expect("seed");
        }
        // Only the second is marked dead, exactly as a consumer report would.
        store
            .invalidate_if_version_audited(
                "oauth:dead",
                1,
                credentials_core::audit::AuditCtx::admin(
                    credentials_core::audit::AuditOp::ReportAuthFailure,
                ),
            )
            .expect("mark needs_reauth");
    }

    let out = run(&["usable"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "usable must succeed: {stdout}");

    let dead_line = stdout
        .lines()
        .find(|l| l.contains("oauth:dead"))
        .unwrap_or_else(|| panic!("no line for the dead credential: {stdout}"));
    assert!(
        dead_line.contains("UNREACHABLE"),
        "a needs_reauth record must not promise a refresh that get() refuses before \
         reaching: {dead_line}"
    );

    // THE ARM THAT KEEPS IT HONEST: an active expired record still promises the
    // refresh, because it genuinely happens.
    let healthy_line = stdout
        .lines()
        .find(|l| l.contains("oauth:healthy"))
        .unwrap_or_else(|| panic!("no line for the healthy credential: {stdout}"));
    assert!(
        healthy_line.contains("refreshes on next get"),
        "an ACTIVE expired record is the routine state of a healthy credential and \
         must still say it refreshes: {healthy_line}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

fn chrono_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64
}

/// The temp-dir connection file is discovered, and ambiguity refuses rather than guesses.
///
/// subc writes `<temp>/subc-<user-token>.connection.json` when `XDG_RUNTIME_DIR` is
/// unset -- which is STOCK MACOS, so this is the default arrangement there rather
/// than an edge case. A CLI that misses it does not fail loudly: it concludes no
/// daemon is running, takes the offline path, hits the single-writer lease, and
/// tells the operator to STOP THE DAEMON -- naming the one remedy they should not
/// use, while never mentioning the `--subc` route that would have worked. Reported
/// from a real box (claustrum#3).
///
/// Drives the DEFAULT path deliberately: auto-discovery is scoped to a defaulted
/// `--data-dir`, because an explicit vault dir means "this vault" and a discovered
/// daemon may serve a different one. So the probe overrides HOME/XDG_DATA_HOME to
/// move the default derivation into a throwaway tree rather than passing --data-dir,
/// which would disable the very thing under test.
#[test]
fn a_temp_dir_connection_file_is_found_and_ambiguity_refuses() {
    let root = std::env::temp_dir().join(format!(
        "ck-disco-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let tmp = root.join("tmp");
    let home = root.join("home");
    std::fs::create_dir_all(&tmp).expect("tmp");
    std::fs::create_dir_all(&home).expect("home");

    // std::env::temp_dir() reads TMPDIR on unix and TMP/TEMP on Windows, so all
    // three must be set or the probe silently scans the REAL temp dir -- which
    // finds nothing, attempts no route, and fails for a reason that has nothing to
    // do with the code under test.
    let point_at_probe_dirs = |cmd: &mut std::process::Command| {
        cmd.env("TMPDIR", &tmp)
            .env("TMP", &tmp)
            .env("TEMP", &tmp)
            .env("HOME", &home)
            .env("XDG_DATA_HOME", home.join("share"))
            .env_remove("XDG_RUNTIME_DIR");
    };

    // --key-path, NOT CK_MASTER_KEY_PATH: that env var is the DAEMON's override,
    // and parse_global takes the FLAG only. Passing the env var leaves the CLI on
    // the keychain backend, where the outcome depends on whether the platform has a
    // keychain binary at all rather than on discovery. (--key-path is safe here
    // because only an explicit --data-dir disables auto-discovery.)
    let run = |key: Option<&std::path::Path>| -> String {
        let mut cmd = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        cmd.arg("list");
        if let Some(k) = key {
            cmd.arg("--key-path").arg(k);
        }
        point_at_probe_dirs(&mut cmd);
        let out = cmd.output().expect("run list");
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    };

    // A REAL vault in the default location, so `list` gets past key resolution and
    // the route attempt is reachable. Without this the one-candidate and
    // no-candidate paths produce byte-identical output ("no master key has been
    // provisioned") and the assertion below proves nothing -- measured, not assumed.
    let key_path = root.join("master.key");
    let mut boot = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
    boot.arg("bootstrap").arg("--key-path").arg(&key_path);
    point_at_probe_dirs(&mut boot);
    let bootstrap = boot.output().expect("bootstrap");
    assert!(
        bootstrap.status.success(),
        "probe vault must bootstrap: {}",
        String::from_utf8_lossy(&bootstrap.stderr)
    );

    // NO candidate: nothing is discovered, so no route is attempted at all.
    let none_found = run(Some(key_path.as_path()));
    assert!(
        !none_found.contains("no live module"),
        "with no connection file anywhere, the CLI must not attempt a route: {none_found}"
    );

    // ONE candidate: discovered, so a route IS attempted -- and fails, because the
    // file is a stub. The attempt is the observable difference, and it is what the
    // temp-dir arm exists to produce.
    // NON-NUMERIC TOKENS, DELIBERATELY. On unix `user_connection_token` is the real
    // uid, so a numeric fixture name lives in the SAME NAMESPACE as a real one: this
    // test used `subc-1000`/`subc-1001` and went green on macOS (uid 501) while
    // failing on the ubuntu runner, whose uid IS one of them -- the CLI matched its
    // own derived name and correctly stopped refusing. A non-numeric token cannot be
    // a uid, so these two are provably other users on every unix host.
    std::fs::write(tmp.join("subc-otheruser.connection.json"), "{}").expect("write one");
    let single = run(Some(key_path.as_path()));
    assert!(
        single.contains("no live module"),
        "one candidate must be DISCOVERED and routed to (the stub then fails, which \
         is the observable proof the arm ran): {single}"
    );
    assert!(
        !single.contains("not guessing which daemon is yours"),
        "exactly one candidate must be used rather than refused: {single}"
    );

    // TWO candidates: refuse and name them. On a shared temp dir the token exists
    // precisely so different OS users do not collide, so two files mean two users --
    // picking one could point an admin op at another user's daemon.
    std::fs::write(tmp.join("subc-thirduser.connection.json"), "{}").expect("write two");
    let ambiguous = run(Some(key_path.as_path()));
    assert!(
        ambiguous.contains("not guessing which daemon is yours"),
        "two candidates must REFUSE rather than pick one: {ambiguous}"
    );
    assert!(
        ambiguous.contains("subc-otheruser.connection.json")
            && ambiguous.contains("subc-thirduser.connection.json"),
        "the refusal must name both so --subc can be chosen: {ambiguous}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

/// `ck auth usable` reports a static record's AGE from the store's plaintext
/// updated_at_ms, end to end against a real store.
///
/// The failure this exists for is a WRONG COLUMN INDEX in the scan's row mapping.
/// `updated_at_ms` and `record_version` are both i64, so reading the wrong one
/// compiles, runs, and renders a plausible-looking age: version 1 read as a
/// millisecond timestamp is 1970, i.e. "written 20000d ago". No unit test on the
/// predicate can see that, because the predicate never touches the query.
///
/// So a record written seconds ago must report 0 days -- a value only the right column
/// can produce.
#[test]
fn usable_reports_a_static_records_age_from_the_stores_own_timestamp() {
    let root = tmp_root("age-probe");
    let data = root.join("vault");
    let key = root.join("master.key");
    std::fs::create_dir_all(&data).expect("data dir");

    let run = |args: &[&str]| -> std::process::Output {
        let mut cmd = cli();
        cmd.args(args)
            .arg("--data-dir")
            .arg(&data)
            .arg("--key-path")
            .arg(&key)
            .output()
            .expect("run ck-auth")
    };

    assert!(run(&["bootstrap"]).status.success(), "bootstrap");

    let payload = root.join("p.txt");
    std::fs::write(&payload, "probe-key").expect("payload");
    let put = run(&[
        "put",
        "--id",
        "apikey:age-probe",
        "--payload-file",
        payload.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "put: {}",
        String::from_utf8_lossy(&put.stderr)
    );

    let out = run(&["usable"]);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let line = text
        .lines()
        .find(|l| l.contains("apikey:age-probe"))
        .unwrap_or_else(|| panic!("no row for the probe credential in:\n{text}"));

    assert!(
        line.contains("written 0d ago"),
        "a record written seconds ago must report 0 days. Any other number means the \
         scan read the wrong column -- record_version is also i64, and as a millisecond \
         timestamp it lands in 1970. Got: {line}"
    );
}

/// Equal write ages have opposite operational meanings for an API key and a session
/// cookie. The cookie row must make that staleness interpretation visible without
/// inventing a lifetime threshold.
#[test]
fn usable_distinguishes_a_cookie_age_from_an_api_key_age() {
    let root = tmp_root("cookie-usable");
    let data = root.join("vault");
    let key = root.join("master.key");
    std::fs::create_dir_all(&data).expect("data dir");

    let run = |args: &[&str]| -> std::process::Output {
        let mut command = cli();
        command
            .args(args)
            .arg("--data-dir")
            .arg(&data)
            .arg("--key-path")
            .arg(&key)
            .output()
            .expect("run ck-auth")
    };

    assert!(run(&["bootstrap"]).status.success(), "bootstrap");
    assert!(
        run(&[
            "put",
            "--id",
            "apikey:age-compare",
            "--payload-file",
            &payload_file("same-age")
        ])
        .status
        .success(),
        "put API key"
    );
    let cookie_file = root.join("cookie.txt");
    std::fs::write(&cookie_file, b"session=same-age; ending=%").expect("write cookie");
    assert!(
        run(&[
            "put",
            "--id",
            "cookie:cursor.com",
            "--payload-file",
            cookie_file.to_str().expect("utf8 path"),
        ])
        .status
        .success(),
        "put cookie"
    );

    let out = run(&["usable"]);
    assert!(
        out.status.success(),
        "usable: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let api = text
        .lines()
        .find(|line| line.contains("apikey:age-compare"))
        .unwrap_or_else(|| panic!("missing API-key row in:\n{text}"));
    let cookie = text
        .lines()
        .find(|line| line.contains("cookie:cursor.com"))
        .unwrap_or_else(|| panic!("missing cookie row in:\n{text}"));

    assert!(
        api.contains("static") && api.contains("written 0d ago"),
        "API-key age is neutral inventory: {api}"
    );
    assert!(
        cookie.contains("cookie")
            && cookie.contains("session cookie")
            && cookie.contains("captured 0d ago")
            && cookie.contains("staleness signal"),
        "cookie age must be rendered as a staleness signal: {cookie}"
    );
    assert_ne!(
        api, cookie,
        "identical ages must render as different credential kinds"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn hash_revoke_cli_stops_a_previously_resolving_handle() {
    use credentials_core::resolver::{KeySource, ResolverConfig};
    let vault = GrantCliVault::new("hash-revoke");
    vault.bootstrap();
    assert!(vault
        .run(&[
            "put",
            "--id",
            "apikey:hash",
            "--payload-file",
            &payload_file("secret")
        ])
        .status
        .success());
    let minted = vault.run(&["mint-handle", "--id", "apikey:hash"]);
    assert!(minted.status.success());
    let raw = String::from_utf8(minted.stdout).unwrap().trim().to_owned();
    assert!(String::from_utf8_lossy(&minted.stderr)
        .lines()
        .any(|line| line == "revoke with: ck auth revoke-handle --handle <handle>"));
    assert!(!String::from_utf8_lossy(&minted.stderr).contains(&raw));
    let hash = credentials_core::store::handle_hash(&raw);
    let open = || {
        let key = credentials_core::resolver::resolve(
            &ResolverConfig {
                data_dir: vault.data_dir.clone(),
                source: KeySource::OperatorPath {
                    path: vault.key_path.clone(),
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
                path: vault
                    .data_dir
                    .join("store.db")
                    .to_string_lossy()
                    .into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::open(sqlite, key).unwrap()
    };
    assert_eq!(open().resolve_handle(&raw).unwrap(), "apikey:hash");
    let revoked = vault.run(&["revoke-handle", "--hash", &hash]);
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    assert!(String::from_utf8_lossy(&revoked.stdout)
        .contains("revoked handle for apikey:hash via --hash"));
    assert!(matches!(
        open().resolve_handle(&raw),
        Err(credentials_core::store::StoreOpError::NotFound)
    ));
    // A revoke that matched nothing must fail, with its own exit code, so a script never
    // goes on as if the handle were gone.
    let repeat = vault.run(&["revoke-handle", "--hash", &hash]);
    assert_eq!(
        repeat.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&repeat.stderr)
    );
    assert!(String::from_utf8_lossy(&repeat.stderr)
        .contains("no live handle matched that value; nothing changed."));
    assert!(!String::from_utf8_lossy(&repeat.stdout).contains("revoked handle"));
}

#[test]
fn hash_revoke_cli_refuses_ambiguous_missing_and_malformed_forms_before_opening_vault() {
    let vault = GrantCliVault::new("hash-revoke-usage");
    let hash = "a".repeat(64);
    let short = "a".repeat(63);
    let uppercase = "A".repeat(64);
    for args in [
        vec!["revoke-handle", "--handle", "ckh_raw", "--hash", &hash],
        vec!["revoke-handle"],
        vec!["revoke-handle", "--hash", &short],
        vec!["revoke-handle", "--hash", &uppercase],
    ] {
        let out = vault.run(&args);
        assert!(!out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("exactly one of --handle <raw> or --hash <hex> (64 lowercase hex)"),
            "{err}"
        );
        assert!(!vault.data_dir.join("store.db").exists());
        assert!(!vault.key_path.exists());
    }
}

// Check the rendered pages, not their source literals: Rust string continuations can
// silently eat table indentation. Collect violations so a misplaced flag reports both
// the missing table entry and the prose leak in the same run, with the verb named.
#[test]
fn every_verb_help_uses_a_flags_table_and_notes_layout() {
    let output = cli().arg("help").output().expect("top-level help");
    assert!(output.status.success());
    let top = String::from_utf8(output.stdout).expect("UTF-8 help");
    let verbs: Vec<&str> = top
        .lines()
        .skip_while(|line| *line != "verbs:")
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .map(|line| line.split_whitespace().next().expect("verb"))
        .collect();
    // This is an anti-narrowing floor for the rendered verb-table scan, not a
    // budget for verbs: it equals the number of verbs `ck auth help` lists.
    assert_eq!(
        verbs.len(),
        54,
        "the rendered verb-table scan must include every verb"
    );
    assert!(verbs.contains(&"public-key"));
    assert!(verbs.contains(&"this-computer-only"));
    assert!(verbs.contains(&"recover"));
    assert!(verbs.contains(&"sync"));
    assert!(accepted_help_flags("login").contains(&"--no-browser".to_string()));
    assert!(accepted_help_flags("revoke-handle").contains(&"--hash".to_string()));
    let mut violations = Vec::new();
    // Derive the value-taking globals from the hoister, where the parser defines
    // which flags may precede the verb. Version exits before that parser runs.
    let src = include_str!("../../claustrum-cli/src/lib.rs");
    let hoisted = src
        .split_once("const GLOBAL_FLAGS:")
        .expect("global hoist definition")
        .1
        .split_once("= &[")
        .expect("global hoist array")
        .1
        .split_once("];")
        .expect("global hoist array end")
        .0;
    let globals: Vec<&str> = hoisted.split('"').filter(|s| s.starts_with("--")).collect();
    assert_eq!(globals.len(), 3, "global hoist extraction narrowed");
    let global_table = top
        .split_once("GLOBAL FLAGS\n")
        .map(|(_, rest)| rest.split("\n\n").next().unwrap_or(""))
        .unwrap_or("");
    assert!(!global_table.contains("--version"));
    assert!(top.contains("ck auth --version (or -V)"));
    for flag in globals {
        let count = global_table
            .lines()
            .filter(|line| {
                line.strip_prefix("  ")
                    .and_then(|rest| rest.split_whitespace().next())
                    == Some(flag)
            })
            .count();
        if count != 1 {
            violations.push(format!(
                "top-level: global table must contain {flag} exactly once"
            ));
        }
    }
    for (i, line) in top.lines().enumerate() {
        if line.chars().count() > 80 {
            violations.push(format!("top-level: line {} exceeds 80 columns", i + 1));
        }
    }
    for verb in verbs.into_iter().chain([
        "recovery-key create",
        "recovery-key import",
        "sync status",
        "sync resolve",
        "sync clear",
    ]) {
        let output = cli()
            .arg("help")
            .args(verb.split_whitespace())
            .output()
            .expect("verb help");
        assert!(output.status.success(), "help {verb} failed");
        let page = String::from_utf8(output.stdout).expect("UTF-8 help");
        let lines: Vec<&str> = page.lines().collect();
        if !lines
            .first()
            .is_some_and(|line| line.starts_with(&format!("ck auth {verb}")))
        {
            violations.push(format!("{verb}: (a) missing synopsis"));
        }
        let synopsis_end = lines
            .iter()
            .position(|line| line.is_empty())
            .unwrap_or(lines.len());
        let table_start = synopsis_end + 1;
        let table_end = lines
            .iter()
            .enumerate()
            .skip(table_start)
            .find(|(_, line)| line.is_empty())
            .map(|(i, _)| i)
            .unwrap_or(lines.len());
        let entries: Vec<&str> = lines
            .iter()
            .take(table_end)
            .skip(table_start)
            .filter_map(|line| line.strip_prefix("  --"))
            .filter(|rest| rest.starts_with(|c: char| c.is_ascii_lowercase()))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect();
        let flags = accepted_help_flags(verb);
        if !flags.is_empty() && entries.is_empty() {
            violations.push(format!("{verb}: (b) missing flags table"));
        }
        for flag in &flags {
            if !entries.contains(&flag.trim_start_matches("--")) {
                violations.push(format!("{verb}: (b) missing table entry {flag}"));
            }
        }
        for entry in &entries {
            if !flags.contains(&format!("--{entry}")) {
                violations.push(format!("{verb}: phantom table entry --{entry}"));
            }
        }
        let mut in_notes = false;
        for (i, line) in lines.iter().enumerate() {
            if line.chars().count() > 80 {
                violations.push(format!("{verb}: (c) line {} exceeds 80 columns", i + 1));
            }
            if !line.is_empty() && line.chars().all(|c| c.is_ascii_uppercase() || c == ' ') {
                in_notes = *line == "NOTES";
            }
            // The synopsis (including its continuations) necessarily names flags.
            // Only a real table's indented rows and continuations are exempt below it.
            let in_table =
                i >= table_start && i < table_end && line.starts_with("  ") && !entries.is_empty();
            if i >= synopsis_end
                && !in_table
                && !in_notes
                && line
                    .match_indices(" --")
                    .any(|(at, _)| line[at + 3..].starts_with(|c: char| c.is_ascii_lowercase()))
            {
                violations.push(format!("{verb}: (d) flag outside table/NOTES: {line}"));
            }
        }
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

#[test]
fn import_help_page_is_byte_exact_with_the_bare_picker_line() {
    let output = cli()
        .args(["help", "import"])
        .output()
        .expect("import help");
    assert!(output.status.success());
    let expected = r#"ck auth import --source <opencode|pi|gemini-cli|antigravity> --id <id>
ck auth import  pick detected accounts to import (no flags)
               --json <file> [--provider <entry>] [--adapter <adapter>]
               [--replace [--replace-account]]
               [--account-id <id>] [--email <email>] [--org-name <name>]
               [--clear-identity]

  --source <source>    which harness to read
  --id <id>            vault credential id to create
  --json <file>        required in the flag form: source file to read
  --provider <entry>   opencode/pi: pick one auth.json entry; antigravity: pick
                       an account by email or index; not used for gemini-cli
  --adapter <adapter>  override the refresh adapter the method implies
  --replace            overwrite an existing id, keeping its handles; keeps
                       prior identity only when the incoming token belongs to
                       the same account
  --replace-account    with --replace: let another account take the place of
                       the saved one. Without it, a terminal asks first
  --account-id <id>    attach non-secret account metadata; required with email
                       or org-name
  --email <email>      account email metadata
  --org-name <name>    account organization metadata
  --clear-identity     remove non-secret account metadata

SOURCES
  opencode, pi    auth.json. An apikey:<p> id imports a {type:api,key}
                  entry as a static key; an oauth id imports tokens.
  gemini-cli      ~/.gemini/oauth_creds.json, one credential
  antigravity     antigravity-accounts.json, defaults to activeIndex

NOTES
After you import a login, the other program must stop using it. OpenAI,
Anthropic and Antigravity replace a login's token at each renewal and end the
login when two programs renew it. Use `ck auth login` instead: it gives the
vault its own login. API keys can be shared.
An imported Claude login ends after about four weeks. `ck auth login` gets
one for a year.
If the login belongs to another account than the saved one, --replace asks
first. Without a terminal it changes nothing until you add --replace-account.
When media defaults are set to ask, each new key that would join the
group asks once (default No); without a terminal, skip the group.
"#;
    assert_eq!(output.stdout, expected.as_bytes());
}

#[test]
fn chat_bot_key_group_appears_in_cli_list_status_and_categories() {
    let vault = GrantCliVault::new("chat-bot-key-cli");
    vault.bootstrap();
    let id = "apikey:telegram-bot:work";
    let put = vault.run(&[
        "put",
        "--id",
        id,
        "--payload-file",
        &payload_file(&format!("000000:{}", "_".repeat(30))),
    ]);
    assert!(
        put.status.success(),
        "could not put a chat bot key: {}",
        String::from_utf8_lossy(&put.stderr)
    );
    for command in ["list", "status", "categories"] {
        let output = vault.run(&[command]);
        assert!(
            output.status.success(),
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.lines().any(|line| {
                line.split_whitespace().any(|word| word == "chat-bot")
                    && (command == "categories" || line.contains(id))
            }),
            "{command} omitted the chat-bot group: {stdout}"
        );
    }
}

#[test]
fn category_cli_lists_mutates_reclassifies_and_renders_category_grants() {
    let vault = GrantCliVault::new("category-cli");
    vault.bootstrap();
    let put = vault.run(&[
        "put",
        "--id",
        "apikey:zai",
        "--payload-file",
        &payload_file("secret"),
    ]);
    assert!(
        put.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&put.stderr)
    );
    let listed = vault.run(&["list"]);
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(listed.status.success(), "list failed: {stdout}");
    assert!(stdout.contains("CATEGORIES"));
    assert!(stdout.contains("llm-provider"));

    let set = vault.run(&["set-category", "apikey:zai", "--set", "monitoring"]);
    assert!(
        set.status.success(),
        "set-category failed: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    let listed = vault.run(&["list"]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains("monitoring"));

    let clear = vault.run(&["set-category", "apikey:zai", "--set", ""]);
    assert!(clear.status.success(), "clear failed");
    let refill = vault.run(&["reclassify", "--from-registry"]);
    assert!(
        refill.status.success(),
        "reclassify failed: {}",
        String::from_utf8_lossy(&refill.stderr)
    );
    let listed = vault.run(&["list"]);
    assert!(String::from_utf8_lossy(&listed.stdout).contains("llm-provider"));

    let grant = vault.run(&[
        "grant",
        "--principal",
        "reserved:consumer",
        "--selector-kind",
        "category",
        "--selector",
        "llm-provider",
        "--operation",
        "read",
    ]);
    assert!(
        grant.status.success(),
        "category grant failed: {}",
        String::from_utf8_lossy(&grant.stderr)
    );
    let grants = vault.run(&["grants"]);
    let stdout = String::from_utf8_lossy(&grants.stdout);
    assert!(grants.status.success(), "grants failed: {stdout}");
    assert!(stdout.contains("category"));
    assert!(stdout.contains("llm-provider"));
    assert!(!stdout.contains("category:llm-provider"));
}

/// Run `ck auth grant` for one principal/selector/operation and return (success, stdout,
/// stderr).
fn grant_on(
    vault: &GrantCliVault,
    principal: &str,
    selector_kind: &str,
    selector: &str,
    operation: &str,
) -> (bool, String, String) {
    let out = vault.run(&[
        "grant",
        "--principal",
        principal,
        "--selector-kind",
        selector_kind,
        "--selector",
        selector,
        "--operation",
        operation,
    ]);
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn put_on(vault: &GrantCliVault, id: &str) {
    let put = vault.run(&["put", "--id", id, "--payload-file", &payload_file("secret")]);
    assert!(
        put.status.success(),
        "put {id} failed: {}",
        String::from_utf8_lossy(&put.stderr)
    );
}

fn assert_unknown_enrollment_approval(name: Option<&str>) {
    let vault = GrantCliVault::new(if name.is_some() {
        "missing-enrollment-named"
    } else {
        "missing-enrollment-default"
    });
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let before = store.audit_tip().unwrap();
    let request_id = "ab".repeat(32);
    let mut args = vec!["enroll", "approve", "--request-id", &request_id];
    if let Some(name) = name {
        args.extend(["--name", name]);
    }
    // Holding the writer lease proves the CLI refuses before opening an admin writer.
    let out = vault.run(&args);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(out.stdout.is_empty(), "refusal must not print success");
    assert!(
        stderr.contains(&format!(
            "no pending request with id {request_id} on this vault"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains("60 minutes after it is proposed"),
        "{stderr}"
    );
    assert!(
        stderr.contains("vault on the computer where the consumer ran its setup"),
        "{stderr}"
    );
    assert!(stderr.contains("approve on that computer"), "{stderr}");
    assert!(
        stderr.contains("`ck auth enroll list` shows the pending ones"),
        "{stderr}"
    );
    assert!(!stderr.contains("store error"), "{stderr}");
    assert_eq!(store.audit_tip().unwrap(), before);
    let conn = rusqlite::Connection::open_with_flags(
        vault.data_dir.join("store.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let consumers: i64 = conn
        .query_row("SELECT COUNT(*) FROM enrolled_consumers", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        consumers, 0,
        "an unknown request must not create a consumer"
    );
}

#[test]
fn enrollment_regression_unknown_approval_with_name_refuses_before_admin() {
    assert_unknown_enrollment_approval(Some("consumer"));
}

#[test]
fn enrollment_regression_unknown_approval_without_name_refuses_before_admin() {
    assert_unknown_enrollment_approval(None);
}

#[test]
fn grant_refuses_an_enrolled_name_approve_cannot_accept() {
    let vault = GrantCliVault::new("grant-unapprovable-name");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    // 34 bytes, so `approve` refuses this name: it rejects any name over 32.
    let (ok, stdout, stderr) = grant_on(
        &vault,
        "enrolled:antigravity-auth-opencode-thalamus",
        "category",
        "llm-provider",
        "read",
    );
    assert!(!ok, "an unapprovable name must refuse:\n{stdout}");
    assert!(
        stderr.contains("is not one `enroll approve` accepts"),
        "{stderr}"
    );
    assert!(stderr.contains("2 to 32"), "{stderr}");
    let grants = open_leased_store(&vault.data_dir, &vault.key_path)
        .list_read_grants()
        .unwrap();
    assert!(grants.is_empty(), "nothing may be created: {grants:?}");
}

#[test]
fn enrollment_regression_grant_warns_for_an_unenrolled_name_and_can_be_revoked() {
    let vault = GrantCliVault::new("grant-unenrolled-name");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    let (ok, stdout, stderr) = grant_on(
        &vault,
        "enrolled:future-consumer",
        "category",
        "llm-provider",
        "read",
    );
    assert!(ok, "{stderr}");
    assert!(stdout.contains("reaches 1 credential"), "{stdout}");
    assert!(
        stderr.contains("warning: no live enrollment holds the name 'future-consumer'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("nothing can use this grant now"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "Approval under exactly this name requires --keep-grants to explicitly inherit it"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "ck auth revoke-grant --principal enrolled:future-consumer \
                         --selector-kind category --selector 'llm-provider' --operation read"
        ),
        "{stderr}"
    );
    let grants = open_leased_store(&vault.data_dir, &vault.key_path)
        .list_read_grants()
        .unwrap();
    assert_eq!(grants.len(), 1);
    let grant = &grants[0];
    assert_eq!(
        (
            grant.principal_kind.as_str(),
            grant.principal_id.as_str(),
            grant.selector_kind.as_str(),
            grant.selector.as_str(),
            grant.operation.as_str(),
        ),
        (
            "enrolled",
            "future-consumer",
            "category",
            "llm-provider",
            "read"
        )
    );
    let revoke = vault.run(&[
        "revoke-grant",
        "--principal",
        "enrolled:future-consumer",
        "--selector-kind",
        "category",
        "--selector",
        "llm-provider",
        "--operation",
        "read",
    ]);
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert!(open_leased_store(&vault.data_dir, &vault.key_path)
        .list_read_grants()
        .unwrap()
        .is_empty());
}

#[test]
fn enrollment_regression_grant_does_not_warn_for_a_live_name_but_warns_after_revoke() {
    let vault = GrantCliVault::new("grant-live-name");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let secret = "ac".repeat(32);
        let proposal = store
            .propose_enrollment(
                "consumer",
                &credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap(),
            )
            .unwrap();
        store
            .approve_enrollment(&proposal.request_id, "consumer", "operator")
            .unwrap();
        store
            .poll_enrollment(&proposal.request_id, &secret)
            .unwrap();
    }
    let (ok, _, stderr) = grant_on(&vault, "enrolled:consumer", "exact", "apikey:zai", "read");
    assert!(ok, "{stderr}");
    assert!(!stderr.contains("warning"), "{stderr}");
    open_leased_store(&vault.data_dir, &vault.key_path)
        .revoke_enrollment("consumer", "operator")
        .unwrap();
    let (ok, stdout, stderr) = grant_on(&vault, "enrolled:consumer", "exact", "apikey:zai", "read");
    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("granted enrolled:consumer read exact:apikey:zai"),
        "{stdout}"
    );
    assert!(!stdout.contains("already granted"), "{stdout}");
    assert!(
        stderr.contains("no live enrollment holds the name 'consumer'"),
        "{stderr}"
    );
}

#[test]
fn enrollment_regression_grant_does_not_warn_for_a_reserved_principal() {
    let vault = GrantCliVault::new("grant-reserved-name");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    let (ok, _, stderr) = grant_on(&vault, "reserved:consumer", "exact", "apikey:zai", "read");
    assert!(ok, "{stderr}");
    assert!(!stderr.contains("warning"), "{stderr}");
}

#[test]
fn enrollment_regression_retained_grants_require_flag_and_revoke_lists_removed_grants() {
    let vault = GrantCliVault::new("enrollment-retained-grants-cli");
    vault.bootstrap();
    let request = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let secret = "ac".repeat(32);
        store
            .propose_enrollment(
                "proposed-name",
                &credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap(),
            )
            .unwrap()
    };
    for (selector_kind, selector, operation) in [
        ("category", "llm-provider", "list"),
        ("exact", "apikey:zai", "read"),
    ] {
        let (ok, _, stderr) = grant_on(
            &vault,
            "enrolled:consumer",
            selector_kind,
            selector,
            operation,
        );
        assert!(ok, "{stderr}");
    }
    let approve = [
        "enroll",
        "approve",
        "--request-id",
        &request.request_id,
        "--name",
        "consumer",
    ];
    {
        // The retained-grant refusal must happen even when another writer holds the lease.
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let audit = store.audit_tip().unwrap();
        let refused = vault.run(&approve);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "approval must require consent");
        assert!(refused.stdout.is_empty());
        assert!(
            stderr.contains("existing grant enrolled:consumer list category:llm-provider"),
            "{stderr}"
        );
        assert!(
            stderr.contains("existing grant enrolled:consumer read exact:apikey:zai"),
            "{stderr}"
        );
        assert!(stderr.contains("revoke-grant"), "{stderr}");
        assert!(stderr.contains("--keep-grants"), "{stderr}");
        assert_eq!(store.audit_tip().unwrap(), audit);
    }
    let mut explicit = approve.to_vec();
    explicit.push("--keep-grants");
    let approved = vault.run(&explicit);
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    assert!(String::from_utf8_lossy(&approved.stdout).contains("as enrolled:consumer"));
    let revoked = vault.run(&["enroll", "revoke", "--name", "consumer"]);
    let stdout = String::from_utf8_lossy(&revoked.stdout);
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
    assert_eq!(stdout, "revoked enrolled:consumer\nrevoked grant enrolled:consumer list category:llm-provider\nrevoked grant enrolled:consumer read exact:apikey:zai\n");
    assert!(open_leased_store(&vault.data_dir, &vault.key_path)
        .list_read_grants()
        .unwrap()
        .is_empty());
}

#[test]
fn enrollment_default_display_name_cli_stored_label_wins_and_clear_restores_default() {
    let vault = GrantCliVault::new("enrollment-default-display-name");
    vault.bootstrap();
    let name = "anthropic-auth-pi";
    let request = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        store.propose_enrollment(name, &"a".repeat(64)).unwrap()
    };
    let approved = vault.run(&["enroll", "approve", "--request-id", &request.request_id]);
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    assert!(!String::from_utf8_lossy(&approved.stdout).contains("display name:"));

    for (index, stored) in [None, Some("My Claude"), None].into_iter().enumerate() {
        if let Some(label) = stored {
            let labelled = vault.run(&["enroll", "label", "--name", name, "--display-name", label]);
            assert!(
                labelled.status.success(),
                "{}",
                String::from_utf8_lossy(&labelled.stderr)
            );
        } else if index > 0 {
            let cleared = vault.run(&["enroll", "label", "--name", name, "--clear"]);
            assert!(
                cleared.status.success(),
                "{}",
                String::from_utf8_lossy(&cleared.stderr)
            );
        }
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let before =
            credentials_core::store::list_enrollments_read_only(&vault.data_dir.join("store.db"))
                .unwrap();
        assert_eq!(before[0].display_name.as_deref(), stored);
        let tip = store.audit_tip().unwrap();
        let listed = vault.run(&["enroll", "list"]);
        assert!(
            listed.status.success(),
            "{}",
            String::from_utf8_lossy(&listed.stderr)
        );
        let stdout = String::from_utf8_lossy(&listed.stdout);
        let expected = stored.unwrap_or("Claude sign-in for Pi");
        assert!(
            stdout.contains(&format!("display name: \"{expected}\"")),
            "{stdout}"
        );
        assert_eq!(
            credentials_core::store::list_enrollments_read_only(&vault.data_dir.join("store.db"))
                .unwrap(),
            before
        );
        assert_eq!(store.audit_tip().unwrap(), tip);
    }
}

#[test]
fn enrollment_default_display_name_cli_omits_pending_and_similar_names() {
    let vault = GrantCliVault::new("enrollment-default-exact-name");
    vault.bootstrap();
    for name in [
        "anthropic-auth-pi",
        "openai-auth-opencode-x",
        "xopenai-auth-opencode",
    ] {
        let request = {
            let store = open_leased_store(&vault.data_dir, &vault.key_path);
            store.propose_enrollment(name, &"a".repeat(64)).unwrap()
        };
        let listed = vault.run(&["enroll", "list"]);
        assert!(listed.status.success());
        let stdout = String::from_utf8_lossy(&listed.stdout);
        let pending = stdout
            .lines()
            .find(|line| line.contains(&request.request_id))
            .unwrap();
        assert!(pending.contains("pending"), "{pending}");
        assert!(!pending.contains("display name:"), "{pending}");
        let approved = vault.run(&["enroll", "approve", "--request-id", &request.request_id]);
        assert!(
            approved.status.success(),
            "{}",
            String::from_utf8_lossy(&approved.stderr)
        );
        if name != "anthropic-auth-pi" {
            let listed = vault.run(&["enroll", "list"]);
            assert!(listed.status.success());
            let stdout = String::from_utf8_lossy(&listed.stdout);
            let row = stdout.lines().find(|line| line.starts_with(name)).unwrap();
            assert!(!row.contains("display name:"), "{row}");
        }
    }
}

#[test]
fn enrollment_label_cli_sets_lists_and_clears_approved_name() {
    let vault = GrantCliVault::new("enrollment-label-command");
    vault.bootstrap();
    let request = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        store.propose_enrollment("plugin", &"a".repeat(64)).unwrap()
    };
    let approved = vault.run(&["enroll", "approve", "--request-id", &request.request_id]);
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let listed = vault.run(&["enroll", "list"]);
    assert!(listed.status.success());
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("display name:"));
    let label = "  Person's \\\"plugin\\\"  ";
    for (value, changed) in [(label, true), (label.trim(), false)] {
        let labelled = vault.run(&[
            "enroll",
            "label",
            "--name",
            "plugin",
            "--display-name",
            value,
        ]);
        assert!(
            labelled.status.success(),
            "{}",
            String::from_utf8_lossy(&labelled.stderr)
        );
        let stdout = String::from_utf8_lossy(&labelled.stdout);
        assert!(stdout.contains("enrolled:plugin"), "{stdout}");
        assert!(
            stdout.contains(&format!(
                "display name: \"{}\"",
                label.trim().escape_debug()
            )),
            "{stdout}"
        );
        assert_eq!(stdout.contains("nothing changed"), !changed);
        let listed = vault.run(&["enroll", "list"]);
        assert!(listed.status.success());
        assert!(String::from_utf8_lossy(&listed.stdout).contains(&format!(
            "display name: \"{}\"",
            label.trim().escape_debug()
        )));
    }
    for flags in [vec![], vec!["--clear", "--display-name", "Name"]] {
        let mut args = vec!["enroll", "label", "--name", "plugin"];
        args.extend(flags);
        let refused = vault.run(&args);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("exactly one"));
    }
    for invalid in ["".to_string(), "a\u{202e}b".into(), "x".repeat(41)] {
        let refused = vault.run(&[
            "enroll",
            "label",
            "--name",
            "plugin",
            "--display-name",
            &invalid,
        ]);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr).contains("invalid_params"));
    }
    for changed in [true, false] {
        let cleared = vault.run(&["enroll", "label", "--name", "plugin", "--clear"]);
        assert!(
            cleared.status.success(),
            "{}",
            String::from_utf8_lossy(&cleared.stderr)
        );
        let stdout = String::from_utf8_lossy(&cleared.stdout);
        assert!(stdout.contains("enrolled:plugin display name cleared"));
        assert_eq!(stdout.contains("nothing changed"), !changed);
    }
    let listed = vault.run(&["enroll", "list"]);
    assert!(listed.status.success());
    assert!(!String::from_utf8_lossy(&listed.stdout).contains("display name:"));
    let revoked = vault.run(&["enroll", "revoke", "--name", "plugin"]);
    assert!(revoked.status.success());
    for name in ["unknown", "plugin"] {
        let refused = vault.run(&["enroll", "label", "--name", name, "--clear"]);
        assert!(!refused.status.success());
        assert!(String::from_utf8_lossy(&refused.stderr)
            .contains(&format!("no live enrollment named {name}")));
    }
}

#[test]
fn enrollment_requested_grants_approval_uses_only_first_proposal_after_every_resume_path() {
    use serde_json::json;
    let vault = GrantCliVault::new("enrollment-requested-grants-first");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    assert!(vault
        .run(&["set-category", "apikey:zai", "--set", ""])
        .status
        .success());
    let first: Vec<credentials_core::enrollment::RequestedGrant> = serde_json::from_value(json!([
        {"selector":{"category":"llm-provider"},"operation":"read"},
        {"selector":{"exact":"apikey:zai"},"operation":"list"}
    ]))
    .unwrap();
    let wider =
        serde_json::from_value::<Vec<credentials_core::enrollment::RequestedGrant>>(json!([
            {"selector":{"category":"browser-session"},"operation":"read"},
            {"selector":{"exact":"apikey:openrouter"},"operation":"read"}
        ]))
        .unwrap();
    let request = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let secret_hash = "a".repeat(64);
        let request = store
            .propose_enrollment_with_requested_grants_by(
                None,
                "plugin",
                &secret_hash,
                None,
                Some(&first),
            )
            .unwrap();
        assert_eq!(
            store
                .propose_enrollment_with_requested_grants_by(
                    None,
                    "plugin",
                    &secret_hash,
                    Some("Later label"),
                    Some(&wider)
                )
                .unwrap(),
            request
        );
        assert_eq!(
            store
                .propose_enrollment_with_requested_grants_by(
                    None,
                    "plugin",
                    &secret_hash,
                    None,
                    None
                )
                .unwrap(),
            request
        );
        assert_eq!(
            store
                .propose_enrollment_with_display_name_by(
                    None,
                    "plugin",
                    &secret_hash,
                    Some("Another label")
                )
                .unwrap(),
            request
        );
        assert_eq!(
            store
                .propose_enrollment_by(None, "plugin", &secret_hash)
                .unwrap(),
            request
        );
        assert_eq!(
            store.propose_enrollment("plugin", &secret_hash).unwrap(),
            request
        );
        request
    };
    for output in [
        vault.run(&["enroll", "list"]),
        vault.run(&[
            "enroll",
            "approve",
            "--request-id",
            &request.request_id,
            "--grant-requested",
            "--name",
            "renamed-plugin",
        ]),
    ] {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(stdout.contains("read category:llm-provider"), "{stdout}");
        assert!(stdout.contains("list exact:apikey:zai"), "{stdout}");
        assert!(stdout.contains("reaches 0 credentials"), "{stdout}");
        assert!(stdout.contains("reaches 1 credential"), "{stdout}");
        assert!(
            stderr.contains("ck auth reclassify --from-registry"),
            "{stderr}"
        );
        assert!(!stdout.contains("browser-session"), "{stdout}");
        assert!(!stdout.contains("apikey:openrouter"), "{stdout}");
        assert!(!stdout.contains("Later label"), "{stdout}");
    }
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let grants = store.list_read_grants().unwrap();
    assert_eq!(grants.len(), 2);
    for requested in &first {
        let (kind, selector) = requested.selector.parts();
        assert!(
            grants.iter().any(|grant| grant.principal_kind == "enrolled"
                && grant.principal_id == "renamed-plugin"
                && grant.selector_kind == kind
                && grant.selector == selector
                && grant.operation == requested.operation),
            "{grants:?}"
        );
    }
    drop(store);
    let listed = vault.run(&["grants"]);
    assert!(listed.status.success());
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains("renamed-plugin"), "{stdout}");
    assert!(stdout.contains("llm-provider"), "{stdout}");
    assert!(stdout.contains("apikey:zai"), "{stdout}");
}

#[test]
fn enrollment_requested_grants_nonterminal_requires_choice_and_no_grants_skips_them() {
    use serde_json::json;
    let vault = GrantCliVault::new("enrollment-requested-grants-consent");
    vault.bootstrap();
    let requested =
        serde_json::from_value::<Vec<credentials_core::enrollment::RequestedGrant>>(json!([
            {"selector":{"category":"llm-provider"},"operation":"read"}
        ]))
        .unwrap();
    let (request, before) = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let request = store
            .propose_enrollment_with_requested_grants_by(
                None,
                "plugin",
                &"a".repeat(64),
                None,
                Some(&requested),
            )
            .unwrap();
        (request, store.audit_tip().unwrap())
    };
    for flags in [vec![], vec!["--grant-requested", "--no-grants"]] {
        let mut args = vec!["enroll", "approve", "--request-id", &request.request_id];
        args.extend(flags);
        let output = vault.run(&args);
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--grant-requested") && stderr.contains("--no-grants"),
            "{stderr}"
        );
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        assert_eq!(store.audit_tip().unwrap(), before);
        assert!(store.list_read_grants().unwrap().is_empty());
        let rows =
            credentials_core::store::list_enrollments_read_only(&vault.data_dir.join("store.db"))
                .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "pending");
    }
    let approved = vault.run(&[
        "enroll",
        "approve",
        "--request-id",
        &request.request_id,
        "--no-grants",
    ]);
    assert!(
        approved.status.success(),
        "{}",
        String::from_utf8_lossy(&approved.stderr)
    );
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    assert!(store.list_read_grants().unwrap().is_empty());
    assert_eq!(
        store.audit_tip().unwrap().unwrap().0,
        before.map_or(0, |tip| tip.0) + 1
    );
    let rows =
        credentials_core::store::list_enrollments_read_only(&vault.data_dir.join("store.db"))
            .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "plugin");
    assert_eq!(rows[0].state, "awaiting-poll");
}

#[test]
fn enrollment_display_name_cli_reviews_keeps_overrides_and_refuses_empty() {
    let vault = GrantCliVault::new("enrollment-display-names");
    vault.bootstrap();
    for (name, proposal, replacement, expected) in [
        (
            "proposed-label",
            Some("  Claude sign-in for Pi  "),
            None,
            Some("Claude sign-in for Pi"),
        ),
        (
            "override-label",
            Some("Proposal"),
            Some("  Person's choice  "),
            Some("Person's choice"),
        ),
        ("no-label", None, None, None),
    ] {
        let request = {
            let store = open_leased_store(&vault.data_dir, &vault.key_path);
            store
                .propose_enrollment_with_display_name_by(None, name, &"a".repeat(64), proposal)
                .unwrap()
        };
        let listed = vault.run(&["enroll", "list"]);
        assert!(
            listed.status.success(),
            "{}",
            String::from_utf8_lossy(&listed.stderr)
        );
        if let Some(label) = proposal {
            assert!(String::from_utf8_lossy(&listed.stdout).contains(&format!(
                "display name: \"{}\"",
                label.trim().escape_debug()
            )));
        }
        {
            let store = open_leased_store(&vault.data_dir, &vault.key_path);
            let before = credentials_core::store::list_enrollments_read_only(
                &vault.data_dir.join("store.db"),
            )
            .unwrap();
            let tip = store.audit_tip().unwrap();
            let refused = vault.run(&[
                "enroll",
                "approve",
                "--request-id",
                &request.request_id,
                "--display-name",
                "",
            ]);
            assert!(!refused.status.success());
            assert!(String::from_utf8_lossy(&refused.stderr).contains("invalid_params"));
            assert_eq!(
                credentials_core::store::list_enrollments_read_only(
                    &vault.data_dir.join("store.db")
                )
                .unwrap(),
                before
            );
            assert_eq!(store.audit_tip().unwrap(), tip);
        }
        let mut args = vec!["enroll", "approve", "--request-id", &request.request_id];
        if let Some(label) = replacement {
            args.extend(["--display-name", label]);
        }
        let approved = vault.run(&args);
        assert!(
            approved.status.success(),
            "{}",
            String::from_utf8_lossy(&approved.stderr)
        );
        let stdout = String::from_utf8_lossy(&approved.stdout);
        if let Some(label) = expected {
            assert!(
                stdout.contains(&format!("display name: \"{}\"", label.escape_debug())),
                "{stdout}"
            );
        } else {
            assert!(!stdout.contains("display name:"));
        }
        let rows =
            credentials_core::store::list_enrollments_read_only(&vault.data_dir.join("store.db"))
                .unwrap();
        assert_eq!(
            rows.iter()
                .find(|row| row.name == name)
                .unwrap()
                .display_name
                .as_deref(),
            expected
        );
    }
}

#[test]
fn enrollment_regression_admin_wire_examples_pin_consent_and_removed_grants() {
    use credentials_core::admin_ops::{apply, AdminOpBody};
    use credentials_core::audit::AuditCtx;
    use credentials_core::{AuditOp, GrantOperation, SelectorKind};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/enrollment_wire_contract.json")).unwrap();
    let operations = fixture["operations"].as_array().unwrap();
    let example = |name: &str| operations.iter().find(|row| row["op"] == name).unwrap();
    let vault = GrantCliVault::new("enrollment-admin-wire");
    vault.bootstrap();
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let secret = "ad".repeat(32);
    let request = store
        .propose_enrollment(
            "consumer",
            &credentials_core::enrollment::enrollment_secret_hash(&secret).unwrap(),
        )
        .unwrap();
    store
        .create_read_grant_audited(
            "enrolled",
            "consumer",
            SelectorKind::Exact,
            "apikey:zai",
            GrantOperation::Read,
            AuditCtx::admin(AuditOp::GrantCreate),
        )
        .unwrap();
    let approve = example("admin.enroll_approve");
    for key in ["request", "keep_grants_request"] {
        let bytes = approve[key].as_str().unwrap();
        let op: AdminOpBody = serde_json::from_str(bytes).unwrap();
        assert_eq!(String::from_utf8(op.to_bytes().unwrap()).unwrap(), bytes);
        let mut body: serde_json::Value = serde_json::from_str(bytes).unwrap();
        body["request_id"] = request.request_id.clone().into();
        let result = apply(
            &store,
            serde_json::from_value(body).unwrap(),
            "operator",
            credentials_core::admin_approval::ApprovalContext::Exempt,
        );
        if key == "request" {
            assert!(result.unwrap_err().to_string().contains("--keep-grants"));
        } else {
            let mut reply = result.unwrap();
            reply["enrollment_id"] = "enrollment-id".into();
            assert_eq!(
                serde_json::to_string(&serde_json::json!({"result": reply})).unwrap(),
                approve["success"][0]
            );
        }
    }
    let revoke = example("admin.enroll_revoke");
    let bytes = revoke["request"].as_str().unwrap();
    let op: AdminOpBody = serde_json::from_str(bytes).unwrap();
    assert_eq!(String::from_utf8(op.to_bytes().unwrap()).unwrap(), bytes);
    let mut reply = apply(
        &store,
        op,
        "operator",
        credentials_core::admin_approval::ApprovalContext::Exempt,
    )
    .unwrap();
    reply["removed_grants"][0]["created_at_ms"] = 1_800_000_000_000_i64.into();
    assert_eq!(
        serde_json::to_string(&serde_json::json!({"result": reply})).unwrap(),
        revoke["success"][0]
    );
}

// `ck auth grant` USED TO PRINT ONLY `granted ...`, so a grant that reached nothing read
// exactly like one that worked. A consumer was granted a category none of its credentials
// carried and could only report an empty vault. The reach line is counted the same way as
// the REACHES column of `ck auth grants`.
#[test]
fn grant_reports_how_many_credentials_a_category_grant_reaches() {
    let vault = GrantCliVault::new("grant-reach-n");
    vault.bootstrap();
    // Both api keys are stamped `llm-provider` from the registry at creation.
    put_on(&vault, "apikey:zai");
    put_on(&vault, "apikey:openrouter");

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "category", "llm-provider", "read");
    assert!(ok, "grant failed: {stderr}");
    assert_eq!(
        stdout.lines().nth(1),
        Some("  reaches 2 credentials"),
        "the reach line follows the confirmation:\n{stdout}"
    );
    assert!(
        !stderr.contains("warning"),
        "a grant that reaches credentials must not warn:\n{stderr}"
    );
}

// A grant that reaches nothing is LEGAL (a category can be granted before a credential
// carries it), so it still exits 0. But it must say so, and show what does exist, so a
// typo or a missing category assignment is visible at the moment it is made.
#[test]
fn a_category_grant_reaching_nothing_succeeds_and_warns_with_the_existing_categories() {
    let vault = GrantCliVault::new("grant-reach-zero");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "category", "openai-native", "read");
    assert!(ok, "a grant reaching nothing must still succeed: {stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 0 credentials"));
    assert!(
        stderr.contains("warning: this grant is valid but reaches no credential now."),
        "missing the zero-reach warning:\n{stderr}"
    );
    assert!(
        stderr.contains("No credential carries category 'openai-native'."),
        "{stderr}"
    );
    // The existing category, with its count, from the `ck auth categories` table.
    assert!(
        stderr.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.first() == Some(&"llm-provider") && fields.get(1) == Some(&"1")
        }),
        "the warning must list the categories that exist with their counts:\n{stderr}"
    );
    assert!(
        stderr.contains("ck auth set-category <credential-id> --add openai-native"),
        "the warning must name the remedy:\n{stderr}"
    );
    assert!(
        !stderr.contains("reclassify"),
        "no credential is uncategorized, so reclassify would change nothing:\n{stderr}"
    );
}

#[test]
fn an_exact_grant_to_a_missing_credential_id_warns_and_succeeds() {
    let vault = GrantCliVault::new("grant-reach-exact");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "exact", "apikey:nope", "read");
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 0 credentials"));
    assert!(
        stderr.contains("warning: this grant is valid but reaches no credential now.")
            && stderr.contains("No credential has the id 'apikey:nope'."),
        "an exact grant to a missing id must say no credential has that id:\n{stderr}"
    );

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "exact", "apikey:zai", "read");
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 1 credential"));
    assert!(!stderr.contains("warning"), "{stderr}");
}

// A credential created with no covering grant gets a note pointing at `ck auth grant`,
// because modules and enrolled consumers read under a grant, and never at minting a
// capability handle, which is bearer material. The suggested command is run here as
// printed, so a flag the grant verb does not take fails this test.
#[test]
fn put_without_a_covering_grant_points_at_ck_auth_grant_and_not_at_a_handle() {
    let vault = GrantCliVault::new("put-unreached-note");
    vault.bootstrap();

    let out = vault.run(&[
        "put",
        "--id",
        "apikey:unreached",
        "--payload-file",
        &payload_file("secret"),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{stderr}");
    let suggested = "`ck auth grant --principal <principal> --selector-kind exact \
                     --selector apikey:unreached --operation read`";
    assert!(
        stderr.contains("no grant covers this credential yet"),
        "{stderr}"
    );
    assert!(stderr.contains(suggested), "{stderr}");
    assert!(!stderr.contains("mint-handle"), "{stderr}");
    assert!(!stderr.contains("capability handle"), "{stderr}");
    assert!(
        !stderr.contains('\u{2014}'),
        "no em dash in the note: {stderr}"
    );

    // The suggested command, with a principal filled in, is accepted and reaches the
    // credential the note was about.
    let suggested_args: Vec<&str> = suggested
        .trim_matches('`')
        .split_whitespace()
        .skip(2)
        .map(|arg| {
            if arg == "<principal>" {
                "consumer"
            } else {
                arg
            }
        })
        .collect();
    let granted = vault.run(&suggested_args);
    assert!(
        granted.status.success(),
        "{}",
        String::from_utf8_lossy(&granted.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&granted.stdout).lines().nth(1),
        Some("  reaches 1 credential")
    );

    // Once a grant covers an id, creating it prints no note.
    let (ok, _, stderr) = grant_on(&vault, "consumer", "exact", "apikey:covered", "read");
    assert!(ok, "{stderr}");
    let out = vault.run(&[
        "put",
        "--id",
        "apikey:covered",
        "--payload-file",
        &payload_file("secret"),
    ]);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(out.status.success(), "{stderr}");
    assert!(
        !stderr.contains("no grant covers this credential"),
        "{stderr}"
    );
}

// `deposit` reach is about cookies the module has not written yet, so zero is its normal
// starting state and a warning would be noise on every correct deposit grant.
#[test]
fn a_deposit_grant_reports_reach_without_warning_on_zero() {
    let vault = GrantCliVault::new("grant-reach-deposit");
    vault.bootstrap();

    let (ok, stdout, stderr) = grant_on(
        &vault,
        "reserved:cerebellum",
        "category",
        "browser-session",
        "deposit",
    );
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 0 credentials"));
    assert!(!stderr.contains("warning"), "{stderr}");
}

// CREDENTIALS CREATED BEFORE CATEGORIES EXISTED CARRY NONE, and nothing backfills them,
// so a category grant can't reach them even when the registry says they belong. For
// example, `chatgpt:openai` logins from then have no `openai-native`. `ck auth grant`
// names such credentials and points at `ck auth reclassify --from-registry`, which fills
// empty sets. It does NOT fill them itself: an operator may have emptied a set on purpose
// to keep a credential out of category grants.
#[test]
fn a_category_grant_names_uncategorized_credentials_reclassify_would_add() {
    let vault = GrantCliVault::new("grant-reach-reclassify");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    put_on(&vault, "apikey:openrouter");
    // Stand in for a credential created before categories existed: an empty set whose
    // registry default includes `llm-provider`.
    let cleared = vault.run(&["set-category", "apikey:zai", "--set", ""]);
    assert!(cleared.status.success(), "clearing categories failed");

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "category", "llm-provider", "read");
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 1 credential"));
    // The reclassify advisory appears even though reach is not zero: one credential that
    // belongs in the category is still left out.
    assert!(
        stderr.contains(
            "  1 credential would join 'llm-provider' but has no categories yet (created \
             before categories existed): apikey:zai"
        ),
        "the grant must name the uncategorized credential its category would cover:\n{stderr}"
    );
    assert!(
        stderr.contains("  Run: ck auth reclassify --from-registry"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("warning"),
        "reach is one, so there is no zero-reach warning:\n{stderr}"
    );

    // Nothing was backfilled by the grant itself.
    let (_, again, _) = grant_on(&vault, "consumer", "category", "llm-provider", "read");
    assert_eq!(again.lines().nth(1), Some("  reaches 1 credential"));

    let refill = vault.run(&["reclassify", "--from-registry"]);
    assert!(
        refill.status.success(),
        "reclassify failed: {}",
        String::from_utf8_lossy(&refill.stderr)
    );
    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "category", "llm-provider", "read");
    assert!(ok, "{stderr}");
    assert_eq!(
        stdout.lines().nth(1),
        Some("  reaches 2 credentials"),
        "after reclassify the grant reaches the refilled credential:\n{stdout}"
    );
    assert!(!stderr.contains("would join"), "{stderr}");
}

// With reach zero and uncategorized credentials that the category would cover,
// reclassify is the primary remedy and set-category the fallback.
#[test]
fn a_zero_reach_category_grant_points_at_reclassify_before_set_category() {
    let vault = GrantCliVault::new("grant-reach-reclassify-zero");
    vault.bootstrap();
    put_on(&vault, "apikey:zai");
    let cleared = vault.run(&["set-category", "apikey:zai", "--set", ""]);
    assert!(cleared.status.success(), "clearing categories failed");

    let (ok, stdout, stderr) = grant_on(&vault, "consumer", "category", "llm-provider", "read");
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().nth(1), Some("  reaches 0 credentials"));
    let reclassify = stderr
        .find("Run: ck auth reclassify --from-registry")
        .unwrap_or_else(|| panic!("reclassify remedy missing:\n{stderr}"));
    let by_hand = stderr
        .find("Or assign one by hand: ck auth set-category")
        .unwrap_or_else(|| panic!("set-category fallback missing:\n{stderr}"));
    assert!(
        reclassify < by_hand,
        "reclassify must come first:\n{stderr}"
    );
}

/// A store one migration behind the binary must still be readable offline.
///
/// *** THE PLACEMENT WINDOW. *** A CLI-only change is placed first and the daemon,
/// which migrates on boot, is restarted later. Between the two every offline `list`
/// meets a store at schema 8, and before this it failed outright with "no such table:
/// credential_categories" -- so the one verb an operator reaches for during a deploy
/// was broken for the whole window.
///
/// BOTH ARMS IN ONE TEST, because the note is only correct if it is CONDITIONAL: an
/// unconditional note would pass the schema-8 arm alone and then tell every operator
/// on a migrated vault that their categories are missing.
#[test]
fn list_reads_a_store_one_migration_behind_and_says_so_on_stderr_only() {
    let vault = GrantCliVault::new("behind-schema");

    // Build the schema-8 store by running the REAL chain up to version 8, so the
    // fixture cannot drift from the migrations it stands in for.
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    };
    {
        let sqlite = open_sqlite(&descriptor).expect("open schema-8 store");
        credentials_core::store::migrate_through_for_test(&sqlite, 8).expect("migrate to 8");
        sqlite
            .with_conn(|conn| {
                for id in ["apikey:behind-one", "apikey:behind-two"] {
                    conn.execute(
                        "INSERT INTO credentials \
                         (credential_id, record_version, key_id, state, envelope, updated_at_ms) \
                         VALUES (?1, 1, '00', 'active', X'00', 0)",
                        rusqlite::params![id],
                    )?;
                }
                Ok(())
            })
            .expect("seed schema-8 rows");
    }

    let behind = vault.run(&["list"]);
    let stdout = String::from_utf8_lossy(&behind.stdout);
    let stderr = String::from_utf8_lossy(&behind.stderr);
    assert!(
        behind.status.success(),
        "list must exit 0 on a store one migration behind: {stderr}"
    );
    assert!(stdout.contains("apikey:behind-one"), "stdout: {stdout}");
    assert!(stdout.contains("apikey:behind-two"), "stdout: {stdout}");
    // The binary's schema comes from `newest_migration_version()` rather than a typed
    // number, so this expectation follows later migrations instead of breaking on them.
    assert_eq!(
        stderr.trim(),
        format!(
            "note: store schema 8 is behind this binary's {}; categories and category grants \
             appear after the daemon restarts (migration 9)\n\
             note: store schema 8 is behind this binary's {}; provider ids appear after the \
             daemon restarts (migration {})",
            credentials_core::store::newest_migration_version(),
            credentials_core::store::newest_migration_version(),
            credentials_core::store::PROVIDER_ID_SCHEMA_VERSION
        ),
        "the note must be verbatim and on stderr"
    );

    // THE POSITIVE CONTROL: the same verb on a migrated store must carry NO note, or
    // the assertion above would pass for a note printed unconditionally.
    let migrated = GrantCliVault::new("behind-schema-migrated");
    migrated.bootstrap();
    let put = migrated.run(&[
        "put",
        "--id",
        "apikey:ahead",
        "--payload-file",
        &payload_file("secret"),
    ]);
    assert!(
        put.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&put.stderr)
    );
    let ahead = migrated.run(&["list"]);
    let ahead_stdout = String::from_utf8_lossy(&ahead.stdout);
    let ahead_stderr = String::from_utf8_lossy(&ahead.stderr);
    assert!(ahead.status.success(), "list failed: {ahead_stderr}");
    assert!(
        ahead_stdout.contains("apikey:ahead"),
        "stdout: {ahead_stdout}"
    );
    assert!(
        !ahead_stderr.contains("is behind this binary's"),
        "a migrated store must carry no behind-note: {ahead_stderr}"
    );
}

/// `enroll list` on a store one migration short of proposers still lists its pending
/// requests, shows `-` for the proposer, and says why on stderr only.
#[test]
fn enroll_list_reads_a_store_without_proposers_and_says_so_on_stderr_only() {
    let vault = GrantCliVault::new("enroll-behind-schema");
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: vault
                .data_dir
                .join("store.db")
                .to_string_lossy()
                .into_owned(),
        },
    };
    let behind = credentials_core::store::ENROLLMENT_PROPOSER_SCHEMA_VERSION - 1;
    {
        let sqlite = open_sqlite(&descriptor).expect("open behind store");
        credentials_core::store::migrate_through_for_test(&sqlite, behind)
            .expect("migrate to the schema before proposers");
        sqlite
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO pending_enrollments \
                     (request_id, proposed_name, request_secret_hash, state, created_at_ms, expires_at_ms) \
                     VALUES ('req-behind', 'behind-consumer', ?1, 'pending', 1, 9999999999999)",
                    ["e".repeat(64)],
                )
            })
            .expect("seed a pending row");
    }

    let out = vault.run(&["enroll", "list"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "enroll list failed: {stderr}");
    let row = stdout
        .lines()
        .find(|line| line.starts_with("req-behind "))
        .unwrap_or_else(|| panic!("pending row missing: {stdout}"));
    assert_eq!(
        row.split_whitespace().collect::<Vec<_>>(),
        ["req-behind", "pending", "-", "behind-consumer"],
        "{stdout}"
    );
    assert_eq!(
        stderr.trim(),
        format!(
            "note: store schema {behind} is behind this binary's {}; proposers of pending \
             requests appear after the daemon restarts (migration {})",
            credentials_core::store::newest_migration_version(),
            credentials_core::store::ENROLLMENT_PROPOSER_SCHEMA_VERSION
        ),
        "the note must be verbatim and on stderr"
    );
}

#[test]
fn provider_cli_round_trip_deposits_union_clear_inventory_and_advisories() {
    let vault = GrantCliVault::new("provider-roundtrip");
    vault.bootstrap();
    let put = vault.run(&[
        "put",
        "--id",
        "apikey:kiro",
        "--payload-file",
        &payload_file("secret"),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    assert!(String::from_utf8_lossy(&put.stderr)
        .contains("note: apikey:kiro: Model Runner has no models for it"));
    let kimi = vault.run(&[
        "put",
        "--id",
        "apikey:kimi-code",
        "--payload-file",
        &payload_file("secret"),
    ]);
    assert!(kimi.status.success());
    assert!(!String::from_utf8_lossy(&kimi.stderr).contains("ck auth set-providers"));
    let set = vault.run(&["set-providers", "--id", "apikey:kiro", "--set", "bb", "aa"]);
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&set.stdout).trim(),
        "apikey:kiro  aa,bb"
    );
    let replace = vault.run(&[
        "put",
        "--id",
        "apikey:kiro",
        "--payload-file",
        &payload_file("rotated"),
        "--replace",
        "--provider-id",
        "cc",
        "--provider-id",
        "dd",
    ]);
    assert!(
        replace.status.success(),
        "{}",
        String::from_utf8_lossy(&replace.stderr)
    );
    for verb in ["list", "status"] {
        let out = vault.run(&[verb]);
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("CATEGORIES  PROVIDERS"), "{text}");
        assert!(
            text.lines()
                .any(|line| line.contains("apikey:kiro") && line.contains("aa,bb,cc,dd")),
            "{text}"
        );
    }
    let remove = vault.run(&["set-providers", "--id", "apikey:kiro", "--remove", "bb"]);
    assert!(remove.status.success());
    assert!(String::from_utf8_lossy(&remove.stdout).contains("aa,cc,dd"));
    let clear = vault.run(&["set-providers", "--id", "apikey:kiro", "--set"]);
    assert!(clear.status.success());
    assert_eq!(
        String::from_utf8_lossy(&clear.stdout).trim(),
        "apikey:kiro  -"
    );
    for flags in [
        vec![],
        vec!["--set", "--add"],
        vec!["--add"],
        vec!["--remove"],
    ] {
        let mut args = vec!["set-providers", "--id", "apikey:kiro"];
        args.extend(flags);
        assert!(!vault.run(&args).status.success());
    }
}

#[test]
fn provider_cli_prechecks_refuse_before_key_resolution_even_with_live_route_requested() {
    let vault = GrantCliVault::new("provider-precheck");
    // Without a master key, an offline deposit cannot proceed. The missing
    // connection file also prevents a routed admin write. Getting the provider
    // refusal rather than either setup error proves validation runs first.
    for live in [false, true] {
        for (ids, rule, value) in [
            (vec!["Bad".to_string()], "charset", "Bad".to_string()),
            (vec!["a".to_string()], "length", "a".to_string()),
            (
                vec!["aa".to_string(), "aa".to_string()],
                "duplicate",
                "aa".to_string(),
            ),
            (
                (0..33).map(|i| format!("p{i}")).collect(),
                "count",
                "p32".to_string(),
            ),
        ] {
            for verb in ["set-providers", "put", "login"] {
                let mut args = vec![verb.to_string(), "--id".into(), "apikey:zai".into()];
                if verb == "set-providers" {
                    args.push("--set".into());
                    args.extend(ids.clone());
                } else {
                    if verb == "put" {
                        args.extend(["--payload-file".into(), payload_file("secret")]);
                    } else {
                        args.extend(["--provider".into(), "zai".into()]);
                    }
                    for id in &ids {
                        args.extend(["--provider-id".into(), id.clone()]);
                    }
                }
                if live {
                    args.extend([
                        "--subc".into(),
                        vault
                            .data_dir
                            .join("missing-conn.json")
                            .to_string_lossy()
                            .into_owned(),
                    ]);
                }
                let refs: Vec<_> = args.iter().map(String::as_str).collect();
                let out = vault.run(&refs);
                assert!(!out.status.success());
                assert!(out.stdout.is_empty());
                assert_eq!(
                    String::from_utf8_lossy(&out.stderr),
                    format!("error: invalid_provider_id/permanent: rule={rule} value={value}\n"),
                    // The exit status says whether an empty stderr was a refusal or the
                    // process dying before it wrote anything (a signal under host load).
                    "{verb}, live={live}, status={:?}",
                    out.status
                );
            }
        }
    }
    assert!(!vault.data_dir.join("store.db").exists());
}

#[test]
fn provider_count_failure_keeps_deposit_and_existing_ids_and_retries_add() {
    let vault = GrantCliVault::new("provider-cap");
    vault.bootstrap();
    let mut put = vec![
        "put".to_string(),
        "--id".into(),
        "apikey:zai".into(),
        "--payload-file".into(),
        payload_file("secret"),
    ];
    for i in 0..32 {
        put.extend(["--provider-id".into(), format!("p{i}")]);
    }
    let refs: Vec<_> = put.iter().map(String::as_str).collect();
    let out = vault.run(&refs);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let add = vault.run(&["set-providers", "--id", "apikey:zai", "--add", "extra"]);
    assert_eq!(
        String::from_utf8_lossy(&add.stderr),
        "error: invalid_provider_id/permanent: rule=count value=extra\n"
    );
    let replace = vault.run(&[
        "put",
        "--id",
        "apikey:zai",
        "--payload-file",
        &payload_file("rotated"),
        "--replace",
        "--provider-id",
        "extra",
    ]);
    assert!(!replace.status.success());
    assert!(replace.stdout.is_empty(), "the provider step failed");
    let stderr = String::from_utf8_lossy(&replace.stderr);
    assert!(stderr.contains("deposit of apikey:zai stood"), "{stderr}");
    assert!(
        stderr.contains("retry: ck auth set-providers --id apikey:zai --add extra"),
        "{stderr}"
    );
    assert!(stderr.ends_with("error: invalid_provider_id/permanent: rule=count value=extra\n"));
    let list = vault.run(&["list"]);
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        stdout.lines().any(|line| line.contains("apikey:zai")
            && line.contains("v2")
            && line.contains("p31")
            && !line.contains("extra")),
        "{stdout}"
    );
}

/// A loopback route peer keeps a real vault lease and applies the received admin
/// bodies. No installed supervisor executable is needed, so CLI sequencing and
/// refusal rendering remain testable on machines without a running daemon.
struct ProviderRoutePeer {
    connection: PathBuf,
    observed: std::sync::Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl ProviderRoutePeer {
    fn start(vault: &GrantCliVault) -> Self {
        Self::start_with_gateway_refusal(vault, false)
    }

    fn start_with_gateway_refusal(vault: &GrantCliVault, refuse_gateway: bool) -> Self {
        Self::start_inner(vault, refuse_gateway, false)
    }

    /// A peer whose successful `admin.gateway_create` result also carries `extra`,
    /// like a newer daemon adding an advisory member after committing the op.
    fn start_with_gateway_result_extra(vault: &GrantCliVault, extra: serde_json::Value) -> Self {
        Self::start_inner_with_extra(vault, false, false, Some(extra))
    }

    fn start_inner(vault: &GrantCliVault, refuse_gateway: bool, drop_create_reply: bool) -> Self {
        Self::start_inner_with_extra(vault, refuse_gateway, drop_create_reply, None)
    }

    fn start_inner_with_extra(
        vault: &GrantCliVault,
        refuse_gateway: bool,
        drop_create_reply: bool,
        gateway_result_extra: Option<serde_json::Value>,
    ) -> Self {
        use credentials_core::admin_ops::AdminOpBody;
        use subc_protocol::{Flags, Frame, FrameType, Priority};
        use subc_transport::{
            authenticate_server, connection_file, read_frame, write_frame, ConnectionInfo, Endpoint,
        };
        let config = credentials_core::resolver::ResolverConfig {
            data_dir: vault.data_dir.clone(),
            source: credentials_core::resolver::KeySource::OperatorPath {
                path: vault.key_path.clone(),
            },
        };
        let key = credentials_core::resolver::resolve(&config, None).unwrap();
        let key_id = key.key_id().to_hex();
        let vault_id: String = credentials_core::vault_id_for(&vault.data_dir)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: credentials_core::contract::MODULE_ID.into(),
            storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: vault
                    .data_dir
                    .join("store.db")
                    .to_string_lossy()
                    .into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
        let store = EncryptedStore::open(sqlite, key).unwrap();
        if drop_create_reply {
            rusqlite::Connection::open(vault.data_dir.join("store.db"))
                .unwrap()
                .execute(
                    "INSERT OR IGNORE INTO settings (name, value, updated_at_ms) VALUES ('fleet.current', ?1, 0)",
                    ["11111111111111111111111111111111"],
                )
                .unwrap();
        }
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let connection = vault.root.join("provider-route.json");
        let transport_key = vec![9; 32];
        let daemon_id = [4; 16];
        connection_file::write_atomic(
            &connection,
            &ConnectionInfo {
                schema: connection_file::SCHEMA_VERSION,
                wire_version: None,
                endpoints: vec![Endpoint {
                    host: "127.0.0.1".into(),
                    port: listener.local_addr().unwrap().port(),
                }],
                key: transport_key.clone(),
                daemon_id,
                pid: std::process::id(),
                daemon_ver: "test".into(),
            },
        )
        .unwrap();
        let observed = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let ops = observed.clone();
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        let join = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let (mut stream, _) = tokio::select! {
                        _ = &mut stopped => break,
                        accepted = listener.accept() => accepted.unwrap(),
                    };
                    authenticate_server(&mut stream, &transport_key, &daemon_id, "test", HANG_GUARD).await.unwrap();
                    loop {
                        let request = match tokio::time::timeout(HANG_GUARD, read_frame(&mut stream)).await {
                            Ok(Ok(Some(frame))) => frame,
                            Ok(Ok(None)) => break,
                            other => panic!("route read: {other:?}"),
                        };
                        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                        let (ty, response) = match (body["op"].as_str(), body["method"].as_str()) {
                            (Some("catalog.list"), _) => (FrameType::Response, serde_json::json!({"modules":[{"module_id":credentials_core::MODULE_ID}]})),
                            // Only the vault runs here. Another module gets the service's no, except
                            // Agents and Projects in the runs that ask it for a name.
                            (Some("route.open"), _) if !drop_create_reply && body["target"]["module_id"] != credentials_core::MODULE_ID => {
                                (FrameType::Error, serde_json::json!({"message":"no such module"}))
                            }
                             (Some("route.open"), _) => (FrameType::Response, serde_json::json!({"route_channel":7,"route_epoch":3})),
                             (_, Some(method @ ("agent.fleet_identity" | "agent.resolve"))) if drop_create_reply => {
                                 let reply = entorhinal_name_read_fixture(method, &body["params"]);
                                 let ty = if reply.get("result").is_some() { FrameType::Response } else { FrameType::Error };
                                 (ty, reply)
                             }
                            (_, Some("admin.challenge")) => (FrameType::Response, serde_json::json!({"result":{"nonce_hex":"00".repeat(credentials_core::admin_auth::ADMIN_NONCE_LEN),"key_id_hex":key_id,"vault_id_hex":vault_id}})),
                             (_, Some("admin.op")) => {
                                 let raw = body["params"]["op_body"].as_str().unwrap();
                                 let op: AdminOpBody = serde_json::from_str(raw).unwrap();
                                 if let AdminOpBody::ApprovalPreview { v, body } = &op {
                                     assert_eq!(*v, credentials_core::admin_ops::ADMIN_OP_SCHEMA_V2);
                                     match body.as_ref() {
                                         AdminOpBody::SecretPut(_) => assert_eq!(serde_json::to_value(body).unwrap()["material_b64url"], ""),
                                         AdminOpBody::GitHubAppCreateComplete { code, .. } => assert!(code.is_empty()),
                                         AdminOpBody::GatewayCreate { headers, record, .. } => {
                                             assert!(record.payload.expose().is_empty());
                                             assert!(headers.iter().all(|header| header.value.is_empty()));
                                         }
                                         _ => {}
                                     }
                                     let response = Frame::build(FrameType::Response, Flags::new(false, Priority::Passive, false), request.header.channel, request.header.epoch, request.header.corr, br#"{"result":{"confirm":false}}"#.to_vec()).unwrap();
                                     write_frame(&mut stream, &response).await.unwrap();
                                     continue;
                                 }
                                 ops.lock().unwrap().push(serde_json::from_str(raw).unwrap());
                                 if let (true, AdminOpBody::GitHubAppCreateComplete { code, agent, slot, .. }) = (drop_create_reply, &op) {
                                     assert!(code == "manifest-fixture-canary" && slot.is_none());
                                     store.create_github_app_audited(credentials_core::store::GitHubAppCreation {
                                         slug: "saved-app", app_id: 321, agent,
                                         pem: &credentials_core::secret::SecretString::new(include_str!("../../credentials-core/tests/fixtures/github_app/test_private_key_pkcs1.pem").into()),
                                         client_id: "fixture-client-id", relay: None,
                                     }, "route-cli-test").unwrap();
                                     break;
                                 }
                                 if matches!(op, AdminOpBody::GitHubAppCreateApprove { .. }) {
                                     // Only the daemon answers this op. Here nobody has to be asked.
                                     (FrameType::Response, serde_json::json!({"result":{"approval_id":null}}))
                                 } else if drop_create_reply && matches!(op, AdminOpBody::GitHubAppRelaySlotOpen { .. }) {
                                     (FrameType::Error, serde_json::json!({"message":"relay_unavailable_for_account/permanent: fixture"}))
                                 } else if drop_create_reply && matches!(op, AdminOpBody::GitHubAppInstallCheck { .. }) {
                                     (FrameType::Response, serde_json::json!({"result":{"status":"installed","identity_error":null}}))
                                 } else if refuse_gateway && matches!(op, AdminOpBody::GatewayCreate { .. }) {
                                    (FrameType::Error, serde_json::json!({"message":"unsupported admin.gateway_create"}))
                                } else {
                                    let is_gateway_create = matches!(op, AdminOpBody::GatewayCreate { .. });
                                    match credentials_core::admin_ops::apply_on_machine(&store, op, "route-cli-test", credentials_core::admin_approval::ApprovalContext::Exempt, "22222222222222222222222222222222") {
                                        Ok(mut result) => {
                                            if is_gateway_create {
                                                if let (Some(object), Some(extra)) = (
                                                    result.as_object_mut(),
                                                    gateway_result_extra.as_ref().and_then(serde_json::Value::as_object),
                                                ) {
                                                    for (key, value) in extra {
                                                        object.insert(key.clone(), value.clone());
                                                    }
                                                }
                                            }
                                            (FrameType::Response, serde_json::json!({"result":result}))
                                        }
                                        Err(error) => (FrameType::Error, serde_json::json!({"code":"admin_refused","message":claustrum_daemon::test_access::admin_refusal_message(error)})),
                                    }
                                }
                            }
                            _ => panic!("unexpected route request: {body}"),
                        };
                        let response = Frame::build(ty, Flags::new(false, Priority::Passive, false), request.header.channel, request.header.epoch, request.header.corr, serde_json::to_vec(&response).unwrap()).unwrap();
                        write_frame(&mut stream, &response).await.unwrap();
                    }
                }
            });
        });
        Self {
            connection,
            observed,
            stop: Some(stop),
            join: Some(join),
        }
    }
}

impl Drop for ProviderRoutePeer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let ended = self.join.take().unwrap().join();
        // A second panic while a failed test unwinds would end the whole run and hide the
        // other tests.
        if !std::thread::panicking() {
            ended.unwrap();
        }
    }
}

fn entorhinal_name_read_fixture(method: &str, params: &serde_json::Value) -> serde_json::Value {
    [
        include_str!("fixtures/entorhinal/fleet-identity.json"),
        include_str!("fixtures/entorhinal/agent-resolve.json"),
        include_str!("fixtures/entorhinal/agent-resolve-merged.json"),
    ]
    .into_iter()
    .flat_map(|bytes| serde_json::from_str::<Vec<serde_json::Value>>(bytes).unwrap())
    .find(|row| row["op"] == method && &row["request"] == params)
    .unwrap_or_else(|| panic!("no recorded reply for {method} {params}"))["reply"]
        .clone()
}

fn github_app_cli_command(
    vault: &GrantCliVault,
    peer: &ProviderRoutePeer,
    agent: &str,
) -> std::process::Command {
    let mut cmd = cli();
    cmd.args([
        "github-app",
        "create",
        "--agent",
        agent,
        "--no-relay",
        "--no-browser",
    ])
    .arg("--data-dir")
    .arg(&vault.data_dir)
    .arg("--key-path")
    .arg(&vault.key_path)
    .arg("--subc")
    .arg(&peer.connection)
    .env("HOME", &*vault.root)
    .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
    cmd
}

#[test]
fn github_app_cli_replays_entorhinal_resolution_for_agents_outside_the_live_list() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("github-app-name-resolution");
    vault.bootstrap();
    let peer = ProviderRoutePeer::start_inner(&vault, false, true);
    let cases = [
        (
            "agent_0000000000000005",
            "The Fonso is not in the live list yet",
        ),
        ("agent_0000000000000004", "The Fonso is retired"),
        ("agent_0000000000000601", "The Fonso was merged"),
        ("agent_ffffffffffffffff", "The Fonso ID is unknown"),
    ];
    for (agent, expected) in cases {
        let output = github_app_cli_command(&vault, &peer, agent)
            .args(["--name", "name-override"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{agent}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{agent}: {stderr}");
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("/start"),
            "{agent}"
        );
    }
    let observed = peer.observed.lock().unwrap();
    assert_eq!(observed.len(), cases.len());
    assert!(observed
        .iter()
        .all(|op| op["op"] == "admin.github_app_manifest_prepare"));
}

#[test]
fn github_app_cli_reconciles_when_route_peer_commits_and_disconnects() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpStream,
        process::Stdio,
    };

    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("github-app-lost-reply");
    vault.bootstrap();
    let peer = ProviderRoutePeer::start_inner(&vault, false, true);
    let command = || github_app_cli_command(&vault, &peer, "agent_0000000000000001");
    let refused = command().args(["--approve-on", "other"]).output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("--approve-on other is not supported")
    );
    assert!(peer.observed.lock().unwrap().is_empty());

    let mut child = command()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (address_out, address_in) = std::sync::mpsc::sync_channel(1);
    let stdout = std::thread::spawn(move || {
        let mut output = String::new();
        for line in BufReader::new(stdout).lines() {
            let line = line.unwrap();
            if line.starts_with("http://127.0.0.1:") {
                address_out.send(line.clone()).unwrap();
            }
            output.push_str(&line);
            output.push('\n');
        }
        output
    });
    let start = match address_in.recv_timeout(HANG_GUARD) {
        Ok(start) => start,
        Err(_) => {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "no loopback start URL: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    };
    let address = start
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/start")
        .unwrap();
    let request = |path: &str| {
        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(HANG_GUARD)).unwrap();
        write!(socket, "GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let form = request("/start");
    assert!(form.contains("&quot;name&quot;:&quot;ada-alfonso&quot;"));
    let state = form
        .split_once("/settings/apps/new?state=")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let callback = request(&format!(
        "/auth/github-app/callback?code=manifest-fixture-canary&state={state}"
    ));
    assert!(callback.starts_with("HTTP/1.1 200"));
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(5));
    let stderr = String::from_utf8(output.stderr).unwrap();
    let stdout = stdout.join().unwrap();
    assert!(stderr.contains("Check GitHub and `ck auth list`"));
    assert!(stderr.contains("re-run `ck auth github-app create --agent"));
    assert!(!stderr.to_ascii_lowercase().contains("delete"));
    assert!(!format!("{stdout}{stderr}{callback}").contains("manifest-fixture-canary"));

    let grants =
        credentials_core::store::list_read_grants_read_only(&vault.data_dir.join("store.db"))
            .unwrap();
    let grants: Vec<_> = grants
        .into_iter()
        .filter(|grant| {
            grant.principal_kind == "reserved"
                && grant.principal_id == "plexus"
                && grant.selector == "github_app:saved-app"
                && grant.operation == credentials_core::store::GrantOperation::PolicyToken
        })
        .collect();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].selector_kind,
        credentials_core::store::SelectorKind::Exact
    );

    let observed = peer.observed.lock().unwrap();
    let ops: Vec<_> = observed
        .iter()
        .map(|value| value["op"].as_str().unwrap())
        .collect();
    assert_eq!(
        ops,
        [
            "admin.github_app_manifest_prepare",
            "admin.github_app_create_approve",
            "admin.github_app_create_complete",
            "admin.github_app_manifest_prepare"
        ]
    );
}

/// The lines of the published sample `case`, for the App and the port of this run.
fn github_bot_create_sample(case: &str, slug: &str, start: &str) -> Vec<serde_json::Value> {
    let samples: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "fixtures/github-bot-create-json-v1/samples.json"
    ))
    .unwrap();
    let sample = samples
        .iter()
        .find(|sample| sample["case"] == case)
        .unwrap();
    let lines = sample["lines"]
        .to_string()
        .replace("mira-alfonso", slug)
        .replace("http://127.0.0.1:49152/start", start);
    serde_json::from_str(&lines).unwrap()
}

#[test]
fn github_bot_create_json_streams_from_the_real_command_and_resumes_after_a_lost_reply() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::TcpStream,
        process::Stdio,
    };

    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("github-bot-json");
    vault.bootstrap();
    let peer = ProviderRoutePeer::start_inner(&vault, false, true);
    let command = |extra: &[&str]| {
        let mut cmd = cli();
        cmd.args(["github-app", "create", "--agent", "agent_0000000000000001"])
            .arg("--json")
            .args(extra)
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .arg("--subc")
            .arg(&peer.connection)
            .env("HOME", &*vault.root)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    };
    let lines = |stdout: &[u8]| -> Vec<serde_json::Value> {
        let text = std::str::from_utf8(stdout).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    };

    let refused = command(&["--no-relay"]).output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stderr.is_empty(), "{refused:?}");
    assert_eq!(
        lines(&refused.stdout),
        github_bot_create_sample("refused-invalid-request", "", "")
    );
    assert!(peer.observed.lock().unwrap().is_empty());

    let mut child = command(&[]).spawn().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let (first_out, first_in) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut all = String::new();
        stdout.read_line(&mut all).unwrap();
        first_out.send(all.clone()).unwrap();
        stdout.read_to_string(&mut all).unwrap();
        all
    });
    // The command now waits for the browser, so only a flushed line can arrive.
    let first = match first_in.recv_timeout(HANG_GUARD) {
        Ok(first) => lines(first.as_bytes()).remove(0),
        Err(_) => {
            let _ = child.kill();
            panic!("no first line: {:?}", child.wait_with_output().unwrap());
        }
    };
    let start = first["url"].as_str().expect("a link to open");
    let address = start
        .strip_prefix("http://")
        .unwrap()
        .strip_suffix("/start")
        .unwrap();
    let request = |path: &str| {
        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(HANG_GUARD)).unwrap();
        write!(socket, "GET {path} HTTP/1.1\r\nHost: {address}\r\n\r\n").unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        response
    };
    let form = request("/start");
    assert_eq!(
        request("/start"),
        form,
        "the app can open the same page again"
    );
    let state = form
        .split_once("/settings/apps/new?state=")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    request(&format!(
        "/auth/github-app/callback?code=manifest-fixture-canary&state={state}"
    ));
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        lines(reader.join().unwrap().as_bytes()),
        github_bot_create_sample("reply-lost-bot-saved", "saved-app", start)
    );

    let resumed = command(&[]).output().unwrap();
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(resumed.stderr.is_empty(), "{resumed:?}");
    assert_eq!(
        lines(&resumed.stdout),
        github_bot_create_sample("saved-not-installed", "saved-app", "")
    );

    let observed = peer.observed.lock().unwrap();
    let ops: Vec<_> = observed
        .iter()
        .map(|value| value["op"].as_str().unwrap())
        .collect();
    assert_eq!(
        ops,
        [
            "admin.github_app_manifest_prepare",
            "admin.github_app_create_approve",
            "admin.github_app_relay_slot_open",
            "admin.github_app_create_complete",
            "admin.github_app_manifest_prepare",
            "admin.github_app_manifest_prepare",
            "admin.github_app_install_check",
        ],
        "the second run creates nothing"
    );
}

#[test]
fn provider_cli_live_count_refusal_and_explicit_deposit_set_order_use_the_route() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("provider-live");
    vault.bootstrap();
    let peer = ProviderRoutePeer::start(&vault);
    let run = |args: &[&str]| {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .arg("--subc")
            .arg(&peer.connection)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .output()
            .unwrap()
    };
    let put = run(&[
        "put",
        "--id",
        "apikey:zai",
        "--payload-file",
        &payload_file("secret"),
        "--provider-id",
        "aa",
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    {
        let ops = peer.observed.lock().unwrap();
        let writes: Vec<_> = ops.iter().filter(|op| op["op"] != "admin.status").collect();
        assert_eq!(writes.len(), 2, "{writes:?}");
        assert_eq!(writes[0]["op"], "admin.store");
        assert_eq!(writes[1]["op"], "admin.set_providers");
        assert_eq!(writes[1]["mode"], "set");
    }
    let key_file = vault.root.join("login-payload");
    std::fs::write(&key_file, "secret").unwrap();
    peer.observed.lock().unwrap().clear();
    let login = run(&[
        "login",
        "--provider",
        "zai",
        "--id",
        "apikey:zai:work",
        "--payload-file",
        key_file.to_str().unwrap(),
        "--provider-id",
        "bb",
    ]);
    assert!(
        login.status.success(),
        "{}",
        String::from_utf8_lossy(&login.stderr)
    );
    {
        let ops = peer.observed.lock().unwrap();
        assert_eq!(ops.len(), 2, "{ops:?}");
        assert_eq!(ops[0]["op"], "admin.store");
        assert_eq!(ops[1]["op"], "admin.set_providers");
        assert_eq!(ops[1]["mode"], "set");
        assert_eq!(ops[1]["provider_ids"], serde_json::json!(["bb"]));
    }
    let mut args = vec![
        "set-providers".to_owned(),
        "--id".into(),
        "apikey:zai".into(),
        "--set".into(),
    ];
    args.extend((0..32).map(|i| format!("p{i}")));
    assert!(run(&args.iter().map(String::as_str).collect::<Vec<_>>())
        .status
        .success());
    let refusal = run(&["set-providers", "--id", "apikey:zai", "--add", "extra"]);
    assert_eq!(
        String::from_utf8_lossy(&refusal.stderr),
        "error: the vault refused this: invalid_provider_id/permanent: rule=count value=extra\n"
    );
    peer.observed.lock().unwrap().clear();
    let precheck = run(&["set-providers", "--id", "apikey:zai", "--add", "Bad"]);
    assert_eq!(
        String::from_utf8_lossy(&precheck.stderr),
        "error: invalid_provider_id/permanent: rule=charset value=Bad\n"
    );
    assert!(peer.observed.lock().unwrap().is_empty());
    drop(peer);
    let offline = vault.run(&["set-providers", "--id", "apikey:zai", "--add", "extra"]);
    assert_eq!(
        String::from_utf8_lossy(&offline.stderr),
        "error: invalid_provider_id/permanent: rule=count value=extra\n"
    );
}

/// `ck auth secret home` offline: `show` reads the setting without the lease, `set self`
/// and `unset` write it under the lease, and naming a member is refused because only
/// the daemon can check that member against callosum's pairing.
#[test]
fn secret_home_cli_sets_self_and_unsets_offline_and_show_reads_it() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("secret-home");
    vault.bootstrap();
    let show = || {
        let out = vault.run(&["secret", "home", "show"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    assert_eq!(show(), "secrets.home_member unset\nrole single\n");
    let set = vault.run(&["secret", "home", "set", "self"]);
    assert!(
        set.status.success(),
        "{}",
        String::from_utf8_lossy(&set.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&set.stdout),
        "secrets.home_member self\n"
    );
    assert_eq!(show(), "secrets.home_member self\nrole home\n");
    let member = vault.run(&[
        "secret",
        "home",
        "set",
        "fed-computer:0123456789abcdef0123456789abcdef",
    ]);
    assert!(!member.status.success());
    assert!(
        String::from_utf8_lossy(&member.stderr).contains("federation_requires_daemon"),
        "{}",
        String::from_utf8_lossy(&member.stderr)
    );
    assert_eq!(show(), "secrets.home_member self\nrole home\n");
    assert!(vault.run(&["secret", "home", "unset"]).status.success());
    assert_eq!(show(), "secrets.home_member unset\nrole single\n");
    assert!(!vault.run(&["secret", "home", "set"]).status.success());
}

#[test]
fn phone_gate_cli_persists_online_and_offline_and_status_reads_both_gates() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("phone-gate");
    vault.bootstrap();
    let status = vault.run(&["secret", "phone-gate", "status"]);
    assert!(
        status.status.success(),
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&status.stdout),
        "member mapping off\nphone setting off\n"
    );
    assert!(vault.run(&["secret", "phone-gate", "on"]).status.success());
    assert_eq!(
        String::from_utf8_lossy(&vault.run(&["secret", "phone-gate", "status"]).stdout),
        "member mapping off\nphone setting on\n"
    );
    assert!(vault.run(&["secret", "phone-gate", "off"]).status.success());
    let peer = ProviderRoutePeer::start(&vault);
    let run = |args: &[&str]| {
        cli()
            .args(args)
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .arg("--subc")
            .arg(&peer.connection)
            .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
            .output()
            .unwrap()
    };
    let on = run(&["secret", "phone-gate", "on"]);
    assert!(
        on.status.success(),
        "{}",
        String::from_utf8_lossy(&on.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&run(&["secret", "phone-gate", "status"]).stdout),
        "member mapping off\nphone setting on\n"
    );
    assert_eq!(
        peer.observed
            .lock()
            .unwrap()
            .iter()
            .filter(|v| v["op"] == "admin.secret_phone_gate_set")
            .count(),
        1
    );
    let off = run(&["secret", "phone-gate", "off"]);
    assert!(
        off.status.success(),
        "{}",
        String::from_utf8_lossy(&off.stderr)
    );
    drop(peer);
    assert_eq!(
        String::from_utf8_lossy(&vault.run(&["secret", "phone-gate", "status"]).stdout),
        "member mapping off\nphone setting off\n"
    );
}

#[test]
fn plan_cli_sets_clears_and_renders_a_conditional_parseable_column() {
    let vault = GrantCliVault::new("plan-roundtrip");
    vault.bootstrap();
    let run = |args: &[&str]| {
        let out = vault.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "put",
        "--id",
        "apikey:zai",
        "--payload-file",
        &payload_file("secret"),
    ]);
    run(&[
        "put",
        "--id",
        "apikey:kimi-code",
        "--payload-file",
        &payload_file("other"),
    ]);
    let list = run(&["list"]);
    assert_eq!(
        list.lines()
            .next()
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["STATE", "VER", "CREDENTIAL", "CATEGORIES", "PROVIDERS"]
    );
    assert_eq!(
        run(&["set-plan", "--id", "apikey:zai", "--tier", "pro_200"]).trim(),
        "apikey:zai  pro_200"
    );
    run(&[
        "set-providers",
        "--id",
        "apikey:zai",
        "--set",
        "zai-coding-plan",
    ]);
    run(&[
        "put",
        "--id",
        "apikey:zai",
        "--payload-file",
        &payload_file("rotated"),
        "--replace",
    ]);
    for verb in ["list", "status"] {
        let list = run(&[verb]);
        assert!(
            list.lines()
                .any(|line| line.split_whitespace().collect::<Vec<_>>()
                    == [
                        "STATE",
                        "VER",
                        "CREDENTIAL",
                        "CATEGORIES",
                        "PROVIDERS",
                        "PLAN_TIER"
                    ]),
            "{list}"
        );
        let row = list
            .lines()
            .find(|line| line.contains("apikey:zai"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        assert_eq!(row.len(), 6);
        assert_eq!(
            &row[2..],
            &[
                "apikey:zai",
                "llm-provider,web-search",
                "zai-coding-plan",
                "pro_200"
            ]
        );
        let unset = list
            .lines()
            .find(|line| line.contains("apikey:kimi-code"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        assert_eq!(unset.len(), 6);
        assert_eq!(unset[5], "-");
    }
    assert_eq!(
        run(&["set-plan", "--id", "apikey:zai", "--clear"]).trim(),
        "apikey:zai  -"
    );
    assert!(!run(&["list"]).contains("PLAN_TIER"));
    assert!(!vault
        .run(&["set-plan", "--id", "missing", "--clear"])
        .status
        .success());
    assert!(run(&["verify-audit"]).contains("intact"));
}

#[test]
fn plan_cli_preflight_refuses_invalid_or_conflicting_tiers_before_key_resolution() {
    let root = tmp_root("plan-prechecks");
    for live in [false, true] {
        for args in [
            vec!["set-plan", "--id", "apikey:zai"],
            vec!["set-plan", "--id", "apikey:zai", "--tier"],
            vec!["set-plan", "--id", "apikey:zai", "--tier", "Pro"],
            vec!["set-plan", "--id", "apikey:zai", "--tier", "_max"],
            vec!["set-plan", "--id", "apikey:zai", "--tier", "2x"],
            vec!["set-plan", "--id", "apikey:zai", "--tier", "max-5x"],
            vec![
                "set-plan",
                "--id",
                "apikey:zai",
                "--tier",
                "max_5x",
                "--clear",
            ],
            vec!["set-plan", "--id", "apikey:zai", "--clear", "--clear"],
        ] {
            let mut command = cli();
            command
                .args(&args)
                .arg("--data-dir")
                .arg(root.join("absent-vault"))
                .arg("--key-path")
                .arg(root.join("absent-key"));
            if live {
                command
                    .arg("--subc")
                    .arg(root.join("absent-connection.json"));
            }
            let out = command.output().unwrap();
            assert!(!out.status.success(), "{args:?}");
            let err = String::from_utf8_lossy(&out.stderr);
            // A bare `--tier` is refused by option parsing itself, which also runs
            // before any key is resolved.
            assert!(
                err.contains("invalid_plan_tier")
                    || err.contains("choose exactly one")
                    || err.contains("--tier requires a value"),
                "{args:?}: {err}"
            );
        }
    }
    assert!(
        !root.join("absent-vault").exists(),
        "preflight must not create a vault"
    );
}

#[cfg(unix)]
#[test]
fn an_import_of_another_account_asks_on_a_terminal() {
    for (answer, replaced) in [(&b"y"[..], true), (b"n", false)] {
        let vault = GrantCliVault::new("import-other-account");
        vault.bootstrap();
        let source = vault.root.join("auth.json");
        std::fs::write(
            &source,
            r#"{"refresh":"refresh","access":"opaque","expires":4102444800000}"#,
        )
        .unwrap();
        let id = "oauth:anthropic";
        let import = |account: &'static str| {
            [
                "import",
                "--source",
                "opencode",
                "--id",
                id,
                "--json",
                source.to_str().unwrap(),
                "--account-id",
                account,
                "--email",
                account,
            ]
        };
        let first = vault.run(&import("anna@example.com"));
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        let mut command = cli();
        command
            .args(import("ben@example.com"))
            .arg("--replace")
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .env("TERM", "xterm-256color");
        let (status, screen) = terminal_cli::run(command, &[("Replace it?", answer, false)]);
        assert_eq!(status.success(), replaced, "{screen}");
        let (question, _) = screen.split_once("Replace it?").expect("the question");
        assert!(
            question.contains("anna@example.com") && question.contains("ben@example.com"),
            "{screen}"
        );
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        let account = store.get(id).unwrap().identity.account_id;
        let expected = if replaced {
            "ben@example.com"
        } else {
            "anna@example.com"
        };
        assert_eq!(account.as_deref(), Some(expected), "{screen}");
    }
}

#[test]
fn plan_cli_import_replace_keeps_same_account_but_clears_a_new_or_removed_account() {
    let vault = GrantCliVault::new("plan-import-replace");
    vault.bootstrap();
    let source = vault.root.join("auth.json");
    std::fs::write(
        &source,
        r#"{"refresh":"refresh","access":"opaque","expires":4102444800000}"#,
    )
    .unwrap();
    let source = source.to_str().unwrap();
    let run = |args: &[&str]| {
        let out = vault.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source,
        "--account-id",
        "old",
    ]);
    run(&["set-plan", "--id", "oauth:anthropic", "--tier", "max_20x"]);
    run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source,
        "--replace",
        "--account-id",
        "old",
    ]);
    assert!(run(&["list"]).contains("max_20x"));
    let another = [
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source,
        "--replace",
        "--account-id",
        "new",
        "--email",
        "new@example.com",
    ];
    // Nobody can be asked here, so nothing is replaced.
    let refused = vault.run(&another);
    assert_eq!(refused.status.code(), Some(1));
    let text = String::from_utf8(refused.stderr).unwrap();
    for part in [
        "login you import belongs to new@example.com",
        "Nothing was saved.",
        "--replace-account",
    ] {
        assert!(text.contains(part), "{text}");
    }
    assert!(run(&["list"]).contains("max_20x"));
    run(&[&another[..], &["--replace-account"]].concat());
    assert!(!run(&["list"]).contains("PLAN_TIER"));
    run(&["set-plan", "--id", "oauth:anthropic", "--tier", "max_5x"]);
    run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "oauth:anthropic",
        "--json",
        source,
        "--replace",
        "--clear-identity",
    ]);
    assert!(!run(&["list"]).contains("PLAN_TIER"));
    let audit = run(&["audit"]);
    assert!(audit.contains("plan:oauth:anthropic|max_20x|"), "{audit}");
    assert!(run(&["verify-audit"]).contains("intact"));
}

#[test]
fn plan_cli_detected_marker_keeps_fields_and_clear_reveals_detection() {
    use base64::Engine;
    let vault = GrantCliVault::new("detected-plan-cli");
    vault.bootstrap();
    let claims = serde_json::json!({"https://api.openai.com/auth":{"chatgpt_account_id":"account","chatgpt_plan_type":"pro"}});
    let token = format!(
        "e30.{}.sig",
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&claims).unwrap())
    );
    let path = vault.root.join("auth.json");
    std::fs::write(
        &path,
        serde_json::to_vec(
            &serde_json::json!({"refresh":"refresh","access":token,"expires":4102444800000_i64}),
        )
        .unwrap(),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = vault.run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    run(&[
        "import",
        "--source",
        "opencode",
        "--id",
        "chatgpt:openai",
        "--json",
        path.to_str().unwrap(),
    ]);
    let tier = |list: String| {
        let fields = list
            .lines()
            .find(|line| line.contains("chatgpt:openai"))
            .unwrap()
            .split_whitespace()
            .collect::<Vec<_>>();
        assert_eq!(fields.len(), 6, "{list}");
        fields[5].to_owned()
    };
    let list = run(&["list"]);
    assert!(list.contains("* detected subscription tier"));
    assert_eq!(tier(list), "pro_200*");
    run(&["set-plan", "--id", "chatgpt:openai", "--tier", "pro_100"]);
    assert_eq!(tier(run(&["list"])), "pro_100");
    run(&["set-plan", "--id", "chatgpt:openai", "--clear"]);
    assert_eq!(tier(run(&["list"])), "pro_200*");
}

/// Path to the vault's agent-secret tables without taking a lease or a key.
///
/// The listing is plaintext-only on purpose, so a test can read it exactly as
/// `ck auth secret list` does: no master key, no daemon, no write access.
fn agent_secret_listing(
    data_dir: &std::path::Path,
) -> credentials_core::store::OperatorSecretListing {
    // A refused put never migrated the store: it had nothing to write, so the CLI never
    // opened it with a key. To a caller asking what is stored, that is the same fact as an
    // empty vault.
    credentials_core::store::list_agent_secrets_read_only(&data_dir.join("store.db"))
        .expect("the store file is readable")
        .unwrap_or_default()
}

/// Give the secret `name` a permanent `scope` grant through the vault's own gate.
///
/// Simpler than driving the phone's signed-envelope ceremony here, and it exercises the
/// same stored-grant shape: the consumer under test is the release path, not the
/// signature verification the core crate already covers exhaustively.
fn grant_permanently(data_dir: &std::path::Path, key_path: &std::path::Path, name: &str) {
    use credentials_core::audit::{AuditOp, AuditRecord};
    let path = data_dir.join("store.db");
    let incarnation = credentials_core::store::list_agent_secrets_read_only(&path)
        .unwrap()
        .unwrap()
        .secrets
        .into_iter()
        .find(|secret| secret.name == name)
        .expect("the secret exists before its grant")
        .incarnation;
    let now = 1;
    let grant_id = credentials_core::agent_secret::request_id(now).unwrap();
    // The grant row goes in first, on its own connection, and the audit entry second
    // through the store's leased appender: that keeps the chain's tip the last write, the
    // same order the approve transaction leaves behind.
    let conn = rusqlite::Connection::open(&path).unwrap();
    let covered = credentials_core::test_support::secret_fixtures::website_review(
        &conn,
        name,
        &incarnation,
        None,
    )
    .unwrap();
    conn.execute(
        "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,covered) VALUES (?1,?2,?3,'reserved:prefrontal-core','head','H','scope','permanent',0,?4,?5,?6)",
        rusqlite::params![grant_id, name, incarnation, now, "0".repeat(64), covered],
    )
    .unwrap();
    drop(conn);
    let store = open_leased_store(data_dir, key_path);
    store
        .append_audit(&AuditRecord {
            op: AuditOp::SecretGrantCreate,
            credential_id: Some(format!("secret|{name}")),
            payload_hash: Some("0".repeat(64)),
            actor: "test".into(),
            alarm: None,
        })
        .unwrap();
}

/// Open the vault the way the CLI does, with the operator key file as the key source.
fn open_leased_store(data_dir: &std::path::Path, key_path: &std::path::Path) -> EncryptedStore {
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: data_dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let key = credentials_core::resolver::resolve(
        &credentials_core::resolver::ResolverConfig {
            data_dir: data_dir.to_path_buf(),
            source: credentials_core::resolver::KeySource::OperatorPath {
                path: key_path.to_path_buf(),
            },
        },
        None,
    )
    .unwrap();
    let sqlite = open_sqlite(&descriptor).unwrap();
    EncryptedStore::migrate_with_key(&sqlite, &key).unwrap();
    EncryptedStore::open(sqlite, key).unwrap()
}

/// The canary used everywhere a test needs a value that must never surface.
const MATERIAL_CANARY: &str = "sk-canary-0f7d2a91-never-print";

/// Write a material file with the given mode. The 0600 case is the one the CLI accepts.
fn material_file(root: &std::path::Path, mode: u32, body: &str) -> PathBuf {
    use std::io::Write;
    let path = root.join("secret-material");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    // Windows has no mode bits; the file custody there is the owner-only DACL.
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options.open(&path).unwrap();
    file.write_all(body.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    drop(file);
    path
}

#[test]
fn secret_put_scope_validation_names_invalid_fields_without_storing() {
    let vault = GrantCliVault::new("secret-put-scope-validation");
    // A refused put must not even run the schema steps, so start without them.
    vault.bootstrap_without_schema();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let long_prefix = format!("/{}", "a".repeat(1024));
    let long_name = "a".repeat(65);
    let long_host = "a".repeat(254);
    let long_location = format!("header:{}", "a".repeat(65));
    let cases = [
        ("api-key", "--path-prefix", "/v1/watch/", "use /v1/watch"),
        ("api-key", "--path-prefix", "/", "omit --path-prefix"),
        (
            "api-key",
            "--path-prefix",
            "v1/watch",
            "must start with '/'",
        ),
        (
            "api-key",
            "--path-prefix",
            "/v1//watch",
            "must not contain '//'",
        ),
        (
            "api-key",
            "--path-prefix",
            "/v1/../watch",
            "no dot segments",
        ),
        (
            "api-key",
            "--path-prefix",
            "/v1/%2fwatch",
            "percent escapes",
        ),
        (
            "api-key",
            "--path-prefix",
            long_prefix.as_str(),
            "1024 bytes",
        ),
        (
            "api-key",
            "--host",
            "X.test",
            "plain lowercase DNS host name",
        ),
        (
            "api-key",
            "--host",
            "127.0.0.1",
            "this computer, link-local and multicast addresses are not allowed",
        ),
        ("api-key", "--host", long_host.as_str(), "253 bytes"),
        (
            "api-key",
            "--location",
            "header:Authorization",
            "not Host, Cookie, Content-Length or Authorization",
        ),
        (
            "api-key",
            "--location",
            "query:bad/name",
            "query:<ASCII letters",
        ),
        (
            "api-key",
            "--location",
            "json_pointer:/bad~2",
            "only ~0 and ~1 escapes",
        ),
        ("api-key", "--location", long_location.as_str(), "64 bytes"),
        (
            "site-login",
            "--origin",
            "https://x.test/",
            "no user information, path, query, fragment or other port",
        ),
        (
            "site-login",
            "--origin",
            "http://x.test",
            "must be https://",
        ),
        (
            "api-key",
            "--name",
            "bad/name",
            "must start with an ASCII letter or digit",
        ),
        ("api-key", "--name", long_name.as_str(), "64 bytes"),
    ];
    for (kind, flag, value, rule) in cases {
        let mut args = vec!["secret", "put", "--kind", kind];
        if flag != "--name" {
            args.extend(["--name", "ops-key"]);
        }
        if kind == "api-key" && flag != "--host" {
            args.extend(["--host", "x.test"]);
        }
        args.extend([flag, value, "--material-file", file.to_str().unwrap()]);
        let refused = vault.run(&args);
        assert!(!refused.status.success(), "{flag} was accepted");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains(flag), "{stderr}");
        assert!(stderr.contains(rule), "{stderr}");
        assert!(!stderr.contains("invalid_credential_id"), "{stderr}");
        assert!(!stderr.contains(MATERIAL_CANARY), "{stderr}");
        let list = vault.run(&["secret", "list"]);
        assert!(
            list.status.success(),
            "{}",
            String::from_utf8_lossy(&list.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&list.stdout).trim(),
            "no Fonso secret tables yet"
        );
    }

    let put = vault.run(&[
        "secret",
        "put",
        "--name",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--path-prefix",
        "/v1/watch",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    let list = vault.run(&["secret", "list"]);
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("ops-key agent_api_key active"), "{text}");
    assert!(
        text.contains("rule=x.test/v1/watch location=authorization_bearer"),
        "{text}"
    );
}

#[test]
fn secret_edit_offline_never_prompts_or_changes_the_row() {
    let vault = GrantCliVault::new("secret-edit-offline");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, "test-only-initial-key");
    let put = vault.run(&[
        "secret",
        "put",
        "--name",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    let row = || {
        let out = vault.run(&["secret", "list"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };
    let before = row();
    let refused = vault.run(&["secret", "edit", "--name", "ops-key", "--new-value"]);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("start the vault module before editing a saved secret"),
        "{stderr}"
    );
    assert!(!stderr.contains("API key:"), "{stderr}");
    assert_eq!(row(), before);
}

#[test]
fn secret_put_scope_validation_precedes_material_daemon_and_lease() {
    let vault = GrantCliVault::new("secret-put-scope-preflight");
    let refused = cli()
        .args([
            "secret",
            "put",
            "--name",
            "ops-key",
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--path-prefix",
            "/v1/watch/",
            "--material-file",
        ])
        .arg(vault.root.join("missing-material"))
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .env(
            "SUBC_CONNECTION_FILE",
            vault.root.join("missing-connection.json"),
        )
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("--path-prefix"), "{stderr}");
    assert!(stderr.contains("use /v1/watch"), "{stderr}");
    assert!(!stderr.contains("missing-material"), "{stderr}");
    assert!(!stderr.contains("missing-connection"), "{stderr}");
    assert!(!vault.data_dir.join("store.db").exists());
    assert!(!vault.key_path.exists());
}

#[test]
fn secret_put_programs_only_offline_refuses_website_flags_and_checks_the_switch() {
    let vault = GrantCliVault::new("program-secret-put-offline");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, "sample-token");
    let args = [
        "secret",
        "put",
        "program-fixture",
        "--kind",
        "api-key",
        "--material-file",
        file.to_str().unwrap(),
    ];
    let refused = vault.run(&args);
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("an api key requires --host or --rule")
    );

    let args = [&args[..], &["--programs-only"]].concat();
    for (flag, value) in [
        ("--host", "x.test"),
        ("--rule", "x.test"),
        ("--origin", "https://x.test"),
        ("--location", "authorization_bearer"),
        ("--path-prefix", "/v1"),
    ] {
        let refused = vault.run(&[&args[..], &[flag, value]].concat());
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("--programs-only cannot be combined")
        );
    }

    let off = vault.run(&["secret", "local-programs", "off"]);
    assert!(
        off.status.success(),
        "{}",
        String::from_utf8_lossy(&off.stderr)
    );
    let refused = vault.run(&args);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("secret_local_programs_disabled"));
    assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());

    let on = vault.run(&["secret", "local-programs", "on"]);
    assert!(
        on.status.success(),
        "{}",
        String::from_utf8_lossy(&on.stderr)
    );
    let put = vault.run(&[&args[..], &["--this-computer-only"]].concat());
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    assert!(!String::from_utf8_lossy(&put.stdout).contains("sample-token"));
    let path = vault.data_dir.join("store.db");
    let marked = credentials_core::store::this_computer_only_secret_names_read_only(&path).unwrap();
    assert!(marked.contains("program-fixture"));
    let conn = rusqlite::Connection::open(&path).unwrap();
    let scope: (Option<String>, String) = conn
        .query_row(
            "SELECT location, scope_json FROM agent_secrets WHERE name='program-fixture'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(scope, (None, r#"{"rules":[]}"#.into()));
}

#[test]
fn secret_put_scope_validation_accepts_site_login_origin_with_default_port() {
    let vault = GrantCliVault::new("secret-put-scope-origin");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, "operator\npassword");
    let put = vault.run(&[
        "secret",
        "put",
        "--name",
        "ops-login",
        "--kind",
        "site-login",
        "--origin",
        "https://x.test:443",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    let list = vault.run(&["secret", "list"]);
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout);
    assert!(text.contains("ops-login site_login active"), "{text}");
    assert!(text.contains("origin=https://x.test:443"), "{text}");
}

#[test]
fn secret_put_offline_stores_a_releaseable_key_and_refuses_the_name_twice() {
    let vault = GrantCliVault::new("secret-put-offline");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--path-prefix",
        "/repos/a",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    assert!(!String::from_utf8_lossy(&put.stdout).contains(MATERIAL_CANARY));
    let listing = agent_secret_listing(&vault.data_dir);
    assert_eq!(listing.secrets.len(), 1, "{listing:?}");
    let row = &listing.secrets[0];
    assert_eq!(row.name, "ops-key");
    assert_eq!(row.state, "active");
    assert_eq!(row.host.as_deref(), Some("x.test"));
    // `--location` was omitted, so the CLI default filled the bearer location for this website key.
    assert_eq!(row.location.as_deref(), Some("authorization_bearer"));
    assert!(!vault
        .run(&[
            "secret",
            "put",
            "ops-key",
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--material-file",
            file.to_str().unwrap(),
        ])
        .status
        .success());
    assert!(!String::from_utf8_lossy(
        &vault
            .run(&[
                "secret",
                "put",
                "ops-key",
                "--kind",
                "api-key",
                "--host",
                "x.test",
                "--material-file",
                file.to_str().unwrap(),
            ])
            .stderr
    )
    .contains(MATERIAL_CANARY));
}

/// The help page lists `--name` as a way to name the secret, so `put` and `delete` must
/// accept it in place of the positional name.
#[test]
fn secret_put_and_delete_accept_the_name_as_a_flag() {
    let vault = GrantCliVault::new("secret-name-flag");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "--name",
        "flag-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    assert_eq!(
        agent_secret_listing(&vault.data_dir).secrets[0].name,
        "flag-key"
    );
    let delete = vault.run(&["secret", "delete", "--name", "flag-key"]);
    assert!(
        delete.status.success(),
        "{}",
        String::from_utf8_lossy(&delete.stderr)
    );
    assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
}

#[test]
fn put_replaces_a_key_and_keeps_it_on_this_computer_in_one_command() {
    let vault = GrantCliVault::new("put-replace-this-computer-only");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, "first-value");
    let id = "opaque:kept-here";
    let put = |flags: &[&str]| {
        let mut args = vec!["put", "--id", id, "--kind", "opaque", "--payload-file"];
        args.push(file.to_str().unwrap());
        args.extend(flags);
        vault.run(&args)
    };
    let stored = || {
        let list = vault.run(&["list", "--json"]);
        assert!(list.status.success());
        let list: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
        let marked = list["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()["this_computer_only"]
            == true;
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        (store.get(id).unwrap().payload.expose().clone(), marked)
    };

    // Nothing to replace yet: the mark must not change what --replace alone does.
    let without_mark = put(&["--replace"]).status.code();
    let removed = vault.run(&["remove", "--id", id]);
    assert_eq!(removed.status.success(), without_mark == Some(0));
    let with_mark = put(&["--replace", "--this-computer-only"]);
    assert_eq!(
        with_mark.status.code(),
        without_mark,
        "{}",
        String::from_utf8_lossy(&with_mark.stderr)
    );
    if without_mark == Some(0) {
        assert_eq!(stored(), (b"first-value".to_vec(), true));
        assert!(vault.run(&["remove", "--id", id]).status.success());
    }

    assert!(put(&[]).status.success());
    assert_eq!(stored(), (b"first-value".to_vec(), false));
    std::fs::write(&file, "second-value").unwrap();
    let replaced = put(&["--replace", "--this-computer-only"]);
    assert!(
        replaced.status.success(),
        "{}",
        String::from_utf8_lossy(&replaced.stderr)
    );
    assert_eq!(stored(), (b"second-value".to_vec(), true));
}

#[test]
fn secret_this_computer_only_marks_on_put_or_later_and_list_shows_the_mark() {
    let vault = GrantCliVault::new("secret-this-computer-only");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = |name: &str, marked: bool| {
        let mut args = vec![
            "secret",
            "put",
            name,
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--material-file",
            file.to_str().unwrap(),
        ];
        if marked {
            args.push("--this-computer-only");
        }
        let output = vault.run(&args);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    put("marked-key", true);
    put("plain-key", false);
    let listed = |name: &str| {
        let list = vault.run(&["secret", "list"]);
        assert!(list.status.success());
        String::from_utf8_lossy(&list.stdout)
            .lines()
            .find(|line| line.starts_with(&format!("{name} ")))
            .unwrap_or_else(|| panic!("{name} is listed"))
            .to_owned()
    };
    assert!(listed("marked-key").ends_with("  (this computer only)"));
    assert!(!listed("plain-key").contains("this computer only"));

    // A secret that never synced is marked without a confirmation.
    let mark = vault.run(&["secret", "this-computer-only", "--name", "plain-key"]);
    assert!(
        mark.status.success(),
        "{}",
        String::from_utf8_lossy(&mark.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&mark.stdout).trim(),
        "secret plain-key: this_computer_only=true"
    );
    assert!(listed("plain-key").ends_with("  (this computer only)"));
}

#[test]
fn secret_list_and_delete_name_the_computer_of_a_sudo_password() {
    const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SECOND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let vault = GrantCliVault::new("secret-other-computer");
    vault.bootstrap();
    let ok = |args: &[&str]| {
        let output = vault.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {stderr}");
        String::from_utf8(output.stdout).unwrap()
    };
    // What the daemon does at each start.
    let starts_on = |machine: &str| {
        open_leased_store(&vault.data_dir, &vault.key_path)
            .settle_local_programs(Some(machine))
            .unwrap();
    };
    ok(&["secret", "local-programs", "on"]);
    starts_on(FIRST);
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = |name: &str, more: &[&str]| {
        let mut args = vec!["secret", "put", name, "--kind", "local-program"];
        args.extend(["--program", "sudo", "--target", "root", "--material-file"]);
        args.push(file.to_str().unwrap());
        args.extend(more);
        ok(&args);
    };
    put("sudo", &[]);
    put("kept", &["--this-computer-only"]);
    let list = ok(&["secret", "list"]);
    let kept = list.lines().find(|line| line.starts_with("kept ")).unwrap();
    assert!(kept.ends_with("  (this computer only)"), "{list}");
    assert!(!list.contains("computer="), "{list}");

    starts_on(SECOND);
    let list = ok(&["secret", "list"]);
    let scope = "program=sudo use=sudo_password target=root";
    let elsewhere = format!(
        "sudo local_program active {scope} computer=fed-computer:{FIRST}  (works only on that computer)"
    );
    assert!(list.lines().any(|line| line == elsewhere), "{list}");
    assert!(
        list.contains(&format!("kept local_program other_computer {scope}")),
        "{list}"
    );
    assert!(list.contains("came here with the vault of another computer"));
    assert!(!list.contains(MATERIAL_CANARY));

    let computer = format!("fed-computer:{FIRST}");
    open_leased_store(&vault.data_dir, &vault.key_path)
        .record_computer_names(&[(computer.clone(), "Linden".to_owned())].into())
        .unwrap();
    let named = ok(&["secret", "list"]);
    assert!(
        named.contains(&format!(
            "computer={computer} (Linden)  (works only on Linden)"
        )),
        "{named}"
    );

    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    conn.execute(
        "UPDATE settings SET value = x'ff' WHERE name = 'federation.computer_names'",
        [],
    )
    .unwrap();
    drop(conn);
    let unreadable = ok(&["secret", "list"]);
    assert!(
        unreadable.lines().any(|line| line == elsewhere),
        "{unreadable}"
    );

    // Without the computer, the name means this computer's own secret, and it has none.
    assert!(!vault.run(&["secret", "delete", "sudo"]).status.success());
    // The delete lookup also reads computer names, so restore the setting first.
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    conn.execute(
        "DELETE FROM settings WHERE name = 'federation.computer_names'",
        [],
    )
    .unwrap();
    drop(conn);
    assert_eq!(
        ok(&["secret", "delete", "sudo", "--computer", &computer]),
        format!("deleted secret sudo of {computer}\n")
    );
    assert!(!ok(&["secret", "list"]).contains("computer="));
    let again = vault.run(&["secret", "delete", "sudo", "--computer", &computer]);
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("no secret sudo of that computer"));
}

#[cfg(windows)]
#[test]
fn secret_put_says_when_other_accounts_can_read_the_material_file() {
    use subc_os::windows_acl::test_support::apply_sddl;
    let vault = GrantCliVault::new("secret-put-open-file");
    vault.bootstrap();
    let hint = "Other people with an account on this computer can read the file you gave. \
                The secret is saved, so delete that file.";
    for (name, access, said) in [
        ("private-key", None, false),
        ("open-key", Some("D:P(A;;FR;;;WD)"), true),
        // A rule with a condition: nobody can tell from it alone who gets access.
        (
            "unclear-key",
            Some("D:P(XA;;FR;;;WD;(Member_of {SID(BA)}))(A;;FR;;;WD)"),
            false,
        ),
    ] {
        let file = vault.root.join(name);
        subc_os::windows_acl::create_private_file(&file).unwrap();
        std::fs::write(&file, MATERIAL_CANARY).unwrap();
        if let Some(access) = access {
            apply_sddl(&file, access, false).unwrap();
        }
        let put = vault.run(&[
            "secret",
            "put",
            name,
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--material-file",
            file.to_str().unwrap(),
        ]);
        let stderr = String::from_utf8_lossy(&put.stderr);
        assert!(put.status.success(), "{name}: {stderr}");
        assert_eq!(stderr.contains(hint), said, "{name}: {stderr}");
        assert!(!stderr.contains(MATERIAL_CANARY), "{name}: {stderr}");
    }
}

#[test]
fn secret_put_refuses_a_material_file_that_is_not_0600_or_is_malformed_without_naming_its_content()
{
    let vault = GrantCliVault::new("secret-put-file-rules");
    vault.bootstrap();
    // Mode bits exist only on Unix. On Windows the CLI checks the file's DACL instead,
    // which a mode-based fixture cannot exercise, so this arm runs on Unix only.
    #[cfg(unix)]
    {
        let permissive = material_file(&vault.root, 0o644, MATERIAL_CANARY);
        let refused = vault.run(&[
            "secret",
            "put",
            "ops-key",
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--material-file",
            permissive.to_str().unwrap(),
        ]);
        assert!(!refused.status.success());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        // The message names the path and the rule, and never the content.
        assert!(stderr.contains(permissive.to_str().unwrap()), "{stderr}");
        assert!(stderr.contains("0600"), "{stderr}");
        assert!(!stderr.contains(MATERIAL_CANARY), "{stderr}");
        assert!(!String::from_utf8_lossy(&refused.stdout).contains(MATERIAL_CANARY));
        // Nothing was stored.
        assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
        std::fs::remove_file(&permissive).unwrap();
    }
    // A site login file that does not carry a username and password line.
    let malformed = material_file(&vault.root, 0o600, "only-one-line");
    let refused = vault.run(&[
        "secret",
        "put",
        "ops-login",
        "--kind",
        "site-login",
        "--origin",
        "https://x.test",
        "--material-file",
        malformed.to_str().unwrap(),
    ]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains(malformed.to_str().unwrap()), "{stderr}");
    assert!(stderr.contains("username"), "{stderr}");
    assert!(!stderr.contains("only-one-line"), "{stderr}");
}

#[test]
fn secret_put_stores_a_site_login_and_keeps_the_material_out_of_every_output() {
    let vault = GrantCliVault::new("secret-put-login");
    vault.bootstrap();
    let file = material_file(
        &vault.root,
        0o600,
        &format!(
            "ops-user\n{MATERIAL_CANARY}\notpauth://totp/x:y?secret=JBSWY3DPEHPK3PXP&digits=6"
        ),
    );
    let put = vault.run(&[
        "secret",
        "put",
        "ops-login",
        "--kind",
        "site-login",
        "--origin",
        "https://x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    let listing = agent_secret_listing(&vault.data_dir);
    assert_eq!(listing.secrets[0].kind, "site_login");
    assert_eq!(listing.secrets[0].origin.as_deref(), Some("https://x.test"));
    // The audit chain records one `secret_store` row whose payload is a digest, and no
    // canary: not the password and not the TOTP seed.
    let audit = vault.run(&["audit", "--limit", "50"]);
    let audit_text = format!(
        "{}{}",
        String::from_utf8_lossy(&audit.stdout),
        String::from_utf8_lossy(&audit.stderr)
    );
    assert!(audit_text.contains("secret_store"), "{audit_text}");
    for canary in [MATERIAL_CANARY, "JBSWY3DPEHPK3PXP"] {
        assert!(!audit_text.contains(canary), "{canary} in {audit_text}");
    }
    let list = vault.run(&["secret", "list"]);
    let list_text = format!(
        "{}{}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );
    assert!(!list_text.contains(MATERIAL_CANARY), "{list_text}");
    assert!(!list_text.contains("JBSWY3DPEHPK3PXP"), "{list_text}");
}

#[test]
fn secret_put_never_takes_material_from_argv() {
    let vault = GrantCliVault::new("secret-put-argv");
    vault.bootstrap();
    // `--material` is not a flag any secret verb accepts, so the invocation is refused
    // before anything could be read from it. The material is on the command line only to
    // prove the CLI refuses the SHAPE and never repeats the value: a refusal that quoted
    // the argument would put the secret in the terminal and any captured transcript, the
    // same leak as reading it from argv in the first place.
    let refused = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material",
        MATERIAL_CANARY,
    ]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("--material"), "{stderr}");
    assert!(!stderr.contains(MATERIAL_CANARY), "{stderr}");
    // The help page names the file and the prompt, and no material flag.
    let help = vault.run(&["help", "secret"]);
    let help_text = String::from_utf8_lossy(&help.stdout).to_string();
    assert!(help_text.contains("--material-file"), "{help_text}");
    assert!(help_text.contains("never read from a flag"), "{help_text}");
    assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
}

#[test]
fn secret_list_and_grants_work_with_the_daemon_down_and_show_phone_key_state() {
    let vault = GrantCliVault::new("secret-list-offline");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(put.status.success());
    // No daemon was ever started in this test, so both readers are exercising the
    // lease-free path by construction.
    let list = vault.run(&["secret", "list"]);
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout).to_string();
    assert!(text.contains("ops-key agent_api_key active"), "{text}");
    assert!(text.contains("location=authorization_bearer"), "{text}");
    assert!(!text.contains("no Fonso secrets stored"), "{text}");
    let grants = vault.run(&["secret", "grants"]);
    assert!(grants.status.success());
    // Nothing has a grant yet, so the grants listing says only that, and the secret
    // listing invents no phone state it has not seen.
    assert_eq!(
        String::from_utf8_lossy(&grants.stdout),
        "no Fonso secret grants\n"
    );
    assert!(!text.contains("phone"), "{text}");
    // Once the only secret is gone, a migrated store says it holds none, rather than
    // printing nothing, which would read the same as a listing that failed.
    let deleted = vault.run(&["secret", "delete", "ops-key"]);
    assert!(deleted.status.success(), "{deleted:?}");
    let empty = vault.run(&["secret", "list"]);
    assert!(empty.status.success());
    assert_eq!(
        String::from_utf8_lossy(&empty.stdout),
        "no Fonso secrets stored\n"
    );
}

#[test]
fn local_use_listing_cli_orders_secret_ssh_and_phone_rows_without_a_key() {
    let vault = GrantCliVault::new("local-use-listing-cli");
    vault.bootstrap();
    assert!(vault
        .run(&["secret", "local-programs", "on"])
        .status
        .success());
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    for args in [
        vec![
            "secret",
            "put",
            "ops-key",
            "--kind",
            "api-key",
            "--host",
            "localhost",
            "--material-file",
            file.to_str().unwrap(),
        ],
        vec![
            "secret",
            "put",
            "sudo",
            "--kind",
            "local-program",
            "--program",
            "sudo",
            "--target",
            "root",
            "--target",
            "admin",
            "--material-file",
            file.to_str().unwrap(),
        ],
    ] {
        let out = vault.run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    let local_rows = [
        (
            "sudo-grant",
            "sudo",
            "once",
            r#"{"command":"command-canary","expects":"password","program":"sudo","purpose":"update","target":{"user":"root"},"undoable":"no","use":"sudo_password","workdir":"/private"}"#,
        ),
        (
            "z-grant",
            "signing:z",
            "hour",
            r#"{"key":{"credential_id":"signing:z","fingerprint":"SHA256:signing:z"},"program":"ssh","target":{"host":"localhost","port":22,"user":"u"},"use":"ssh_sign"}"#,
        ),
        (
            "b-grant",
            "signing:a",
            "once",
            r#"{"command":"command-canary","key":{"credential_id":"signing:a","fingerprint":"SHA256:signing:a"},"program":"ssh","target":{"host":"localhost","port":22,"user":"u"},"use":"ssh_sign","workdir":"/private"}"#,
        ),
        (
            "a-grant",
            "signing:a",
            "session",
            r#"{"key":{"credential_id":"signing:a","fingerprint":"SHA256:signing:a"},"program":"ssh","target":{"host":"localhost","port":22,"user":"u"},"use":"ssh_sign"}"#,
        ),
    ];
    for (id, name, duration, local) in local_rows {
        let incarnation: String = conn
            .query_row(
                "SELECT incarnation FROM agent_secrets WHERE name=?1",
                [name],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| "key-incarnation".into());
        conn.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,local_use,asking_member_id) VALUES (?1,?2,?3,'owner','head','H','scope',?4,2000,1000,'hash',?5,?6)", rusqlite::params![id,name,incarnation,duration,local,if name.starts_with("signing:") { "remote" } else { "" }]).unwrap();
    }
    conn.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256) SELECT 'legacy-grant',name,incarnation,'owner','head','H','scope','permanent',0,1000,'hash' FROM agent_secrets WHERE name='ops-key'", []).unwrap();
    conn.execute("INSERT INTO secret_phone_keys (fingerprint,pairing_id,deposit_pub,approval_pub,created_at_ms) VALUES ('phone-fp','pair-A',zeroblob(32),zeroblob(65),1000)", []).unwrap();
    conn.execute("UPDATE agent_secrets SET envelope=x'00'", [])
        .unwrap();
    std::fs::remove_file(&vault.key_path).unwrap();
    // The CLI must use only stored grant metadata: there is no daemon, master key or
    // decryptable secret envelope, and no SSH credential row to consult.
    let sudo_suffix =
        r#" local_use={"program":"sudo","target":{"user":"root"},"use":"sudo_password"}"#;
    let ssh_suffix = r#" asking_member=remote local_use={"program":"ssh","target":{"host":"localhost","port":22,"user":"u"},"use":"ssh_sign"}"#;
    let list = vault.run(&["secret", "list"]);
    assert!(
        list.status.success(),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&list.stdout), format!(
        "ops-key agent_api_key active rule=localhost (every path) location=authorization_bearer\n  grant legacy-grant owner/head:H scope permanent\nsudo local_program active program=sudo use=sudo_password target=admin target=root\n  grant sudo-grant owner/head:H scope once until 1970-01-01T00:00:02Z{sudo_suffix}\nssh-key signing:a SHA256:signing:a\n  grant a-grant owner/head:H scope session until 1970-01-01T00:00:02Z{ssh_suffix}\n  grant b-grant owner/head:H scope once until 1970-01-01T00:00:02Z{ssh_suffix}\nssh-key signing:z SHA256:signing:z\n  grant z-grant owner/head:H scope hour until 1970-01-01T00:00:02Z{ssh_suffix}\nphone phone-fp pairing pair-A unobserved\n"
    ));
    let grants = vault.run(&["secret", "grants"]);
    assert!(
        grants.status.success(),
        "{}",
        String::from_utf8_lossy(&grants.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&grants.stdout), format!(
        "legacy-grant secret|ops-key owner/head:H scope permanent expiry=none last_use=never\nsudo-grant secret|sudo owner/head:H scope once expiry=2000 last_use=never{sudo_suffix}\na-grant signing:a SHA256:signing:a owner/head:H scope session expiry=2000 last_use=never{ssh_suffix}\nb-grant signing:a SHA256:signing:a owner/head:H scope once expiry=2000 last_use=never{ssh_suffix}\nz-grant signing:z SHA256:signing:z owner/head:H scope hour expiry=2000 last_use=never{ssh_suffix}\n"
    ));
    conn.execute(
        "DELETE FROM secret_grants WHERE secret_name NOT GLOB 'signing:*'",
        [],
    )
    .unwrap();
    conn.execute("DELETE FROM agent_secrets", []).unwrap();
    conn.execute("DELETE FROM secret_phone_keys", []).unwrap();
    for verb in ["list", "grants"] {
        let out = vault.run(&["secret", verb]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("signing:a SHA256:signing:a"), "{text}");
        assert!(!text.contains("no Fonso secret grants"), "{text}");
        assert!(!text.contains("no Fonso secrets stored"), "{text}");
    }
    conn.execute("DELETE FROM secret_grants", []).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&vault.run(&["secret", "grants"]).stdout),
        "no Fonso secret grants\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&vault.run(&["secret", "list"]).stdout),
        "no Fonso secrets stored\n"
    );
}

#[test]
fn secret_list_and_grants_on_a_pre_migration_store_print_no_agent_secret_tables() {
    let vault = GrantCliVault::new("secret-list-premigration");
    vault.bootstrap();
    // Rebuild the store one migration short of the agent-secret tables: the faithful way
    // to reach a pre-migration store is the real chain, not a hand-written schema.
    let path = vault.data_dir.join("store.db");
    std::fs::remove_file(&path).unwrap();
    let descriptor = StorageDescriptor {
        module_id: credentials_core::contract::MODULE_ID.into(),
        storage_namespace: credentials_core::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_string_lossy().into_owned(),
        },
    };
    let sqlite = open_sqlite(&descriptor).unwrap();
    credentials_core::store::migrate_through_for_test(
        &sqlite,
        credentials_core::store::AGENT_SECRET_SCHEMA_VERSION - 1,
    )
    .unwrap();
    drop(sqlite);
    for verb in ["list", "grants"] {
        let out = vault.run(&["secret", verb]);
        assert!(
            out.status.success(),
            "{verb}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "no Fonso secret tables yet\n"
        );
    }
}

#[test]
fn every_secret_verb_refuses_a_flag_that_belongs_to_another_verb_and_has_a_help_page() {
    // A bootstrapped vault, so the refusal comes from the argument check and not from a
    // missing store. Every case names the verb being run and the flags it takes.
    let vault = GrantCliVault::new("secret-flag-refusal");
    vault.bootstrap();
    for (args, bogus) in [
        (vec!["list"], "--host"),
        (vec!["copies-check"], "--check"),
        (vec!["copies"], "--fingerprint"),
        (vec!["grants"], "--name"),
        (vec!["delete", "ops-key"], "--kind"),
        (vec!["revoke"], "--name"),
        (
            vec!["put", "ops-key", "--kind", "api-key", "--host", "x.test"],
            "--grant-id",
        ),
        (vec!["phone-gate", "status"], "--name"),
        (vec!["desktop-confirm", "status"], "--name"),
    ] {
        let argv = {
            let mut argv = vec!["secret"];
            argv.extend(args.iter().copied());
            argv.push(bogus);
            argv
        };
        // `run` takes string slices, so the vector outlives the call.
        let out = vault.run(&argv);
        assert!(!out.status.success(), "{args:?} accepted {bogus}");
        let message = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            message.contains("it takes"),
            "{args:?}: a refusal must say which flags the verb takes: {message}"
        );
    }
    // Every verb is named on the page an operator reaches with `ck auth help secret`.
    let page = cli().args(["help", "secret"]).output().unwrap();
    assert!(page.status.success());
    let page = String::from_utf8_lossy(&page.stdout).to_string();
    for verb in [
        "put",
        "list",
        "copies-check",
        "copies",
        "grants",
        "delete",
        "revoke",
        "phone-gate",
        "desktop-confirm on|off|status",
    ] {
        assert!(
            page.contains(verb),
            "{verb} missing from the secret page: {page}"
        );
    }
    assert!(page.lines().all(|line| line.chars().count() <= 80));
    assert!(
        page.contains("shown: reference to revoke --grant-id"),
        "{page}"
    );
    // An unknown secret verb names itself and prints the page rather than silently doing
    // nothing.
    let unknown = cli().args(["secret", "frobnicate"]).output().unwrap();
    assert!(!unknown.status.success());
    let stderr = String::from_utf8_lossy(&unknown.stderr);
    assert!(stderr.contains("frobnicate"), "{stderr}");
    assert!(stderr.contains("put"), "{stderr}");
}

#[test]
fn secret_shown_grants_help_names_both_lists_and_the_revoke_reference() {
    for (verb, detail) in [
        ("list", "separate remote reports with unknown signers"),
        ("grants", "remote reports with unknown signers"),
        (
            "revoke",
            "revocation has started, not that access has already stopped",
        ),
    ] {
        let out = cli().args(["help", "secret", verb]).output().unwrap();
        assert!(out.status.success(), "{verb}: {:?}", out.stderr);
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(detail), "{text}");
        assert!(
            text.lines().all(|line| line.chars().count() <= 80),
            "{text}"
        );
        if verb == "revoke" {
            assert!(text.contains("--grant-id <id-or-reference>"), "{text}");
            assert!(
                text.contains("shown: reference from\nsecret list or secret grants"),
                "{text}"
            );
        }
    }
}

#[test]
fn secret_put_unusable_key_messages_and_no_write_online_and_offline() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    const SHORT: &str = "abcdefghijklmno";
    const GOOD: &str = "abcdefghijklmnop";
    const LINE_BREAK: &str = "synthetic-key\nline-two";
    const TOO_SHORT: &str = "This key is too short. A Fonso can only use service keys with at least 16 characters. Nothing was saved. Did you paste the whole key?";
    for online in [false, true] {
        let vault = GrantCliVault::new("secret-put-unusable");
        vault.bootstrap();
        drop(open_leased_store(&vault.data_dir, &vault.key_path));
        let file = material_file(&vault.root, 0o600, "");
        let peer = online.then(|| ProviderRoutePeer::start(&vault));
        let run = |name, location, key| {
            std::fs::write(&file, key).unwrap();
            let mut command = cli();
            command
                .args([
                    "secret",
                    "put",
                    name,
                    "--kind",
                    "api-key",
                    "--host",
                    "x.test",
                    "--location",
                    location,
                    "--material-file",
                ])
                .arg(&file)
                .arg("--data-dir")
                .arg(&vault.data_dir)
                .arg("--key-path")
                .arg(&vault.key_path);
            if let Some(peer) = &peer {
                command
                    .arg("--subc")
                    .arg(&peer.connection)
                    .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
            }
            command.output().unwrap()
        };
        let count_stores = || {
            rusqlite::Connection::open(vault.data_dir.join("store.db"))
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM audit_log WHERE op='secret_store'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
        };
        let before = count_stores();
        let assert_usage = |out: std::process::Output, message| {
            assert_eq!(out.status.code(), Some(1));
            assert!(out.stdout.is_empty());
            assert_eq!(
                String::from_utf8_lossy(&out.stderr),
                format!("error: {message}\n")
            );
        };
        for (key, message) in [
            (SHORT, TOO_SHORT),
            ("synthetic-{{ck-secret:foreign}}", "This is a placeholder, not a key. Nothing was saved."),
            (LINE_BREAK, "This key has a character that can't be sent in a web request, for example a line break or an accent. Nothing was saved."),
        ] {
            assert_usage(run("service-key", "authorization_bearer", key), message);
            assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
            assert_eq!(count_stores(), before);
        }
        assert!(run("service-key", "authorization_bearer", GOOD)
            .status
            .success());
        assert_usage(run("service-key", "authorization_bearer", SHORT), TOO_SHORT);
        assert!(run("query-key", "query:token", LINE_BREAK).status.success());
        assert_eq!(agent_secret_listing(&vault.data_dir).secrets.len(), 2);
        assert_eq!(count_stores(), before + 2);
    }
}

#[test]
fn secret_put_unusable_key_from_stdin_is_not_echoed_or_stored() {
    use std::io::Write;
    use std::process::Stdio;
    let vault = GrantCliVault::new("secret-put-stdin-unusable");
    vault.bootstrap();
    let mut child = cli()
        .args([
            "secret",
            "put",
            "stdin-key",
            "--kind",
            "api-key",
            "--host",
            "x.test",
        ])
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{{ck-secret:foreign}}\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(
        out.stderr,
        b"API key: error: This is a placeholder, not a key. Nothing was saved.\n"
    );
    assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
}

#[test]
fn secret_put_online_uses_the_admin_mac_and_the_same_record_invariants() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("secret-put-online");
    vault.bootstrap();
    let peer = ProviderRoutePeer::start(&vault);
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = cli()
        .args([
            "secret",
            "put",
            "ops-key",
            "--kind",
            "api-key",
            "--host",
            "x.test",
            "--material-file",
            file.to_str().unwrap(),
            "--data-dir",
        ])
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .arg("--subc")
        .arg(&peer.connection)
        .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
        .output()
        .unwrap();
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    {
        let ops = peer.observed.lock().unwrap();
        let put_ops: Vec<_> = ops
            .iter()
            .filter(|op| op["op"] == "admin.secret_put")
            .collect();
        assert_eq!(put_ops.len(), 1, "{ops:?}");
        // The material crossed the admin op as base64 text, so the peer -- which decodes
        // the body -- must not be able to read it as a plaintext field.
        assert!(!put_ops[0].to_string().contains(MATERIAL_CANARY));
    }
    let listing = agent_secret_listing(&vault.data_dir);
    assert_eq!(listing.secrets[0].state, "active");
    assert_eq!(
        listing.secrets[0].location.as_deref(),
        Some("authorization_bearer")
    );
    // The daemon-backed delete removes what the daemon-backed put created.
    let delete = cli()
        .args(["secret", "delete", "ops-key", "--data-dir"])
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .arg("--subc")
        .arg(&peer.connection)
        .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
        .output()
        .unwrap();
    assert!(
        delete.status.success(),
        "{}",
        String::from_utf8_lossy(&delete.stderr)
    );
    assert!(agent_secret_listing(&vault.data_dir).secrets.is_empty());
}

#[test]
fn secret_put_programs_only_online_sends_v4_without_website_fields() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        return;
    }
    let vault = GrantCliVault::new("program-secret-put-online");
    vault.bootstrap();
    let on = vault.run(&["secret", "local-programs", "on"]);
    assert!(
        on.status.success(),
        "{}",
        String::from_utf8_lossy(&on.stderr)
    );
    let peer = ProviderRoutePeer::start(&vault);
    let file = material_file(&vault.root, 0o600, "sample-token");
    let samples: Vec<serde_json::Value> = [
        include_str!("../../credentials-core/tests/fixtures/program_secret_put/v4.json"),
        include_str!(
            "../../credentials-core/tests/fixtures/program_secret_put/v4-this-computer-only.json"
        ),
    ]
    .into_iter()
    .map(|sample| serde_json::from_str(sample).unwrap())
    .collect();
    for sample in &samples {
        let mut cmd = cli();
        cmd.args([
            "secret",
            "put",
            sample["name"].as_str().unwrap(),
            "--kind",
            "api-key",
            "--programs-only",
            "--material-file",
        ])
        .arg(&file)
        .arg("--data-dir")
        .arg(&vault.data_dir)
        .arg("--key-path")
        .arg(&vault.key_path)
        .arg("--subc")
        .arg(&peer.connection)
        .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1");
        if sample["this_computer_only"] == true {
            cmd.arg("--this-computer-only");
        }
        let put = cmd.output().unwrap();
        assert!(
            put.status.success(),
            "{}",
            String::from_utf8_lossy(&put.stderr)
        );
    }
    let ops = peer.observed.lock().unwrap();
    let observed: Vec<_> = ops
        .iter()
        .filter(|op| op["op"] == "admin.secret_put")
        .collect();
    assert_eq!(observed, samples.iter().collect::<Vec<_>>());
}

/// An operator `put` produces a record that releases exactly like a deposited one, and
/// the operator revoke removes the grant that allowed it.
///
/// The grant is seeded directly rather than by approving a pending request: the phone's
/// signed-envelope ceremony is core's own deeply covered subject, and what this test has
/// to prove is that the CLI's stored record opens and serves.
#[test]
fn a_put_secret_releases_to_an_agent_and_operator_revoke_removes_the_grant() {
    use credentials_core::agent_secret::{AskingScope, SecretSender, SecretUse, UseTarget};
    let vault = GrantCliVault::new("secret-put-release");
    vault.bootstrap();
    // The operator stores the key without a --location, which is the shape the spec calls
    // out: it must still release, through the bearer location, and stay non-corrupt.
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--path-prefix",
        "/repos/a",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    // A statement always names the vault's own member id, so the vault needs one before
    // any call can reach the approval step.
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    store
        .set_federation_self_member_audited(
            "fed-computer:22222222222222222222222222222222",
            credentials_core::audit::AuditCtx::admin(
                credentials_core::audit::AuditOp::FederationSelfSet,
            ),
        )
        .unwrap();
    drop(store);
    let call = SecretUse {
        name: "ops-key".into(),
        sender: SecretSender::Aft,
        scope: AskingScope {
            owner: "reserved:prefrontal-core".into(),
            kind: "head".into(),
            scope_ref: "H".into(),
            epoch: 1,
        },
        worker_parent: None,
        coverage: "scope".into(),
        agent_id: None,
        target: UseTarget::ApiKey {
            scheme: "https".into(),
            query: None,
            host: "x.test".into(),
            port: 443,
            path: "/repos/a/issues/1".into(),
        },
    };
    // Without a grant the call asks for approval, which is what a real agent sees before
    // anyone has said yes.
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let request = store
        .secret_use(&call, || 1)
        .map_or_else(|e| e.error.body(), |o| o.reply);
    assert_eq!(request["status"], "approval_required", "{request}");
    drop(store);
    grant_permanently(&vault.data_dir, &vault.key_path, "ops-key");
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let released = store.secret_use(&call, || 2).unwrap();
    assert_eq!(released.reply["status"], "released", "{:?}", released.reply);
    assert_eq!(released.reply["location"], "authorization_bearer");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(released.reply["key_b64url"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), MATERIAL_CANARY);
    drop(store);
    let grants = credentials_core::store::list_agent_secret_grants_read_only(
        &vault.data_dir.join("store.db"),
    )
    .unwrap();
    let (grant_id, _, _) = grants
        .into_iter()
        .find(|(_, name, _)| name == "ops-key")
        .expect("the seeded grant is listed for the operator");
    let revoke = vault.run(&["secret", "revoke", "--grant-id", &grant_id]);
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&revoke.stdout).trim(),
        format!("revoked grant {grant_id}")
    );
    let listing = agent_secret_listing(&vault.data_dir);
    let ops = listing
        .secrets
        .iter()
        .find(|secret| secret.name == "ops-key")
        .expect("the operator's secret survives a grant revoke");
    assert!(ops.grants.is_empty(), "{ops:?}");
    assert_eq!(ops.state, "active");
}

/// Store a flow grant for `name` on the operator's own store file.
///
/// The phone-approval ceremony lives in the module's contract tests; here the subject is
/// what `ck auth secret` prints and revokes, so the row is written directly.
fn add_flow_grant(data_dir: &std::path::Path, grant_id: &str, name: &str, install: &str) {
    let path = data_dir.join("store.db");
    let incarnation = credentials_core::store::list_agent_secrets_read_only(&path)
        .unwrap()
        .unwrap()
        .secrets
        .into_iter()
        .find(|secret| secret.name == name)
        .expect("the secret exists before its grant")
        .incarnation;
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256) VALUES (?1,?2,?3,'daily-fetch',7,?4,?5,'[\"GET\"]',10,?6)",
        rusqlite::params![grant_id, name, incarnation, "0".repeat(64), install, "0".repeat(64)],
    )
    .unwrap();
}

#[test]
fn secret_list_and_grants_name_a_flow_holder_and_revoke_removes_one_grant() {
    let vault = GrantCliVault::new("secret-flow-holder");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    add_flow_grant(&vault.data_dir, "flow-grant-a", "ops-key", "install-A");
    add_flow_grant(&vault.data_dir, "flow-grant-b", "ops-key", "install-B");
    let holder = "flow:daily-fetch@7/install-A";

    let list = vault.run(&["secret", "list"]);
    assert!(
        list.status.success(),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let text = String::from_utf8_lossy(&list.stdout).to_string();
    let line = text
        .lines()
        .find(|line| line.contains("grant flow-grant-a"))
        .unwrap_or_else(|| panic!("flow grant row missing from:\n{text}"));
    assert_eq!(
        line.split_whitespace().collect::<Vec<_>>(),
        ["grant", "flow-grant-a", holder, "version", "methods=GET"],
        "{text}"
    );
    // A site login has no methods, so its row stops at the duration.
    assert!(text.contains("grant flow-grant-b flow:daily-fetch@7/install-B version methods=GET"));

    let grants = vault.run(&["secret", "grants"]);
    assert!(grants.status.success());
    let grants = String::from_utf8_lossy(&grants.stdout).to_string();
    assert!(!grants.contains("no Fonso secret grants"), "{grants}");
    assert!(
        grants.contains(&format!("flow-grant-a secret|ops-key {holder} version")),
        "{grants}"
    );
    assert!(
        grants.contains("flow-grant-b secret|ops-key flow:daily-fetch@7/install-B version"),
        "{grants}"
    );
    // A flow grant never expires, and the line still names every field an agent grant
    // does, so an operator reading either row reads the same columns.
    assert!(grants.contains("expiry=none"), "{grants}");

    // Revoking one grant by id, the operator's single-grant path, leaves the other.
    let revoke = vault.run(&["secret", "revoke", "--grant-id", "flow-grant-a"]);
    assert!(
        revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&revoke.stdout).trim(),
        "revoked grant flow-grant-a"
    );
    let listing = agent_secret_listing(&vault.data_dir);
    let ids: Vec<String> = listing.secrets[0]
        .flow_grants
        .iter()
        .map(|grant| grant.grant_id.clone())
        .collect();
    assert_eq!(ids, ["flow-grant-b"]);
    let list = vault.run(&["secret", "list"]);
    assert!(list.status.success());
    let text = String::from_utf8_lossy(&list.stdout).to_string();
    assert!(!text.contains("flow-grant-a"), "{text}");
    assert!(text.contains("flow:daily-fetch@7/install-B"), "{text}");
    let grants = vault.run(&["secret", "grants"]);
    assert!(grants.status.success());
    let text = String::from_utf8_lossy(&grants.stdout);
    assert!(!text.contains("flow-grant-a"), "{text}");
    assert!(!text.contains("no Fonso secret grants"), "{text}");
    assert!(
        text.contains("flow-grant-b secret|ops-key flow:daily-fetch@7/install-B version"),
        "{text}"
    );
}

#[test]
fn secret_list_and_grants_name_the_asking_member_only_for_a_forwarded_grant() {
    let vault = GrantCliVault::new("secret-asking-member");
    vault.bootstrap();
    let file = material_file(&vault.root, 0o600, MATERIAL_CANARY);
    let put = vault.run(&[
        "secret",
        "put",
        "ops-key",
        "--kind",
        "api-key",
        "--host",
        "x.test",
        "--material-file",
        file.to_str().unwrap(),
    ]);
    assert!(
        put.status.success(),
        "{}",
        String::from_utf8_lossy(&put.stderr)
    );
    // One local and one forwarded grant of each kind, written directly like
    // `add_flow_grant` does: the subject here is what the listing prints.
    let asker = "fed-computer:33333333333333333333333333333333";
    add_flow_grant(&vault.data_dir, "flow-local", "ops-key", "install-A");
    add_flow_grant(&vault.data_dir, "flow-remote", "ops-key", "install-A");
    let path = vault.data_dir.join("store.db");
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute(
        "INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256) SELECT grant_id,'ops-key',incarnation,'reserved:prefrontal-core','head','H','scope','permanent',0,10,'digest' FROM (SELECT 'agent-local' AS grant_id UNION ALL SELECT 'agent-remote') CROSS JOIN agent_secrets WHERE name='ops-key'",
        [],
    )
    .unwrap();
    for table in ["secret_grants", "secret_flow_grants"] {
        conn.execute(
            &format!("UPDATE {table} SET asking_member_id=?1 WHERE grant_id LIKE '%-remote'"),
            [asker],
        )
        .unwrap();
    }
    drop(conn);
    let suffix = format!(" asking_member={asker}");

    for verb in ["list", "grants"] {
        let out = vault.run(&["secret", verb]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        for id in ["agent-local", "agent-remote", "flow-local", "flow-remote"] {
            let line = text
                .lines()
                .find(|line| line.contains(id))
                .unwrap_or_else(|| panic!("{verb}: {id} missing from:\n{text}"));
            if id.ends_with("-remote") {
                assert!(line.ends_with(&suffix), "{verb}: {line}");
            } else {
                assert!(!line.contains("asking_member"), "{verb}: {line}");
            }
        }
    }
}

fn drive_anthropic_oauth_login(
    data_dir: &std::path::Path,
    key_path: &std::path::Path,
    extra_args: &[&str],
) -> (bool, String) {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    let token_listener = TcpListener::bind("127.0.0.1:0").expect("bind token server");
    let origin = format!("http://{}", token_listener.local_addr().unwrap());
    let wire = serde_json::json!({
        "authorize_url": format!("{origin}/authorize"),
        "token_url": format!("{origin}/token"),
        "redirect_uri": "http://127.0.0.1:1/callback",
        "code_redirect_uri": format!("{origin}/code"),
    })
    .to_string();

    let token_thread = std::thread::spawn(move || {
        let (mut stream, _) = token_listener
            .accept()
            .expect("token exchange was not reached");
        stream.set_read_timeout(Some(HANG_GUARD)).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut request_line = String::new();
        reader.read_line(&mut request_line).unwrap();
        assert!(request_line.starts_with("POST /token "), "{request_line}");
        let mut len: usize = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header == "\r\n" {
                break;
            }
            if let Some(value) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                len = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; len];
        std::io::Read::read_exact(&mut reader, &mut body).unwrap();
        let resp =
            r#"{"access_token":"fake-access","refresh_token":"fake-refresh","expires_in":3600}"#;
        let out = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
            resp.len()
        );
        stream.write_all(out.as_bytes()).unwrap();
    });

    let mut cmd = cli();
    cmd.args([
        "login",
        "--provider",
        "anthropic",
        "--approve-on",
        "other",
        "--browser",
        "show",
    ]);
    cmd.args(extra_args);
    cmd.arg("--data-dir").arg(data_dir);
    cmd.arg("--key-path").arg(key_path);
    cmd.env("CK_AUTH_TEST_LOGIN_WIRE", &wire);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn login");

    let stderr = child.stderr.take().unwrap();
    let stderr_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut out = String::new();
        let mut stderr = stderr;
        let _ = stderr.read_to_string(&mut out);
        out
    });

    let stdout = child.stdout.take().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if tx.send(line.unwrap() + "\n").is_err() {
                break;
            }
        }
    });

    let mut output = String::new();
    let deadline = Instant::now() + HANG_GUARD;
    let mut state: Option<String> = None;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                output.push_str(&line);
                if line.contains("/authorize?") && state.is_none() {
                    if let Some(query) = line.split_once('?').map(|(_, q)| q) {
                        for pair in query.split('&') {
                            if let Some((key, value)) = pair.split_once('=') {
                                if key == "state" {
                                    let mut decoded = String::new();
                                    let mut bytes = value.as_bytes().iter();
                                    while let Some(&byte) = bytes.next() {
                                        match byte {
                                            b'%' => {
                                                let h1 = *bytes.next().unwrap() as char;
                                                let h2 = *bytes.next().unwrap() as char;
                                                let hex = format!("{h1}{h2}");
                                                decoded
                                                    .push(u8::from_str_radix(&hex, 16).unwrap()
                                                        as char);
                                            }
                                            b'+' => decoded.push(' '),
                                            other => decoded.push(other as char),
                                        }
                                    }
                                    state = Some(decoded);
                                    break;
                                }
                            }
                        }
                    }
                }
                if let Some(ref resolved) = state {
                    writeln!(stdin, "testcode#{resolved}").unwrap();
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        }
    }
    let resolved = state.expect("never saw the authorize URL");
    let _ = resolved;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline + Duration::from_secs(10) {
            let _ = child.kill();
            panic!("login did not complete promptly; output so far: {output}");
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => output.push_str(&line),
            Err(_) => std::thread::sleep(Duration::from_millis(10)),
        }
    };
    // The child has exited, but the reader thread may not have forwarded its last
    // lines yet. Drain until the reader hangs up at end of output, not until the
    // channel is momentarily empty, or the final "logged in" line can be lost.
    loop {
        match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(line) => output.push_str(&line),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!("login output did not end after exit; output so far: {output}")
            }
        }
    }
    let stderr = stderr_thread.join().unwrap();
    let combined = output + &stderr;
    token_thread.join().expect("token thread");
    (status.success(), combined)
}

fn list_providers(vault: &GrantCliVault, id: &str) -> String {
    let out = vault.run(&["list"]);
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let line = stdout
        .lines()
        .find(|line| line.contains(id))
        .unwrap_or_else(|| panic!("{id} missing from:\n{stdout}"));
    // State, version and id, then the groups and the providers. A note can follow.
    line.split("  ")
        .skip_while(|column| !column.ends_with(id))
        .nth(2)
        .expect("list row has a providers column")
        .to_string()
}

fn import_chatgpt_fixture(vault: &GrantCliVault, replace: bool) {
    let path = vault.root.join("auth.json");
    std::fs::write(
        &path,
        br#"{"refresh":"inert-refresh","access":"inert-access","expires":4102444800000}"#,
    )
    .unwrap();
    let mut args = vec![
        "import",
        "--source",
        "opencode",
        "--id",
        "chatgpt:openai",
        "--json",
        path.to_str().unwrap(),
    ];
    if replace {
        args.push("--replace");
    }
    let output = vault.run(&args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn import_chatgpt_saves_the_catalog_provider() {
    let vault = GrantCliVault::new("chatgpt-import-provider");
    vault.bootstrap();
    import_chatgpt_fixture(&vault, false);
    assert_eq!(list_providers(&vault, "chatgpt:openai"), "openai");
}

#[test]
fn import_chatgpt_replacement_keeps_explicit_providers_and_fills_an_empty_set() {
    let vault = GrantCliVault::new("chatgpt-import-replace-provider");
    vault.bootstrap();
    import_chatgpt_fixture(&vault, false);
    for (provider_ids, expected) in [(&["custom-pool"][..], "custom-pool"), (&[], "openai")] {
        let mut args = vec!["set-providers", "--id", "chatgpt:openai", "--set"];
        args.extend_from_slice(provider_ids);
        assert!(vault.run(&args).status.success());
        import_chatgpt_fixture(&vault, true);
        assert_eq!(list_providers(&vault, "chatgpt:openai"), expected);
    }
}

#[test]
fn put_keeps_provider_when_stdout_closes_after_the_first_line() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
    };

    let vault = GrantCliVault::new("closed-put-stdout");
    vault.bootstrap();
    let payload = payload_file("catalog-test-key");
    for (id, close_before_first_line) in [("apikey:xai", false), ("apikey:xai:closed", true)] {
        let mut command = cli();
        command
            .args(["put", "--id", id, "--payload-file", &payload])
            .arg("--data-dir")
            .arg(&vault.data_dir)
            .arg("--key-path")
            .arg(&vault.key_path)
            .stderr(Stdio::piped());
        if close_before_first_line {
            // Guarantee a broken write even if the child gets to the receipt
            // before the reader is scheduled.
            let (reader, writer) = std::io::pipe().unwrap();
            drop(reader);
            command.stdout(writer).output().unwrap();
        } else {
            let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, format!("created {id}\n"));
            drop(reader);
            child.wait_with_output().unwrap();
        }
        let rows =
            credentials_core::store::list_meta_read_only(&vault.data_dir.join("store.db")).unwrap();
        let (_, meta) = rows.iter().find(|(row_id, _)| row_id == id).unwrap();
        assert_eq!(meta.provider_ids, ["xai"], "{id}");
    }
}

#[test]
fn put_does_not_say_created_if_the_named_provider_was_not_saved() {
    let vault = GrantCliVault::new("put-provider-refused");
    vault.bootstrap();
    rusqlite::Connection::open(vault.data_dir.join("store.db"))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_provider BEFORE INSERT ON credential_provider_ids
             BEGIN SELECT RAISE(ABORT, 'provider insert refused'); END;",
        )
        .unwrap();
    // The catalog has no provider for this service, so the key itself is saved.
    let id = "apikey:kiro";
    let payload = payload_file("secret");
    let put = vault.run(&[
        "put",
        "--id",
        id,
        "--payload-file",
        &payload,
        "--provider-id",
        "aa",
    ]);
    assert!(!put.status.success());
    assert_eq!(String::from_utf8_lossy(&put.stdout), "");
    let stderr = String::from_utf8_lossy(&put.stderr);
    for said in [
        "note: deposit of apikey:kiro stood",
        "retry: ck auth set-providers --id apikey:kiro --set aa",
    ] {
        assert!(stderr.contains(said), "{stderr}");
    }
}

#[test]
fn mint_signing_key_does_not_assign_the_service_names_provider_defaults() {
    let vault = GrantCliVault::new("signing-no-provider-default");
    vault.bootstrap();
    let id = "signing:xai";
    let output = vault.run(&["mint-signing-key", "--id", id]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows =
        credentials_core::store::list_meta_read_only(&vault.data_dir.join("store.db")).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, id);
    assert!(rows[0].1.provider_ids.is_empty());
}

#[test]
fn provider_catalog_put_defaults_explicit_override_and_replace_preserve_stored_ids() {
    let vault = GrantCliVault::new("catalog-put");
    vault.bootstrap();
    let put = |id: &str, extra: &[&str]| {
        let payload = payload_file("catalog-test-key");
        let mut args = vec!["put", "--id", id, "--payload-file", &payload];
        args.extend_from_slice(extra);
        let out = vault.run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    put("apikey:anthropic:work", &[]);
    assert_eq!(
        list_providers(&vault, "apikey:anthropic:work"),
        "anthropic-platform"
    );
    put("apikey:kimi-for-coding", &["--provider-id", "custom-pool"]);
    assert_eq!(
        list_providers(&vault, "apikey:kimi-for-coding"),
        "custom-pool"
    );
    let incarnation = local_incarnation(&vault.data_dir, "apikey:kimi-for-coding");
    put("apikey:kimi-for-coding", &["--replace"]);
    assert_eq!(
        list_providers(&vault, "apikey:kimi-for-coding"),
        "custom-pool"
    );
    assert_eq!(
        local_incarnation(&vault.data_dir, "apikey:kimi-for-coding"),
        incarnation
    );
}

#[test]
fn provider_catalog_openai_put_stores_both_model_and_media_groups() {
    let vault = GrantCliVault::new("catalog-openai-media");
    vault.bootstrap();
    let id = "apikey:openai:media";
    let payload = payload_file("catalog-test-key");
    let out = vault.run(&["put", "--id", id, "--payload-file", &payload]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rows = || {
        let out = vault.run(&["list", "--json"]);
        assert!(out.status.success());
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["credentials"][0].clone()
    };
    assert_eq!(
        rows()["categories"],
        serde_json::json!(["llm-provider", "media-provider"])
    );
    // A deliberate stored classification is not re-derived on rotation or reads.
    assert!(vault
        .run(&["set-category", id, "--set", "llm-provider"])
        .status
        .success());
    assert!(vault
        .run(&["put", "--id", id, "--payload-file", &payload, "--replace"])
        .status
        .success());
    assert_eq!(rows()["categories"], serde_json::json!(["llm-provider"]));
}

#[test]
fn provider_catalog_api_key_login_applies_defaults_and_replace_preserves_stored_ids() {
    let vault = GrantCliVault::new("catalog-key-login");
    vault.bootstrap();
    let payload = payload_file("catalog-test-key");
    let login = |extra: &[&str]| {
        let mut args = vec![
            "login",
            "--provider",
            "kimi-for-coding",
            "--payload-file",
            &payload,
        ];
        args.extend_from_slice(extra);
        let out = vault.run(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    login(&[]);
    assert_eq!(
        list_providers(&vault, "apikey:kimi-for-coding"),
        "kimi-code-plan-global"
    );
    assert!(vault
        .run(&[
            "set-providers",
            "--id",
            "apikey:kimi-for-coding",
            "--set",
            "custom-pool"
        ])
        .status
        .success());
    login(&["--replace"]);
    assert_eq!(
        list_providers(&vault, "apikey:kimi-for-coding"),
        "custom-pool"
    );
    login(&["--replace", "--provider-id", "explicit-pool"]);
    assert_eq!(
        list_providers(&vault, "apikey:kimi-for-coding"),
        "custom-pool,explicit-pool"
    );
}

#[test]
fn provider_catalog_report_missing_is_exact_without_a_vault_or_key() {
    use credentials_core::catalog::{API_KEY_PROVIDERS, FUSIFORM_PROVIDER_SKIPS};
    use credentials_core::fusiform_providers::FUSIFORM_PROVIDERS_JSON;
    use std::collections::BTreeSet;

    let vault = GrantCliVault::new("provider-report-missing-no-vault");
    let out = vault.run(&["provider-report", "--missing"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    let output = String::from_utf8(out.stdout).unwrap();
    let (missing, skipped) = output.split_once("Skipped:\n").expect("skipped section");
    assert!(
        missing.is_empty(),
        "unreviewed Fusiform providers: {missing}"
    );

    // Decode the vendored bytes independently of the report's gap helper.
    let vendored: serde_json::Value = serde_json::from_slice(FUSIFORM_PROVIDERS_JSON).unwrap();
    let mut expected: BTreeSet<_> = vendored["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|provider| provider["id"].as_str().unwrap())
        .collect();
    for row in API_KEY_PROVIDERS {
        if let Some(id) = row.fusiform_provider_id {
            expected.remove(id);
        }
    }
    for (id, _) in FUSIFORM_PROVIDER_SKIPS {
        expected.remove(id);
    }
    assert_eq!(
        missing.lines().collect::<Vec<_>>(),
        expected.into_iter().collect::<Vec<_>>()
    );
    let mut expected_skips = FUSIFORM_PROVIDER_SKIPS.to_vec();
    expected_skips.sort();
    assert_eq!(
        skipped.lines().collect::<Vec<_>>(),
        expected_skips
            .iter()
            .map(|(id, reason)| format!("{id}\t{reason}"))
            .collect::<Vec<_>>()
    );
    assert!(!vault.data_dir.join("store.db").exists());
    assert!(!vault.key_path.exists());
    assert_eq!(std::fs::read_dir(&vault.data_dir).unwrap().count(), 0);
}

#[test]
fn provider_catalog_report_missing_takes_no_lease_and_changes_no_records() {
    let vault = GrantCliVault::new("provider-report-missing-held-lease");
    vault.bootstrap();
    assert!(vault
        .run(&[
            "put",
            "--id",
            "apikey:openai",
            "--payload-file",
            &payload_file("report-key")
        ])
        .status
        .success());
    let before = vault.run(&["list", "--json"]).stdout;
    let audit = vault.run(&["audit"]).stdout;
    let unheld = vault.run(&["provider-report", "--missing"]);
    assert!(unheld.status.success());
    let _held = open_leased_store(&vault.data_dir, &vault.key_path);
    let held = vault.run(&["provider-report", "--missing"]);
    assert!(
        held.status.success(),
        "{}",
        String::from_utf8_lossy(&held.stderr)
    );
    assert!(held.stderr.is_empty());
    assert_eq!(held.stdout, unheld.stdout);
    assert_eq!(vault.run(&["list", "--json"]).stdout, before);
    assert_eq!(vault.run(&["audit"]).stdout, audit);
}

#[test]
fn elevenlabs_provider_report_compares_only_stored_ids_and_provider_set_is_refused() {
    let vault = GrantCliVault::new("elevenlabs-provider-report");
    vault.bootstrap();
    // Seed a registration saved before the fixed catalog included ElevenLabs.
    let store = open_leased_store(&vault.data_dir, &vault.key_path);
    let conn = rusqlite::Connection::open(vault.data_dir.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO registered_providers \
         (service, categories_json, provider_ids_json, created_at_ms) \
         VALUES ('elevenlabs', '[\"llm-provider\"]', '[\"registered-route\"]', 123)",
        [],
    )
    .unwrap();
    drop(conn);
    drop(store);
    for id in ["apikey:elevenlabs", "apikey:elevenlabs:second"] {
        let out = vault.run(&[
            "put",
            "--id",
            id,
            "--payload-file",
            &payload_file("report-key"),
        ]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        assert_eq!(store.categories(id).unwrap(), ["media-provider"]);
        assert_eq!(store.provider_ids(id).unwrap(), ["elevenlabs"]);
    }
    // A legacy category differs from the new row but must not appear in this report.
    assert!(vault
        .run(&["set-category", "apikey:elevenlabs", "--set", "web-search"])
        .status
        .success());
    for (ids, expected) in [
        (
            vec![],
            "ID\tSTORED\tTABLE\napikey:elevenlabs\t[]\t[\"elevenlabs\"]\n",
        ),
        (vec!["elevenlabs"], "ID\tSTORED\tTABLE\n"),
        (
            vec!["legacy-route"],
            "ID\tSTORED\tTABLE\napikey:elevenlabs\t[\"legacy-route\"]\t[\"elevenlabs\"]\n",
        ),
    ] {
        let mut args = vec!["set-providers", "--id", "apikey:elevenlabs", "--set"];
        args.extend(ids);
        assert!(vault.run(&args).status.success());
        let before = vault.run(&["list", "--json"]).stdout;
        let audit = vault.run(&["audit"]).stdout;
        let registrations = vault.run(&["provider", "list"]).stdout;
        {
            let store = open_leased_store(&vault.data_dir, &vault.key_path);
            let record = store.get("apikey:elevenlabs").unwrap().encode().unwrap();
            let out = vault.run(&["provider-report"]);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(String::from_utf8(out.stdout).unwrap(), expected);
            assert_eq!(
                store.get("apikey:elevenlabs").unwrap().encode().unwrap(),
                record
            );
            assert_eq!(
                store.categories("apikey:elevenlabs").unwrap(),
                ["web-search"]
            );
        }
        let refused = vault.run(&[
            "provider",
            "set",
            "--service",
            "elevenlabs",
            "--category",
            "llm-provider",
        ]);
        assert!(!refused.status.success());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("Provider service \"elevenlabs\""),
            "{stderr}"
        );
        assert!(stderr.contains("fixed provider catalog"), "{stderr}");
        assert_eq!(vault.run(&["list", "--json"]).stdout, before);
        assert_eq!(vault.run(&["audit"]).stdout, audit);
        assert_eq!(vault.run(&["provider", "list"]).stdout, registrations);
    }
}

#[test]
fn provider_catalog_report_is_read_only_and_compares_mapped_and_unmapped_rows() {
    let vault = GrantCliVault::new("provider-report");
    vault.bootstrap();
    for id in [
        "apikey:openai",
        "apikey:kagi",
        "apikey:exa",
        "apikey:unknown",
        "apikey:zai:work",
    ] {
        assert!(vault
            .run(&[
                "put",
                "--id",
                id,
                "--payload-file",
                &payload_file("report-key")
            ])
            .status
            .success());
    }
    for (id, ids) in [
        ("apikey:openai", vec![]),
        ("apikey:kagi", vec!["custom-pool"]),
        ("apikey:unknown", vec!["unknown-pool"]),
    ] {
        let mut args = vec!["set-providers", "--id", id, "--set"];
        args.extend(ids);
        assert!(vault.run(&args).status.success());
    }
    let before = vault.run(&["list", "--json"]).stdout;
    let audit = vault.run(&["audit"]).stdout;
    let _held = open_leased_store(&vault.data_dir, &vault.key_path);
    let out = vault.run(&["provider-report"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "ID\tSTORED\tTABLE\napikey:kagi\t[\"custom-pool\"]\t[]\napikey:openai\t[]\t[\"openai-platform\"]\n"
    );
    assert_eq!(vault.run(&["list", "--json"]).stdout, before);
    assert_eq!(vault.run(&["audit"]).stdout, audit);
}

#[test]
fn login_applies_anthropic_default_provider_id() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!("SKIPPING login_applies_anthropic_default_provider_id: {CLI_BIN_ENV} is set");
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!(
            "SKIPPING login_applies_anthropic_default_provider_id: needs the debug-only login wire"
        );
        return;
    }
    let vault = GrantCliVault::new("login-default-anthropic");
    vault.bootstrap();
    let (ok, output) = drive_anthropic_oauth_login(&vault.data_dir, &vault.key_path, &[]);
    assert!(ok, "anthropic login failed: {output}");
    assert!(
        output.contains("logged in and stored oauth:anthropic"),
        "{output}"
    );
    assert_eq!(list_providers(&vault, "oauth:anthropic"), "anthropic");
}

#[test]
fn login_explicit_provider_id_overrides_default() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!("SKIPPING login_explicit_provider_id_overrides_default: {CLI_BIN_ENV} is set");
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!("SKIPPING login_explicit_provider_id_overrides_default: needs the debug-only login wire");
        return;
    }
    let vault = GrantCliVault::new("login-override-default");
    vault.bootstrap();
    let (ok, output) =
        drive_anthropic_oauth_login(&vault.data_dir, &vault.key_path, &["--provider-id", "bb"]);
    assert!(ok, "anthropic login with --provider-id failed: {output}");
    assert!(
        output.contains("logged in and stored oauth:anthropic"),
        "{output}"
    );
    assert_eq!(list_providers(&vault, "oauth:anthropic"), "bb");
}

#[test]
fn login_replace_keeps_existing_provider_ids() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!("SKIPPING login_replace_keeps_existing_provider_ids: {CLI_BIN_ENV} is set");
        return;
    }
    if !cfg!(debug_assertions) {
        eprintln!(
            "SKIPPING login_replace_keeps_existing_provider_ids: needs the debug-only login wire"
        );
        return;
    }
    let vault = GrantCliVault::new("login-replace-keeps");
    vault.bootstrap();
    let (ok, output) = drive_anthropic_oauth_login(&vault.data_dir, &vault.key_path, &[]);
    assert!(ok, "initial anthropic login failed: {output}");
    assert_eq!(list_providers(&vault, "oauth:anthropic"), "anthropic");
    let set = vault.run(&["set-providers", "--id", "oauth:anthropic", "--set", "aa"]);
    assert!(
        set.status.success(),
        "set-providers failed: {}",
        String::from_utf8_lossy(&set.stderr)
    );
    assert_eq!(list_providers(&vault, "oauth:anthropic"), "aa");
    let incarnation = local_incarnation(&vault.data_dir, "oauth:anthropic");
    let (ok, output) =
        drive_anthropic_oauth_login(&vault.data_dir, &vault.key_path, &["--replace"]);
    assert!(ok, "anthropic --replace failed: {output}");
    assert!(output.contains("replaced oauth:anthropic"), "{output}");
    assert_eq!(
        local_incarnation(&vault.data_dir, "oauth:anthropic"),
        incarnation
    );
    assert_eq!(
        list_providers(&vault, "oauth:anthropic"),
        "aa",
        "a --replace must keep the stored set rather than re-applying the default"
    );
}

#[test]
fn login_without_default_leaves_no_provider_ids() {
    if std::env::var_os(CLI_BIN_ENV).is_some() {
        eprintln!("SKIPPING login_without_default_leaves_no_provider_ids: {CLI_BIN_ENV} is set");
        return;
    }
    let vault = GrantCliVault::new("login-no-default");
    vault.bootstrap();
    let key_file = vault.root.join("dummy.key");
    std::fs::write(&key_file, "sk-dummy-key\n").unwrap();
    let out = cli()
        .args([
            "login",
            "--provider",
            "kagi",
            "--payload-file",
            key_file.to_str().unwrap(),
            "--no-browser",
            "--data-dir",
            vault.data_dir.to_str().unwrap(),
            "--key-path",
            vault.key_path.to_str().unwrap(),
        ])
        .env("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")
        .output()
        .expect("run login");
    assert!(
        out.status.success(),
        "kagi login failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("logged in and stored apikey:kagi"),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(list_providers(&vault, "apikey:kagi"), "-");
}

#[test]
fn member_list_shows_sources_and_revoke_refuses_switch_grants() {
    use credentials_core::federation::{
        MemberGrantOperation, MemberGrantSelector, VaultSharingMember,
    };
    let vault = GrantCliVault::new("member-sharing-source");
    vault.bootstrap();
    let member = "fed-computer:648aa5c579fb30f38af744d97d6ec840";
    let before = {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        store
            .create_member_grant_audited(
                member,
                MemberGrantOperation::TransferDeliver,
                &MemberGrantSelector::None,
                "pair",
            )
            .unwrap();
        store
            .reconcile_vault_sharing_audited(&[VaultSharingMember {
                member_id: member.into(),
                pairing_id: "pair".into(),
            }])
            .unwrap();
        store.list_member_grants().unwrap()
    };
    let listed = vault.run(&["member", "list"]);
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    let text = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("source sharing_switch"))
            .count(),
        3,
        "{text}"
    );
    assert_eq!(
        text.lines()
            .filter(|line| line.contains("source operator"))
            .count(),
        1,
        "{text}"
    );
    for (operation, selector) in [
        ("remote_read", vec!["--category", "llm-provider"]),
        ("remote_read", vec!["--category", "connector"]),
        ("secret_use", vec![]),
    ] {
        let mut args = vec![
            "member",
            "revoke",
            "--member",
            member,
            "--operation",
            operation,
        ];
        args.extend(selector);
        let refused = vault.run(&args);
        assert!(!refused.status.success());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr
                .contains("ck callosum share 648aa5c579fb30f38af744d97d6ec840 claustrum/vault off"),
            "{stderr}"
        );
        assert!(!stderr.contains("storage error"), "{stderr}");
    }
    {
        let store = open_leased_store(&vault.data_dir, &vault.key_path);
        assert_eq!(store.list_member_grants().unwrap(), before);
        let error = store
            .revoke_member_grant_audited(
                member,
                MemberGrantOperation::SecretUse,
                &MemberGrantSelector::None,
            )
            .unwrap_err();
        assert_eq!(error.wire_code(), Some("member_grant_sharing_switch"));
    }
    let revoked = vault.run(&[
        "member",
        "revoke",
        "--member",
        member,
        "--operation",
        "transfer_deliver",
    ]);
    assert!(
        revoked.status.success(),
        "{}",
        String::from_utf8_lossy(&revoked.stderr)
    );
}

#[test]
fn login_sharing_status_reads_isolated_jsonc_without_daemon_or_vault_key() {
    let root = tmp_root("login-sharing-status");
    let config = root.join("config");
    // Join each component separately: a joined "a/b" keeps its forward slash on
    // Windows, so its display would not match the path the CLI prints.
    let path = config.join("cortexkit").join("claustrum.jsonc");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let status = || {
        let out = cli()
            .env("XDG_CONFIG_HOME", &config)
            .env("APPDATA", &config)
            .args(["federation", "sharing", "status"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(&format!("path: {}", path.display())));
        text
    };
    assert!(status().contains("login sharing: on\nsource: default"));
    for (text, expected) in [
        ("{/*comment*/\"login_sharing\":false,}", "off"),
        (r#"{"login_sharing":true}"#, "on"),
    ] {
        std::fs::write(&path, text).unwrap();
        assert!(status().contains(&format!("login sharing: {expected}\nsource: file")));
    }
    std::fs::write(&path, r#"{"login_sharing":"private-marker"}"#).unwrap();
    let invalid = status();
    assert!(invalid.contains("login sharing: invalid\nsource: invalid configuration at line"));
    assert!(!invalid.contains("private-marker"));
    for action in ["on", "off"] {
        assert!(!cli()
            .args(["federation", "sharing", action])
            .output()
            .unwrap()
            .status
            .success());
    }
}

#[test]
fn login_sharing_status_help_and_verb_table_explain_file_only_live_setting() {
    let top = cli().arg("help").output().unwrap();
    let top = String::from_utf8(top.stdout).unwrap();
    assert!(top.lines().any(
        |line| line.trim_start().starts_with("federation ") && line.contains("sharing status")
    ));
    for args in [
        vec!["help", "federation"],
        vec!["help", "federation", "sharing", "status"],
        vec!["federation", "sharing", "status", "--help"],
    ] {
        let out = cli().args(args).output().unwrap();
        assert!(out.status.success());
        let page = String::from_utf8(out.stdout).unwrap();
        assert!(page.contains("federation sharing status"));
        assert!(page.contains("edit") || page.contains("Edit"));
        assert!(page.contains("claustrum.jsonc"));
        assert!(page.lines().all(|line| line.chars().count() <= 80));
    }
}

#[cfg(unix)]
#[path = "support/terminal_cli.rs"]
mod terminal_cli;
