//! `ck auth put --payload-file -` reads the payload from stdin.

#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::ckdev_binary;
use credentials_core::record::CredentialKind;
use credentials_core::store::EncryptedStore;
use credentials_core::test_support::TestTempDir;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

const CAP: usize = 524_288;

// The key file's parent must be private to this user, or Windows refuses it.
// TestTempDir lives under the user's temp folder, which is; the build tree's
// tmp folder is not. It also removes the folder on drop.
struct Fixture(TestTempDir);

impl Fixture {
    fn new() -> Self {
        let root = TestTempDir::new(format!(
            "ck-put-stdin-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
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

    fn put_stdin(&self, args: &[&str], stdin_bytes: &[u8]) -> std::process::Output {
        self.piped(args, stdin_bytes, &[])
    }

    fn piped(
        &self,
        args: &[&str],
        stdin_bytes: &[u8],
        envs: &[(&str, &str)],
    ) -> std::process::Output {
        let mut command = self.command(args);
        for (key, value) in envs {
            command.env(key, value);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ck-auth");
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(stdin_bytes)
            .expect("write stdin payload");
        child.wait_with_output().expect("wait for ck-auth")
    }
}

#[test]
fn google_note_never_prints_when_the_key_comes_from_a_pipe() {
    const GOOGLE_NOTE: &str = "Without billing, Google may use what you send to improve its products, except in the EEA, Switzerland and the UK.";
    let fixture = Fixture::new();
    let bypass = [("CORTEXKIT_TEST_BYPASS_VALIDATION", "1")];

    for args in [
        &["put", "--id", "apikey:google", "--payload-file", "-"][..],
        &[
            "login",
            "--provider",
            "google",
            "--id",
            "apikey:google:pipe",
            "--payload-file",
            "-",
        ][..],
        // No --payload-file: stdin is a pipe, not a terminal.
        &[
            "login",
            "--provider",
            "google",
            "--id",
            "apikey:google:rawpipe",
        ][..],
    ] {
        let output = fixture.piped(args, b"google-pipe-canary-7f3a\n", &bypass);
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains(GOOGLE_NOTE),
            "note on stdout for {args:?}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains(GOOGLE_NOTE),
            "note on stderr for {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if args[0] == "put" || args.contains(&"--payload-file") {
            assert!(
                output.status.success(),
                "{args:?} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    assert_eq!(
        fixture
            .store()
            .get("apikey:google")
            .unwrap()
            .payload
            .expose(),
        b"google-pipe-canary-7f3a"
    );
    assert_eq!(
        fixture
            .store()
            .get("apikey:google:pipe")
            .unwrap()
            .payload
            .expose(),
        b"google-pipe-canary-7f3a"
    );

    let output = fixture.piped(&["put", "--id", "apikey:google:putpipe"], b"key\n", &bypass);
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stdout).contains(GOOGLE_NOTE));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(GOOGLE_NOTE));
}

#[test]
fn put_stdin_round_trip_stores_piped_bytes() {
    let fixture = Fixture::new();
    let id = "apikey:stdin-roundtrip";
    let output = fixture.put_stdin(
        &["put", "--id", id, "--payload-file", "-"],
        b"stdin-canary-7f3a",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let record = fixture.store().get(id).unwrap();
    assert_eq!(record.kind, CredentialKind::ApiKey);
    assert_eq!(record.payload.expose(), b"stdin-canary-7f3a");
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("stdin-canary-7f3a"),
        "payload echoed on stdout"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("stdin-canary-7f3a"),
        "payload echoed on stderr"
    );
}

#[test]
fn put_stdin_trims_trailing_whitespace_like_a_key_file() {
    let fixture = Fixture::new();
    let id = "apikey:stdin-trim";
    let output = fixture.put_stdin(
        &["put", "--id", id, "--payload-file", "-"],
        b"  stdin-trim-canary  \r\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Same rule as a key file: surrounding whitespace is stripped.
    assert_eq!(
        fixture.store().get(id).unwrap().payload.expose(),
        b"stdin-trim-canary"
    );
}

#[test]
fn put_stdin_keeps_cookie_bytes_verbatim() {
    let fixture = Fixture::new();
    let id = "cookie:example.com:stdin";
    let output = fixture.put_stdin(
        &["put", "--id", id, "--payload-file", "-"],
        b"  sid=stdin-verbatim \r\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture.store().get(id).unwrap().payload.expose(),
        b"  sid=stdin-verbatim \r\n"
    );
}

#[test]
fn put_stdin_refuses_an_over_cap_payload() {
    let fixture = Fixture::new();
    let id = "apikey:stdin-over-cap";
    let big = vec![b'a'; CAP + 1];
    let output = fixture.put_stdin(&["put", "--id", id, "--payload-file", "-"], &big);
    assert!(!output.status.success(), "over-cap stdin was accepted");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("512 KiB"),
        "over-cap error must name the limit: {stderr}"
    );
    assert!(
        fixture.store().get(id).is_err(),
        "over-cap payload was stored"
    );
}

#[test]
fn put_payload_file_and_stdin_accept_524288_bytes_and_refuse_524289() {
    let fixture = Fixture::new();
    let at_cap = vec![b'a'; CAP];
    let over_cap = vec![b'a'; CAP + 1];

    // Stdin at the cap stores; one byte over refuses without writing.
    let output = fixture.put_stdin(
        &["put", "--id", "apikey:stdin-at-cap", "--payload-file", "-"],
        &at_cap,
    );
    assert!(
        output.status.success(),
        "stdin at cap refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture
            .store()
            .get("apikey:stdin-at-cap")
            .unwrap()
            .payload
            .expose()
            .len(),
        CAP
    );
    let output = fixture.put_stdin(
        &[
            "put",
            "--id",
            "apikey:stdin-over-cap-boundary",
            "--payload-file",
            "-",
        ],
        &over_cap,
    );
    assert!(!output.status.success(), "stdin one over cap was accepted");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("512 KiB"),
        "stdin boundary refusal must name the limit"
    );
    assert!(
        fixture
            .store()
            .get("apikey:stdin-over-cap-boundary")
            .is_err(),
        "over-cap stdin payload was stored"
    );

    // A file at the cap stores; one byte over refuses without writing.
    let path = fixture.0.join("at-cap.key");
    std::fs::write(&path, &at_cap).unwrap();
    let output = fixture
        .command(&[
            "put",
            "--id",
            "apikey:file-at-cap",
            "--payload-file",
            path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "file at cap refused: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fixture
            .store()
            .get("apikey:file-at-cap")
            .unwrap()
            .payload
            .expose()
            .len(),
        CAP
    );
    let over_path = fixture.0.join("over-cap.key");
    std::fs::write(&over_path, &over_cap).unwrap();
    let output = fixture
        .command(&[
            "put",
            "--id",
            "apikey:file-over-cap-boundary",
            "--payload-file",
            over_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success(), "file one over cap was accepted");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("512 KiB"),
        "file boundary refusal must name the limit"
    );
    assert!(
        fixture
            .store()
            .get("apikey:file-over-cap-boundary")
            .is_err(),
        "over-cap file payload was stored"
    );
}

/// Chat Bots reads the same JSON, whether a token came from an app or from the terminal.
#[test]
fn a_chat_bot_token_is_checked_and_stored_as_its_form() {
    let fixture = Fixture::new();
    let telegram = format!("000000:{}", "_".repeat(30));
    let slack = |prefix: &str| format!("{prefix}{}", "0".repeat(20));
    let three = serde_json::json!({
        "user_token": slack("xoxp-"), "bot_token": slack("xoxb-"), "app_token": slack("xapp-"),
    });
    let saved = |id: &str, input: &str, more: &[&str]| {
        let mut args = vec!["put", "--id", id, "--payload-file", "-"];
        args.extend(more);
        let output = fixture.put_stdin(&args, input.as_bytes());
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        (output.status.success(), said)
    };
    for (id, input, stored) in [
        (
            "apikey:telegram-bot:clio",
            format!("{telegram}\n"),
            format!(r#"{{"bot_token":"{telegram}"}}"#),
        ),
        (
            "apikey:telegram-bot:other",
            format!(r#"{{"bot_token": " {telegram} "}}"#),
            format!(r#"{{"bot_token":"{telegram}"}}"#),
        ),
        ("apikey:slack-bot", three.to_string(), three.to_string()),
    ] {
        let (ok, said) = saved(id, &input, &[]);
        assert!(ok, "{said}");
        let store = fixture.store();
        let record = store.get(id).unwrap();
        assert_eq!(record.kind, CredentialKind::ApiKey);
        assert!(record.payload.expose() == stored.as_bytes(), "{id}");
        assert_eq!(store.categories(id).unwrap(), ["chat-bot"]);
    }

    let mut swapped = three.clone();
    swapped["app_token"] = three["bot_token"].clone();
    for (id, input, more, hint) in [
        (
            "apikey:telegram-bot:no",
            slack("xoxb-"),
            &[][..],
            "Bot token: this isn't",
        ),
        (
            "apikey:slack-bot:no",
            slack("xoxb-"),
            &[],
            r#""user_token":"#,
        ),
        (
            "apikey:slack-bot:no",
            swapped.to_string(),
            &[],
            "App-level token (xapp-…): this isn't",
        ),
        (
            "apikey:telegram-bot:no",
            telegram.clone(),
            &["--kind", "opaque"],
            "omit --kind",
        ),
    ] {
        let (ok, said) = saved(id, &input, more);
        assert!(!ok && said.contains(hint), "{id}: {said}");
        assert!(
            !said.contains(&telegram) && !said.contains(&slack("xoxb-")),
            "{said}"
        );
        assert!(fixture.store().get(id).is_err());
    }
}
