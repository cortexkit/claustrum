#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::test_support::TestTempDir;
use serde_json::Value;
use std::{
    fs::{self, File},
    io::{Seek, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const RECOVER: &[&str] = &["recover"];
const IMPORT: &[&str] = &["recovery-key", "import"];
const WRONG_ID: &str = "00000000000000000000000000000000";

struct Vault {
    root: TestTempDir,
    data: PathBuf,
    key: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let root = TestTempDir::new(format!(
            "recovery-passkey-cli-{label}-{}",
            std::process::id()
        ));
        let absolute = root.canonicalize().unwrap();
        Self {
            data: absolute.join("vault"),
            key: absolute.join("master.key"),
            root,
        }
    }

    fn bootstrapped(label: &str) -> Self {
        let vault = Self::new(label);
        assert!(vault
            .command(&["bootstrap"])
            .output()
            .unwrap()
            .status
            .success());
        // Bootstrap creates the master key; the first write initializes the store.
        let payload = vault.write_input_file("payload", b"recovery round-trip test payload");
        assert!(vault
            .command(&[
                "put",
                "--id",
                "apikey:recover-test",
                "--payload-file",
                payload.to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success());
        vault
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(&self.key);
        command
    }

    fn input_command(&self, command: &[&str], id: &str, file: &Path) -> Command {
        let mut cli = self.command(command);
        if command == IMPORT {
            cli.args(["--expect-id", id]);
        }
        cli.arg("--recovery-file").arg(file);
        cli
    }

    fn write_input_file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    fn run_with_observed_stdin(&self, cli: &mut Command, expected_bytes_read: u64) -> Output {
        // The child's stdin shares this file offset, so a premature read cannot
        // pass just because the command eventually prints the expected refusal.
        let path = self.write_input_file("redirected-stdin", &[b'x'; 4096]);
        let mut stdin = File::open(path).unwrap();
        let output = cli.stdin(stdin.try_clone().unwrap()).output().unwrap();
        assert_eq!(stdin.stream_position().unwrap(), expected_bytes_read);
        output
    }
}

struct Vectors(Value);

impl Vectors {
    fn passkey() -> Self {
        Self(
            serde_json::from_str(include_str!(
                "../../credentials-core/tests/vectors/recovery-passkey-v1/vectors.json"
            ))
            .unwrap(),
        )
    }

    fn decode(value: &Value) -> Vec<u8> {
        let (pairs, remainder) = value.as_str().unwrap().as_bytes().as_chunks::<2>();
        assert!(remainder.is_empty());
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn id(&self) -> &str {
        self.0["outputs"]["recovery_key_id"].as_str().unwrap()
    }

    fn file(&self, case: &str) -> Vec<u8> {
        Self::decode(&self.0["reader_cases"][case]["file_hex"])
    }

    fn secret(&self) -> String {
        URL_SAFE_NO_PAD.encode(Self::decode(&self.0["inputs"]["prf_output_hex"]))
    }

    fn export_file() -> Vec<u8> {
        let export: Value = serde_json::from_str(include_str!(
            "../../credentials-core/tests/vectors/recovery-key-v1/vectors.json"
        ))
        .unwrap();
        Self::decode(&export["outputs"]["export_file_hex"])
    }
}

fn run_with_pipe(cli: &mut Command, input: &[u8]) -> Output {
    let mut child = cli
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Dropping the write end sends EOF, even when the input ends in a newline.
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    if input.len() >= 43 {
        assert!(
            !output.stdout.windows(43).any(|s| s == &input[..43])
                && !output.stderr.windows(43).any(|s| s == &input[..43]),
            "the passkey secret reached the transcript"
        );
    }
    output
}

fn assert_refusal(output: Output, status: i32, name: &str) {
    assert_eq!(output.status.code(), Some(status));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, format!("refused: {name}\n").as_bytes());
}

#[test]
fn passkey_flag_without_file_is_usage_and_both_verbs_show_help() {
    let vault = Vault::new("usage");
    for command in [RECOVER, IMPORT] {
        let output =
            vault.run_with_observed_stdin(vault.command(command).arg("--passkey-secret-stdin"), 0);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            output.stderr,
            b"error: --passkey-secret-stdin requires --recovery-file\n"
        );
        let help = vault.command(command).arg("--help").output().unwrap();
        assert!(help.status.success());
        let help = String::from_utf8(help.stdout).unwrap();
        assert!(help
            .lines()
            .any(|line| line.trim_start().starts_with("--passkey-secret-stdin ")));
        assert!(help.lines().all(|line| line.chars().count() <= 80));
    }
    assert!(!vault.data.exists());
}

#[test]
fn passkey_and_export_files_are_validated_before_the_flag_is_checked() {
    let vectors = Vectors::passkey();
    let vault = Vault::bootstrapped("file-preflight");
    // Install a recovery key so recover finds a wrapped master key before
    // it checks the supplied recovery file.
    let passkey = vault.write_input_file("valid-passkey", &vectors.file("small_credential_id"));
    let seeded = run_with_pipe(
        vault
            .input_command(IMPORT, vectors.id(), &passkey)
            .arg("--passkey-secret-stdin"),
        vectors.secret().as_bytes(),
    );
    assert!(seeded.status.success());
    let export = Vectors::export_file();
    let valid_export = vault.write_input_file("valid-export", &export);
    let mut long_export = export.clone();
    long_export.push(0);
    let short_export = export[..122].to_vec();
    let mut wrong_parameters = export;
    wrong_parameters[22] ^= 1;

    for command in [RECOVER, IMPORT] {
        let input_command = |file: &Path| {
            let mut cli = vault.input_command(command, vectors.id(), file);
            if command == IMPORT {
                cli.arg("--replace");
            }
            cli
        };
        assert_refusal(
            vault.run_with_observed_stdin(&mut input_command(&passkey), 0),
            29,
            "passkey_secret_required",
        );
        assert_refusal(
            vault.run_with_observed_stdin(
                input_command(&valid_export).arg("--passkey-secret-stdin"),
                0,
            ),
            30,
            "passkey_secret_unexpected",
        );
        for (name, bytes) in [
            ("bad-tag", vectors.file("wrong_tag")),
            ("truncated-passkey", vectors.file("truncated")),
            ("oversized-passkey", vectors.file("max_file_plus_byte")),
            ("long-export", long_export.clone()),
            ("bad-export-parameters", wrong_parameters.clone()),
            ("short-export", short_export.clone()),
        ] {
            let path = vault.write_input_file(name, &bytes);
            for flag in [false, true] {
                let mut cli = input_command(&path);
                if flag {
                    cli.arg("--passkey-secret-stdin");
                }
                assert_refusal(
                    vault.run_with_observed_stdin(&mut cli, 0),
                    14,
                    "recovery_file_invalid",
                );
            }
        }
        for path in [vault.root.join("missing"), vault.root.join("home")] {
            assert_refusal(
                vault
                    .run_with_observed_stdin(input_command(&path).arg("--passkey-secret-stdin"), 0),
                14,
                "recovery_file_invalid",
            );
        }
    }
}

#[test]
fn passkey_import_checks_header_before_stdin_and_checks_opened_key_against_header() {
    let vectors = Vectors::passkey();
    let vault = Vault::bootstrapped("import-id");
    let passkey = vault.write_input_file("valid-passkey", &vectors.file("small_credential_id"));
    assert_refusal(
        vault.run_with_observed_stdin(
            vault
                .input_command(IMPORT, WRONG_ID, &passkey)
                .arg("--passkey-secret-stdin"),
            0,
        ),
        15,
        "recovery_key_mismatch",
    );

    // The file authenticates with the correct passkey secret, but its header
    // names a different recovery key than the encrypted one.
    let path = vault.write_input_file("wrong-sealed-id", &vectors.file("mismatched_header_id"));
    assert_refusal(
        run_with_pipe(
            vault
                .input_command(IMPORT, "99EB754175C8F03265AF4994858466A0", &path)
                .arg("--passkey-secret-stdin"),
            vectors.secret().as_bytes(),
        ),
        13,
        "recovery_input_invalid",
    );

    let output = run_with_pipe(
        vault
            .input_command(IMPORT, &vectors.id().to_ascii_uppercase(), &passkey)
            .arg("--passkey-secret-stdin"),
        vectors.secret().as_bytes(),
    );
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        output.stdout,
        format!("imported {}\n", vectors.id()).as_bytes()
    );
    assert!(output.stderr.is_empty());

    assert_refusal(
        vault.run_with_observed_stdin(
            vault
                .input_command(IMPORT, vectors.id(), &vault.root.join("missing"))
                .arg("--passkey-secret-stdin"),
            0,
        ),
        11,
        "recovery_key_exists",
    );
}

#[test]
fn passkey_cli_accepts_canonical_stdin_with_no_ending_lf_or_crlf() {
    let vectors = Vectors::passkey();
    for (ending, label) in [("", "bare"), ("\n", "lf"), ("\r\n", "crlf")] {
        let vault = Vault::bootstrapped(label);
        let passkey = vault.write_input_file("max-passkey", &vectors.file("max_credential_id"));
        let output = run_with_pipe(
            vault
                .input_command(IMPORT, vectors.id(), &passkey)
                .arg("--passkey-secret-stdin"),
            format!("{}{ending}", vectors.secret()).as_bytes(),
        );
        assert_eq!(output.status.code(), Some(0), "ending {label}");
        assert_eq!(
            output.stdout,
            format!("imported {}\n", vectors.id()).as_bytes()
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn passkey_cli_rejects_noncanonical_stdin_and_consumes_at_most_46_bytes() {
    let vectors = Vectors::passkey();
    let vault = Vault::bootstrapped("stdin-invalid");
    let passkey = vault.write_input_file("valid-passkey", &vectors.file("small_credential_id"));
    let mut cli = vault.input_command(IMPORT, vectors.id(), &passkey);
    cli.arg("--passkey-secret-stdin");
    let secret = vectors.secret();
    // The final base64url character includes unused bits that must be zero.
    // Replacing '8' with '9' sets an unused bit without changing the decoded secret.
    let noncanonical = format!("{}9", &secret[..42]);
    for input in [
        String::new(),
        secret[..42].to_owned(),
        noncanonical,
        format!("{secret}="),
        format!("{secret}\r"),
        format!("{secret}\n\n"),
        format!("{secret}\r\nx"),
        format!("{secret} "),
    ] {
        assert_refusal(
            run_with_pipe(&mut cli, input.as_bytes()),
            13,
            "recovery_input_invalid",
        );
    }
    assert_refusal(
        vault.run_with_observed_stdin(&mut cli, 46),
        13,
        "recovery_input_invalid",
    );
}

#[test]
fn passkey_recover_preflights_before_file_and_opens_a_copied_vault() {
    let vectors = Vectors::passkey();
    let source = Vault::bootstrapped("recover-source");
    assert_refusal(
        source.run_with_observed_stdin(
            source
                .input_command(RECOVER, vectors.id(), &source.root.join("missing"))
                .arg("--passkey-secret-stdin"),
            0,
        ),
        16,
        "recovery_wrap_missing",
    );

    let file = source.write_input_file("valid-passkey", &vectors.file("small_credential_id"));
    assert!(run_with_pipe(
        source
            .input_command(IMPORT, vectors.id(), &file)
            .arg("--passkey-secret-stdin"),
        vectors.secret().as_bytes(),
    )
    .status
    .success());

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir(to).unwrap();
        fs::set_permissions(to, fs::metadata(from).unwrap().permissions()).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let dest = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &dest);
            } else {
                fs::copy(entry.path(), dest).unwrap();
            }
        }
    }
    let restored = Vault::new("restored");
    copy_tree(&source.data, &restored.data);
    let mut cli = restored.input_command(RECOVER, vectors.id(), &file);
    cli.arg("--passkey-secret-stdin");

    let db = restored.data.join("store.db");
    let original_db = fs::read(&db).unwrap();
    let wrong = URL_SAFE_NO_PAD.encode(Vectors::decode(
        &vectors.0["reader_cases"]["wrong_prf_output"]["prf_output_hex"],
    ));
    assert_refusal(
        run_with_pipe(&mut cli, wrong.as_bytes()),
        13,
        "recovery_input_invalid",
    );
    assert!(!restored.key.exists());
    assert!(
        fs::read(&db).unwrap() == original_db,
        "recovery wrote to the database"
    );

    let output = run_with_pipe(&mut cli, format!("{}\n", vectors.secret()).as_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.starts_with(b"recovered "));
    assert!(output.stderr.is_empty());
    assert!(restored.key.is_file());
    assert!(restored
        .command(&["verify-audit"])
        .output()
        .unwrap()
        .status
        .success());
}
