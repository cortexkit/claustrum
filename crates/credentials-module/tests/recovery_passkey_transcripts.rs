#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_store::{
    acquire_store_lease, open_sqlite, Isolation, StorageBackend, StorageDescriptor,
};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{KeySlot, KeySource},
    secret::Secret,
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Vault {
    root: PathBuf,
    data: PathBuf,
    key_path: PathBuf,
    master: MasterKey,
}

impl Vault {
    fn new(root: &Path) -> Self {
        Self {
            data: root.join("vault"),
            key_path: root.join("master.key"),
            root: root.into(),
            master: MasterKey::generate().unwrap(),
        }
    }

    fn initialized(root: &Path) -> Self {
        let vault = Self::new(root);
        let sqlite =
            credentials_core::test_support::open_ready_sqlite(&vault.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &vault.master).unwrap();
        drop(EncryptedStore::open(sqlite, vault.copy_master()).unwrap());
        vault.set_slot(KeySlot::Current, &vault.master);
        vault
    }

    fn copy_master(&self) -> MasterKey {
        MasterKey::from_bytes(*self.master.as_bytes())
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.data.join("store.db").to_str().unwrap().into(),
            },
        }
    }

    fn store(&self) -> EncryptedStore {
        EncryptedStore::open_for_recovery(
            open_sqlite(&self.descriptor()).unwrap(),
            self.copy_master(),
        )
        .unwrap()
    }

    fn keep(&self, change: RecoveryChange, key: &RecoveryKey) {
        let store = self.store();
        store.stage_recovery_key(change, key).unwrap();
        store.publish_recovery_wrap(&self.data, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn set_slot(&self, slot: KeySlot, key: &MasterKey) {
        KeySource::OperatorPath {
            path: self.key_path.clone(),
        }
        .backend()
        .store_slot(&self.data, slot, key)
        .unwrap();
    }

    fn wrap_path(&self) -> PathBuf {
        self.data.join("recovery").join(format!(
            "master-key.{}.wrapped",
            self.master.key_id().to_hex()
        ))
    }
}

#[derive(Clone, Copy)]
enum Verb {
    Recover,
    Import,
}

impl Verb {
    fn command(self, vault: &Vault, id: &str) -> Command {
        let mut cli = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut cli);
        isolated_cli::assert_isolated(&cli);
        isolated_cli::isolate_in(&mut cli, &vault.root.join("home"));
        match self {
            Self::Recover => cli.arg("recover"),
            Self::Import => cli.args(["recovery-key", "import", "--expect-id", id]),
        }
        .arg("--data-dir")
        .arg(&vault.data)
        .arg("--key-path")
        .arg(&vault.key_path);
        cli
    }

    fn file(self, vault: &Vault, id: &str, path: &Path) -> Command {
        let mut cli = self.command(vault, id);
        cli.arg("--recovery-file").arg(path);
        cli
    }
}

struct Inputs {
    key: RecoveryKey,
    id: String,
    passkey: PathBuf,
    export: PathBuf,
    invalid: PathBuf,
    stdin: Secret<String>,
    wrong_stdin: Secret<String>,
}

impl Inputs {
    fn new(root: &Path) -> Self {
        let key = recovery::generate_recovery_key().unwrap();
        let id = recovery::recovery_key_id(&key);
        let prf = recovery::PrfOutput::new([0x42; 32]);
        let passkey = root.join("passkey.ckrec");
        fs::write(
            &passkey,
            recovery::seal_passkey_file(&key, b"sample credential", &[0x21; 32], &prf).unwrap(),
        )
        .unwrap();
        let export = root.join("export.ckrec");
        fs::write(
            &export,
            recovery::seal_export_file(&key, &Secret::new("transcript test password".into()))
                .unwrap(),
        )
        .unwrap();
        let invalid = root.join("invalid.ckrec");
        fs::write(&invalid, b"not a recovery file").unwrap();
        Self {
            key,
            id,
            passkey,
            export,
            invalid,
            stdin: Secret::new(URL_SAFE_NO_PAD.encode(prf.expose())),
            wrong_stdin: Secret::new(URL_SAFE_NO_PAD.encode([0x43; 32])),
        }
    }

    fn command(&self, verb: Verb, vault: &Vault) -> Command {
        let mut cli = verb.file(vault, &self.id, &self.passkey);
        cli.arg("--passkey-secret-stdin");
        cli
    }
}

fn run_with_secret(cli: &mut Command, input: &Secret<String>) -> Output {
    let mut child = cli
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", input.expose()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        [&output.stdout, &output.stderr].into_iter().all(|stream| {
            !stream
                .windows(input.expose().len())
                .any(|bytes| bytes == input.expose().as_bytes())
        }),
        "passkey secret reached the transcript"
    );
    output
}

#[derive(Serialize)]
struct Transcript {
    stdout: String,
    stderr: String,
    exit_status: i32,
}

type Transcripts = BTreeMap<&'static str, Transcript>;

fn transcript(name: &str, status: i32, output: Output) -> Transcript {
    let exit_status = output.status.code().expect("ck auth exited normally");
    assert_eq!(exit_status, status, "{name}");
    Transcript {
        stdout: String::from_utf8(output.stdout).unwrap(),
        stderr: String::from_utf8(output.stderr).unwrap(),
        exit_status,
    }
}

fn failure(samples: &mut Transcripts, name: &'static str, status: i32, output: Output) {
    let sample = transcript(name, status, output);
    assert!(sample.stdout.is_empty(), "{name} wrote a result line");
    let expected = match name {
        "usage" => "error: --passkey-secret-stdin requires --recovery-file".into(),
        "daemon_running" => String::new(),
        _ => format!("refused: {name}"),
    };
    assert!(
        sample
            .stderr
            .lines()
            .any(|line| if name == "daemon_running" {
                // Import and recover each have a sentence of their own.
                line.starts_with("error: the credentials daemon is running")
                    || line.starts_with("error: Stop the vault first: ck module stop claustrum.")
            } else {
                line == expected
            }),
        "{name} did not report the expected refusal"
    );
    assert!(samples.insert(name, sample).is_none());
}

fn success(
    samples: &mut Transcripts,
    name: &'static str,
    result: &str,
    id: &str,
    adopted_id: Option<&str>,
    output: Output,
) {
    let sample = transcript(name, 0, output);
    assert!(
        sample.stdout == format!("{result} {id}\n"),
        "{name} did not write the expected result line"
    );
    if let Some(adopted_id) = adopted_id {
        let mut lines = sample.stderr.lines();
        let adoption = format!("recovery key id {adopted_id} is now kept by this vault");
        assert!(
            lines.next() == Some(adoption.as_str()),
            "missing adoption line"
        );
        assert!(lines
            .next()
            .is_some_and(|line| line.starts_with("these words were replaced earlier;")));
    } else {
        assert!(sample.stderr.is_empty(), "{name} wrote a diagnostic");
    }
    assert!(samples.insert(name, sample).is_none());
}

fn capture_common(
    samples: &mut Transcripts,
    verb: Verb,
    inputs: &Inputs,
    vault: &Vault,
    empty: &Vault,
) {
    failure(
        samples,
        "usage",
        1,
        verb.command(empty, &inputs.id)
            .arg("--passkey-secret-stdin")
            .output()
            .unwrap(),
    );
    failure(
        samples,
        "passkey_secret_required",
        29,
        verb.file(vault, &inputs.id, &inputs.passkey)
            .output()
            .unwrap(),
    );
    for (name, status, path) in [
        ("passkey_secret_unexpected", 30, &inputs.export),
        ("recovery_file_invalid", 14, &inputs.invalid),
    ] {
        failure(
            samples,
            name,
            status,
            verb.file(vault, &inputs.id, path)
                .arg("--passkey-secret-stdin")
                .output()
                .unwrap(),
        );
    }
    failure(
        samples,
        "recovery_input_invalid",
        13,
        run_with_secret(&mut inputs.command(verb, vault), &inputs.wrong_stdin),
    );
    failure(
        samples,
        "recovery_store_unreadable",
        18,
        inputs.command(verb, empty).output().unwrap(),
    );
    let _lease = acquire_store_lease(&vault.descriptor()).unwrap();
    failure(
        samples,
        "daemon_running",
        3,
        inputs.command(verb, vault).output().unwrap(),
    );
}

fn capture_recover(vault: &Vault, empty: &Vault, inputs: &Inputs) -> Transcripts {
    let mut samples = Transcripts::new();
    let verb = Verb::Recover;
    vault.keep(RecoveryChange::Created, &inputs.key);
    capture_common(&mut samples, verb, inputs, vault, empty);

    let wrap = vault.wrap_path();
    let original_wrap = fs::read(&wrap).unwrap();
    fs::remove_file(&wrap).unwrap();
    failure(
        &mut samples,
        "recovery_wrap_missing",
        16,
        inputs.command(verb, vault).output().unwrap(),
    );
    fs::create_dir(&wrap).unwrap();
    failure(
        &mut samples,
        "recovery_wrap_unreadable",
        28,
        inputs.command(verb, vault).output().unwrap(),
    );
    fs::remove_dir(&wrap).unwrap();

    let other_master = MasterKey::generate().unwrap();
    // The seal opens with the correct recovery key, but contains a different
    // master key than the store expects at this path.
    fs::write(
        &wrap,
        recovery::seal_wrap_file(&inputs.key, &other_master).unwrap(),
    )
    .unwrap();
    let recover = || run_with_secret(&mut inputs.command(verb, vault), &inputs.stdin);
    failure(&mut samples, "recovery_wrap_stale", 17, recover());
    fs::write(&wrap, &original_wrap).unwrap();

    vault.set_slot(KeySlot::Next, &other_master);
    failure(&mut samples, "key_store_occupied", 20, recover());
    let next = vault.key_path.with_extension("key.next");
    // The vault refuses an operator key file readable by other users.
    fs::set_permissions(&next, fs::Permissions::from_mode(0o644)).unwrap();
    failure(&mut samples, "key_store_unavailable", 21, recover());
    fs::remove_file(next).unwrap();

    let master_id = vault.master.key_id().to_hex();
    fs::remove_file(&vault.key_path).unwrap();
    for name in ["recovered", "already_recovered"] {
        success(&mut samples, name, name, &master_id, None, recover());
    }

    // Pair the old wrap with the post-replacement store to reproduce restoring
    // a copy whose wrap and database were backed up at different times.
    let replacement = recovery::generate_recovery_key().unwrap();
    vault.keep(RecoveryChange::Replaced, &replacement);
    fs::write(&wrap, original_wrap).unwrap();
    success(
        &mut samples,
        "recovered_replaced_earlier",
        "recovered",
        &master_id,
        Some(&inputs.id),
        recover(),
    );
    samples
}

fn capture_import(vault: &Vault, empty: &Vault, inputs: &Inputs) -> Transcripts {
    let mut samples = Transcripts::new();
    let verb = Verb::Import;
    capture_common(&mut samples, verb, inputs, vault, empty);

    let different_key = recovery::generate_recovery_key().unwrap();
    let wrong_id = recovery::recovery_key_id(&different_key);
    assert_ne!(inputs.id, wrong_id);
    let redirected_stdin = vault.root.join("redirected-stdin");
    fs::write(&redirected_stdin, b"not a passkey secret\n").unwrap();
    let mut stdin = File::open(redirected_stdin).unwrap();
    let output = verb
        .file(vault, &wrong_id, &inputs.passkey)
        .arg("--passkey-secret-stdin")
        .stdin(stdin.try_clone().unwrap())
        .output()
        .unwrap();
    // The shared file offset proves the mismatch came from the header check.
    assert_eq!(stdin.stream_position().unwrap(), 0);
    failure(&mut samples, "recovery_key_mismatch", 15, output);

    let mut import = inputs.command(verb, vault);
    success(
        &mut samples,
        "imported",
        "imported",
        &inputs.id,
        None,
        run_with_secret(&mut import, &inputs.stdin),
    );
    failure(
        &mut samples,
        "recovery_key_exists",
        11,
        import.stdin(Stdio::null()).output().unwrap(),
    );
    success(
        &mut samples,
        "unchanged",
        "unchanged",
        &inputs.id,
        None,
        run_with_secret(import.arg("--replace"), &inputs.stdin),
    );

    vault
        .store()
        .stage_recovery_key(RecoveryChange::Replaced, &different_key)
        .unwrap();
    // Import cannot reconcile the pending change when its wrap is unreadable.
    let wrap = vault.wrap_path();
    fs::remove_file(&wrap).unwrap();
    fs::create_dir(wrap).unwrap();
    failure(
        &mut samples,
        "recovery_change_unfinished",
        26,
        import.stdin(Stdio::null()).output().unwrap(),
    );
    samples
}

#[test]
fn passkey_cli_transcripts_match_the_live_binary() {
    let scratch = TestTempDir::new(format!("passkey-transcripts-{}", std::process::id()));
    let root = scratch.canonicalize().unwrap();
    let inputs = Inputs::new(&root);
    let empty = Vault::new(&root.join("empty"));
    let recover = Vault::initialized(&root.join("recover"));
    let import = Vault::initialized(&root.join("import"));
    let mut samples = BTreeMap::from([
        ("recover", capture_recover(&recover, &empty, &inputs)),
        ("import", capture_import(&import, &empty, &inputs)),
    ]);

    // Substitute only values from this run, after checking the actual outputs.
    let recover_id = recover.master.key_id().to_hex();
    let import_id = import.master.key_id().to_hex();
    for sample in samples.values_mut().flat_map(Transcripts::values_mut) {
        for text in [&mut sample.stdout, &mut sample.stderr] {
            *text = text
                .replace(root.to_str().unwrap(), "<test-root>")
                .replace(&recover_id, "<master-key-id>")
                .replace(&import_id, "<master-key-id>")
                .replace(&inputs.id, "<recovery-key-id>");
        }
    }

    let mut actual = serde_json::to_vec_pretty(&samples).unwrap();
    actual.push(b'\n');
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/recovery-passkey-v1/cli-transcripts.json");
    if std::env::var("CK_EMIT_RECOVERY_PASSKEY_TRANSCRIPTS").as_deref() == Ok("1") {
        fs::write(path, actual).unwrap();
    } else {
        assert!(
            fs::read(path).unwrap() == actual,
            "CLI transcripts changed; record with CK_EMIT_RECOVERY_PASSKEY_TRANSCRIPTS=1 and review the diff"
        );
    }
}
