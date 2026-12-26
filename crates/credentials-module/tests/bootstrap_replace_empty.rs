//! `ck auth bootstrap --replace-empty` and the `never_used` answer that offers it, through
//! the real `ck-auth`. Here the vaults keep their keys in key files, which works the same on
//! every system; the ways that only Linux has are in the module at the end.

#[allow(dead_code)]
#[path = "support/isolated_cli.rs"]
mod isolated_cli;

use cortexkit_store::{
    acquire_store_lease, open_sqlite, Isolation, StorageBackend, StorageDescriptor, StoreLease,
};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{RecoveryChange, RecoveryChangeActor, RecoveryKey},
    resolver::{self, shell_quoted, KeySource, ResolverConfig},
    store::EncryptedStore,
    test_support::TestTempDir,
};
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const REPLACE: &[&str] = &["bootstrap", "--replace-empty"];
const NOT_EMPTY: &str = "error: This vault isn't empty, so it was left as it is. If its \
    password is lost, use your recovery key: ck auth recover.\n";

/// A computer with a home of its own, which starts empty.
struct Computer {
    root: PathBuf,
    data: PathBuf,
    _dir: TestTempDir,
}

type Text = (i32, String, String);

impl Computer {
    fn new(tag: &str) -> Self {
        let dir = TestTempDir::new(format!("replace-empty-{tag}-{}", std::process::id()));
        let root = dir.canonicalize().unwrap();
        fs::create_dir(root.join("memory")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        Self {
            data: ["home", "share", "cortexkit", "claustrum"]
                .iter()
                .fold(root.clone(), |path, name| path.join(name)),
            root,
            _dir: dir,
        }
    }

    /// With a vault whose key is in the file `old.key`.
    fn with_key_file(tag: &str) -> Self {
        let computer = Self::new(tag);
        let output = computer.with_file(&["bootstrap"], "old.key");
        assert_eq!(output.0, 0, "{output:?}");
        computer
    }

    /// Without `--data-dir`, as a person runs it.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        command
            .env(
                isolated_cli::SYSTEMD_CREDS,
                self.root.join("systemd/systemd-creds"),
            )
            .env("CK_TEST_KEY_MEMORY", self.root.join("memory"))
            .args(args);
        command
    }

    fn run(&self, args: &[&str]) -> Text {
        text(self.command(args).output().unwrap())
    }

    fn with_file(&self, args: &[&str], name: &str) -> Text {
        let file = self.root.join(name);
        text(
            self.command(args)
                .arg("--key-path")
                .arg(file)
                .output()
                .unwrap(),
        )
    }

    fn status(&self) -> Value {
        let (code, stdout, stderr) = self.run(&["key", "status", "--json"]);
        assert_eq!(code, 0, "{stderr}");
        serde_json::from_str(&stdout).unwrap()
    }

    fn never_used(&self) -> bool {
        self.status()["never_used"].as_bool().expect("a boolean")
    }

    /// The names beside the vault's folder that begin as its own does.
    fn beside(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.data.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// The one vault that was set aside.
    fn aside(&self) -> PathBuf {
        let names = self.beside();
        let mut aside = names
            .iter()
            .filter(|name| name.contains(".aside-") && !name.ends_with("-key"));
        let first = aside.next().expect("a vault was set aside");
        assert!(aside.next().is_none(), "{names:?}");
        self.data.with_file_name(first)
    }

    /// What a running vault holds.
    fn lease(&self) -> StoreLease {
        acquire_store_lease(&self.descriptor()).unwrap()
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

    /// The store of a vault whose key is in the file `old.key`, as its start opens it.
    fn open_store(&self) -> EncryptedStore {
        let config = ResolverConfig {
            data_dir: self.data.clone(),
            source: KeySource::OperatorPath {
                path: self.root.join("old.key"),
            },
        };
        let key = || resolver::resolve(&config, None).unwrap();
        let sqlite = open_sqlite(&self.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &key()).unwrap();
        EncryptedStore::open(sqlite, key()).unwrap()
    }

    fn put(&self) {
        let payload = self.root.join("payload");
        fs::write(&payload, "a test value").unwrap();
        let payload = payload.to_str().unwrap();
        let output = self.run(&["put", "--id", "apikey:mine", "--payload-file", payload]);
        assert_eq!(output.0, 0, "{output:?}");
    }
}

fn text(output: Output) -> Text {
    let read = |bytes| String::from_utf8(bytes).unwrap().replace('\r', "");
    (
        output.status.code().unwrap(),
        read(output.stdout),
        read(output.stderr),
    )
}

fn key_id(stdout: &str) -> &str {
    let (_, rest) = stdout.split_once("(key_id ").expect(stdout);
    rest.split_once(')').unwrap().0
}

fn moved_line(aside: &Path) -> String {
    format!(
        "The empty vault that was here is now in {}.\n",
        shell_quoted(aside)
    )
}

#[test]
fn never_used_is_false_without_a_store_that_can_be_read() {
    let computer = Computer::new("never-used");
    assert!(!computer.never_used());
    // A folder without a store, also one with some other file.
    fs::create_dir_all(&computer.data).unwrap();
    fs::write(computer.data.join("note"), "x").unwrap();
    assert!(!computer.never_used());
    fs::write(computer.data.join("store.db"), "not a database").unwrap();
    assert!(!computer.never_used());

    let computer = Computer::with_key_file("never-used-vault");
    assert!(computer.never_used());
    let running = computer.lease();
    assert!(computer.never_used());
    drop(running);
    // Its key is gone, so it can't be opened, and it still never held anything.
    fs::remove_file(computer.root.join("old.key")).unwrap();
    let status = computer.status();
    assert_eq!(
        (&status["open"], &status["never_used"]),
        (&false.into(), &true.into())
    );
    // The text form says nothing about it.
    let (_, stdout, _) = computer.run(&["key", "status"]);
    assert_eq!(stdout.lines().count(), 2, "{stdout}");
}

#[test]
fn a_used_vault_isnt_never_used_and_isnt_replaced() {
    let computer = Computer::with_key_file("credential");
    computer.put();
    assert!(!computer.never_used());
    let refused = (53, String::new(), NOT_EMPTY.to_owned());
    assert_eq!(computer.run(REPLACE), refused);
    assert_eq!(computer.with_file(REPLACE, "new.key"), refused);
    assert_eq!(computer.beside(), ["claustrum"]);
    assert!(!computer.root.join("new.key").exists());
    let (_, list, _) = computer.run(&["list"]);
    assert!(list.contains("apikey:mine"), "{list}");

    // Files of a recovery key count too, and so does a store that can't be read.
    let computer = Computer::with_key_file("recovery-file");
    fs::create_dir(computer.data.join("recovery")).unwrap();
    fs::write(computer.data.join("recovery/master-key.wrapped"), "x").unwrap();
    assert!(!computer.never_used());
    assert_eq!(computer.with_file(REPLACE, "new.key"), refused);
    fs::remove_dir_all(computer.data.join("recovery")).unwrap();
    fs::write(computer.data.join("store.db"), "not a database").unwrap();
    assert_eq!(computer.with_file(REPLACE, "new.key"), refused);
    assert_eq!(computer.beside(), ["claustrum"]);
}

#[test]
fn a_vault_with_a_recovery_key_isnt_replaced() {
    let computer = Computer::with_key_file("recovery-key");
    drop(computer.open_store());
    assert!(computer.never_used());

    let store = computer.open_store();
    let key = RecoveryKey::new([67; 32]);
    store
        .stage_recovery_key(RecoveryChange::Created, &key)
        .unwrap();
    store.publish_recovery_wrap(&computer.data, &key).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
        .unwrap();
    drop(store);
    // With its file, and by the database alone.
    for _ in 0..2 {
        assert!(!computer.never_used());
        assert_eq!(
            computer.with_file(REPLACE, "new.key"),
            (53, String::new(), NOT_EMPTY.into())
        );
        assert_eq!(computer.beside(), ["claustrum"]);
        let _ = fs::remove_dir_all(computer.data.join("recovery"));
    }
}

#[test]
fn an_empty_vault_moves_aside_and_a_new_one_takes_its_place() {
    let computer = Computer::with_key_file("empty");
    let old_key = fs::read(computer.root.join("old.key")).unwrap();
    let (code, stdout, stderr) = computer.with_file(REPLACE, "new.key");
    assert_eq!(code, 0, "{stderr}");
    let aside = computer.aside();
    assert_eq!(stderr, moved_line(&aside));
    assert_eq!(
        stdout,
        format!(
            "provisioned a new master key (key_id {})\n",
            key_id(&stdout)
        )
    );
    assert_eq!(
        fs::read(computer.root.join("old.key")).unwrap(),
        old_key,
        "the old vault's key file stays"
    );
    assert_ne!(fs::read(computer.root.join("new.key")).unwrap(), old_key);
    assert!(aside.join("store.db").is_file());
    assert_eq!(computer.beside().len(), 2);
    computer.put();
    assert!(!computer.never_used());
}

#[test]
fn without_a_vault_it_is_the_plain_first_run() {
    let computer = Computer::new("no-vault");
    let (code, stdout, stderr) = computer.with_file(REPLACE, "new.key");
    assert_eq!((code, stderr.as_str()), (0, ""));
    assert!(
        stdout.starts_with("provisioned a new master key"),
        "{stdout}"
    );
    assert_eq!(computer.beside(), ["claustrum"]);
}

#[test]
fn a_refusal_leaves_the_vault_as_it_is() {
    let computer = Computer::with_key_file("refusals");
    let unchanged = || {
        assert_eq!(computer.beside(), ["claustrum"]);
        assert_eq!(computer.status()["open"], true);
        assert!(computer.never_used());
    };
    let running = computer.lease();
    let (code, _, stderr) = computer.with_file(REPLACE, "new.key");
    assert_eq!(code, 3, "{stderr}");
    assert!(stderr.contains("ck module stop claustrum"), "{stderr}");
    drop(running);
    unchanged();

    // A key file that is there may be another vault's, however it is named.
    let file = computer.root.join("old.key");
    let by_flag = computer.with_file(REPLACE, "old.key");
    let by_env = text(
        computer
            .command(REPLACE)
            .env("CK_MASTER_KEY_PATH", &file)
            .output()
            .unwrap(),
    );
    assert_eq!(by_flag, by_env);
    assert_eq!(by_flag.0, 20);
    assert!(
        by_flag
            .2
            .contains("is there already and is another vault's"),
        "{}",
        by_flag.2
    );
    unchanged();

    // A key file that can't be written, or would lie in the vault's folder.
    for place in [
        "no-such-folder/new.key",
        "home/share/cortexkit/claustrum/new.key",
    ] {
        let (code, _, stderr) = computer.with_file(REPLACE, place);
        assert_eq!(code, 4, "{stderr}");
        unchanged();
    }

    let (code, _, stderr) = computer.run(&["bootstrap", "--check", "--replace-empty"]);
    assert_eq!(code, 1);
    assert_eq!(
        stderr,
        "error: --check only looks; leave --replace-empty out\n"
    );
    unchanged();
}

/// The ways of keeping a key that a Linux server has: a file that a stand-in for systemd's
/// `systemd-creds` encrypts, and a password.
#[cfg(target_os = "linux")]
mod on_a_server {
    use super::*;
    use std::{io::Write, os::unix::fs::symlink, process::Stdio};

    const STAND_IN: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../credentials-core/tests/fixtures/systemd-creds-stand-in.sh"
    );
    const FIRST: &str = "correct horse battery";
    const SECOND: &str = "staple correct horse";
    const WITH_PASSWORD: &[&str] = &["bootstrap", "--password-stdin", "--replace-empty"];

    impl Computer {
        /// With a systemd that behaves as `mode` says. See the stand-in for the modes.
        fn systemd(&self, mode: &str) {
            let folder = self.root.join("systemd");
            if !folder.exists() {
                fs::create_dir(&folder).unwrap();
                symlink(STAND_IN, folder.join("systemd-creds")).unwrap();
            }
            fs::write(folder.join("mode"), format!("{mode}\n")).unwrap();
        }

        fn with_password(tag: &str) -> Self {
            let computer = Self::new(tag);
            let output = computer.type_in(&["bootstrap", "--password-stdin"], FIRST);
            assert_eq!(output.0, 0, "{output:?}");
            computer
        }

        /// Run a command that reads a password from a pipe.
        fn type_in(&self, args: &[&str], line: &str) -> Text {
            let mut child = self
                .command(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // A command that refuses before it asks may have ended already.
            let _ = writeln!(child.stdin.take().unwrap(), "{line}");
            text(child.wait_with_output().unwrap())
        }

        fn restart(&self) {
            for entry in fs::read_dir(self.root.join("memory")).unwrap() {
                fs::remove_file(entry.unwrap().path()).unwrap();
            }
        }

        fn unlocks_with(&self, password: &str) -> bool {
            self.restart();
            self.type_in(&["unlock", "--password-stdin"], password).0 == 0
        }

        fn sealed(&self, vault: &Path) -> PathBuf {
            let name = vault.file_name().unwrap().to_str().unwrap();
            vault
                .with_file_name(format!("{name}-key"))
                .join("sealed-key.json")
        }

        fn status_of(&self, vault: &Path) -> Value {
            let output = self
                .command(&["key", "status", "--json", "--data-dir"])
                .arg(vault)
                .output()
                .unwrap();
            serde_json::from_slice(&output.stdout).unwrap()
        }
    }

    #[test]
    fn a_vault_with_a_lost_password_starts_again_and_the_old_key_is_kept() {
        let computer = Computer::with_password("lost-password");
        computer.restart();
        let status = computer.status();
        assert_eq!(
            status,
            serde_json::json!({"key_source": "password", "open": false, "never_used": true, "has_recovery_key": false})
        );
        let old = fs::read(computer.sealed(&computer.data)).unwrap();
        let (code, stdout, stderr) = computer.type_in(WITH_PASSWORD, SECOND);
        assert_eq!(code, 0, "{stderr}");
        println!("stdout of a successful run:\n{stdout}stderr of it:\n{stderr}");
        let aside = computer.aside();
        assert_eq!(stderr, moved_line(&aside));
        assert_eq!(
            stdout,
            format!(
                "provisioned a new master key (key_id {})\n\
                 After each restart of this computer, open the vault with `ck auth unlock`.\n",
                key_id(&stdout)
            )
        );
        assert_eq!(fs::read(computer.sealed(&aside)).unwrap(), old);
        assert_ne!(fs::read(computer.sealed(&computer.data)).unwrap(), old);
        // The vault, its key's folder, and both of them for the old one: no trial is left.
        assert_eq!(computer.beside().len(), 4, "{:?}", computer.beside());
        // In the key memory too: only the new vault's.
        assert_eq!(
            fs::read_dir(computer.root.join("memory")).unwrap().count(),
            1
        );

        assert!(computer.unlocks_with(SECOND) && !computer.unlocks_with(FIRST));
        assert!(computer.unlocks_with(SECOND));
        computer.put();
        assert!(!computer.never_used());
        let refused = computer.type_in(WITH_PASSWORD, FIRST);
        assert_eq!(refused, (53, String::new(), NOT_EMPTY.into()));
        assert!(computer.unlocks_with(SECOND));

        // Both folders under their old names: the first vault opens with its password.
        let old_names = [&computer.data, &aside].map(|vault| computer.sealed(vault));
        for vault in [&computer.data, &old_names[0].parent().unwrap().to_owned()] {
            fs::remove_dir_all(vault).unwrap();
        }
        fs::rename(&aside, &computer.data).unwrap();
        fs::rename(
            old_names[1].parent().unwrap(),
            old_names[0].parent().unwrap(),
        )
        .unwrap();
        assert!(computer.unlocks_with(FIRST));
    }

    #[test]
    fn a_password_is_checked_before_anything_moves() {
        let computer = Computer::with_password("short-password");
        let old = fs::read(computer.sealed(&computer.data)).unwrap();
        let short = computer.type_in(WITH_PASSWORD, "12345678901");
        assert_eq!(
            short,
            (
                51,
                String::new(),
                "error: the password is too short; use at least 12 characters\n".into()
            )
        );
        let missing = text(
            computer
                .command(WITH_PASSWORD)
                .stdin(Stdio::null())
                .output()
                .unwrap(),
        );
        assert_eq!(missing.0, 1);
        // The key memory refuses, which only a trial finds out.
        let refused = {
            let mut command = computer.command(WITH_PASSWORD);
            command.env("CK_TEST_KEY_MEMORY", computer.root.join("no-such-folder"));
            let mut child = command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(child.stdin.take().unwrap(), "{SECOND}").unwrap();
            text(child.wait_with_output().unwrap())
        };
        assert_eq!(refused.0, 4, "{refused:?}");
        let file = computer.root.join("new.key");
        let both = [WITH_PASSWORD, &["--key-path", file.to_str().unwrap()]].concat();
        let both = computer.type_in(&both, SECOND);
        assert_eq!(both.0, 1);
        assert!(both.2.contains("choose either a key file"), "{}", both.2);

        assert_eq!(computer.beside(), ["claustrum", "claustrum-key"]);
        assert_eq!(fs::read(computer.sealed(&computer.data)).unwrap(), old);
        assert!(computer.unlocks_with(FIRST));
    }

    #[test]
    fn a_computer_that_can_keep_no_key_refuses_before_anything_moves() {
        let computer = Computer::new("no-way");
        computer.systemd("ok");
        assert_eq!(computer.run(&["bootstrap"]).0, 0);
        computer.systemd("refuse");
        let (code, stdout, stderr) = computer.run(REPLACE);
        assert_eq!((code, stdout.as_str()), (50, ""), "{stderr}");
        assert_eq!(computer.beside(), ["claustrum", "claustrum-key"]);
        computer.systemd("ok");
        assert_eq!(computer.status()["open"], true);

        let (code, stdout, stderr) = computer.run(REPLACE);
        assert_eq!(code, 0, "{stderr}");
        let aside = computer.aside();
        assert_eq!(stderr, moved_line(&aside));
        assert!(stdout.starts_with("provisioned "), "{stdout}");
        for vault in [&computer.data, &aside] {
            let status = computer.status_of(vault);
            assert_eq!(status["key_source"], "system-credential");
            assert_eq!(status["open"], true, "{}", vault.display());
        }
    }

    #[test]
    fn a_locked_vault_gets_another_way_of_keeping_its_key_if_there_is_one() {
        let computer = Computer::with_password("other-way");
        computer.restart();
        computer.systemd("ok");
        let (code, _, stderr) = computer.run(REPLACE);
        assert_eq!(code, 0, "{stderr}");
        assert_eq!(computer.status()["key_source"], "system-credential");
        assert!(computer.sealed(&computer.aside()).is_file());
        assert!(!computer.sealed(&computer.data).exists());
    }

    /// Everything after the move is missing, once with and once without the old key that is
    /// removed last. The same command makes a new vault then, with a key of its own.
    #[test]
    fn a_run_stopped_after_the_move_is_finished_by_the_same_command() {
        for old_key_left in [true, false] {
            for password in [true, false] {
                let tag = format!("stopped-{old_key_left}-{password}");
                let (computer, file) = if password {
                    (Computer::with_password(&tag), "sealed-key.json")
                } else {
                    let computer = Computer::new(&tag);
                    computer.systemd("ok");
                    assert_eq!(computer.run(&["bootstrap"]).0, 0);
                    (computer, "master-key.cred")
                };
                // The same password again: the old key must not become the new vault's.
                let run = || match password {
                    true => computer.type_in(WITH_PASSWORD, FIRST),
                    false => computer.run(REPLACE),
                };
                let keys = computer.sealed(&computer.data).parent().unwrap().to_owned();
                let old = fs::read(keys.join(file)).unwrap();
                let first = run();
                assert_eq!(first.0, 0, "{first:?}");
                let aside = computer.aside();
                fs::remove_dir_all(&computer.data).unwrap();
                fs::remove_file(keys.join(file)).unwrap();
                if old_key_left {
                    use std::os::unix::fs::OpenOptionsExt;
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(keys.join(file))
                        .unwrap()
                        .write_all(&old)
                        .unwrap();
                } else {
                    fs::remove_dir_all(&keys).unwrap();
                }

                let (code, stdout, stderr) = run();
                assert_eq!((code, stderr.as_str()), (0, ""), "{tag}");
                assert!(stdout.starts_with("provisioned "), "{tag}: {stdout}");
                assert_ne!(key_id(&stdout), key_id(&first.1));
                assert_ne!(fs::read(keys.join(file)).unwrap(), old);
                assert_eq!(computer.aside(), aside);
                assert_eq!(computer.status()["open"], true);
            }
        }
    }
}
