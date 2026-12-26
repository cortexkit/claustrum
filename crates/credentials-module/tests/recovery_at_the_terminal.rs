//! A person makes a recovery key, loses the vault's key and gets it back, all typed at a
//! real terminal. The same cases run on macOS, Linux and Windows, because each system has
//! its own way of reading a line without showing it.

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[cfg(unix)]
#[path = "support/terminal_cli.rs"]
mod terminal_cli;
#[cfg(windows)]
#[path = "support/windows_console.rs"]
mod windows_console;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{self, RecoveryKey},
    resolver::{self, KeySlot, KeySource},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    MasterKey,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use subc_os::create_private_directory_exclusive;

const CREDENTIAL: &str = "apikey:terminal-test";
const PAYLOAD: &[u8] = b"terminal round-trip test payload";
const WORDS: &str = "Recovery words (hidden):";
const FILE_PASSWORD: &str = "Recovery file password (hidden):";
const NEW_PASSWORD: &str = "Recovery export password (hidden):";
const NEW_PASSWORD_AGAIN: &str = "Confirm recovery export password (hidden):";
/// Not every keyboard has all of these, so some reach a console in another way when they
/// are pasted. The spaces at both ends belong to it.
const PASSWORD: &str = " Brücke für 5 € 🙂 ";

/// Run `command` at a terminal and type each answer after its question. Returns the exit
/// code, `None` when a signal ended it, and everything the terminal showed.
fn at_terminal(command: Command, answers: &[(&str, &str)]) -> (Option<i32>, String) {
    #[cfg(unix)]
    {
        let steps: Vec<(&str, &[u8], bool)> = answers
            .iter()
            .map(|(question, keys)| (*question, keys.as_bytes(), true))
            .collect();
        let (status, screen) = terminal_cli::run(command, &steps);
        (status.code(), screen)
    }
    #[cfg(windows)]
    {
        let mut console = windows_console::Console::start(&command);
        for (question, keys) in answers {
            console.until(question);
            // The Enter key sends another character here.
            console.press(&keys.replace('\n', "\r"));
        }
        let (code, screen) = console.finish();
        (Some(code.cast_signed()), screen)
    }
}

struct Vault {
    _temp: TestTempDir,
    root: PathBuf,
    data: PathBuf,
    key_path: PathBuf,
}

impl Vault {
    fn with_a_credential(label: &str) -> Self {
        let temp = TestTempDir::new(format!("terminal-{label}-{}", std::process::id()));
        let root = temp.canonicalize().unwrap().join("private");
        create_private_directory_exclusive(&root).unwrap();
        let vault = Self {
            data: root.join("vault"),
            key_path: root.join("master.key"),
            root,
            _temp: temp,
        };
        let payload = vault.root.join("payload");
        fs::write(&payload, PAYLOAD).unwrap();
        vault.run(&["bootstrap"]);
        let payload = payload.to_str().unwrap();
        vault.run(&["put", "--id", CREDENTIAL, "--payload-file", payload]);
        vault
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.data)
            .arg("--key-path")
            .arg(&self.key_path);
        command
    }

    fn run(&self, args: &[&str]) {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "{}: {output:?}", args[0]);
    }

    fn source(&self) -> KeySource {
        KeySource::OperatorPath {
            path: self.key_path.clone(),
        }
    }

    fn master(&self) -> Option<MasterKey> {
        self.source()
            .backend()
            .load_slot(&self.data, KeySlot::Current)
            .unwrap()
    }

    /// Make a recovery key and read its words from the screen.
    fn create(&self) -> (RecoveryKey, Secret<String>) {
        let command = self.command(&["recovery-key", "create", "--format", "lines"]);
        let (code, screen) = at_terminal(command, &[]);
        assert_eq!(code, Some(0), "create failed");
        let screen = Secret::new(screen);
        // A Windows console can draw a line break as a movement of the cursor, so the
        // words are found by their place and not by their line.
        let shown: Vec<&str> = screen.expose().split_whitespace().collect();
        let label = shown
            .windows(3)
            .position(|three| three == ["recovery", "key", "id"])
            .expect("create shows the id of the key");
        let words = Secret::new(shown[label - 24..label].join(" "));
        let key = recovery::read_words(|line| {
            line.push_str(words.expose());
            Ok(line.len())
        })
        .expect("the shown words are a recovery key");
        assert_eq!(shown[label + 3], recovery::recovery_key_id(&key));
        (key, words)
    }

    /// Lose the vault's key. The record of its place names a file that is gone, too.
    fn lose_the_key(&self) -> String {
        let id = self.master().unwrap().key_id().to_hex();
        fs::remove_file(&self.key_path).unwrap();
        fs::write(
            self.data.join("key-source"),
            b"version:1\nfile:/nonexistent/old\n",
        )
        .unwrap();
        assert!(self.master().is_none());
        id
    }

    fn assert_recovered(&self, code: Option<i32>, screen: &str, master_id: &str) {
        assert_eq!(code, Some(0), "recover failed");
        assert!(screen.contains(&format!("recovered {master_id}")));
        assert_eq!(
            resolver::read_key_source(&self.data).unwrap(),
            Some(self.source())
        );
        let used = read_audit_read_only(&self.data.join("store.db"), None)
            .unwrap()
            .iter()
            .filter(|row| row.op == "recovery_used")
            .count();
        assert_eq!(used, 1);
        self.run(&["verify-audit"]);
        let descriptor = StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.data.join("store.db").to_str().unwrap().into(),
            },
        };
        let store = EncryptedStore::open_for_recovery(
            open_sqlite(&descriptor).unwrap(),
            self.master().unwrap(),
        )
        .unwrap();
        let record = store.get(CREDENTIAL).unwrap();
        assert!(record.payload.expose() == PAYLOAD, "another credential");
    }

    fn assert_nothing_recovered(&self) {
        assert!(self.master().is_none());
        assert!(!self.key_path.exists());
    }
}

/// The words come from a paper or a table: an empty line first, then two lines, with tabs
/// between the words and a typing mistake that Backspace takes back.
#[test]
fn a_lost_key_comes_back_with_the_typed_words() {
    let vault = Vault::with_a_credential("words");
    let (_, words) = vault.create();
    let master_id = vault.lose_the_key();
    let all: Vec<&str> = words.expose().split(' ').collect();
    let typed = Secret::new(format!(
        "\n{}\n{}x\u{7f}\n",
        all[..12].join("\t"),
        all[12..].join(" ")
    ));
    let (code, screen) = at_terminal(vault.command(&["recover"]), &[(WORDS, typed.expose())]);
    let shown = Secret::new(screen.split_whitespace().collect::<Vec<_>>().join(" "));
    for half in [&all[..12], &all[12..]] {
        assert!(!shown.expose().contains(&half.join(" ")), "echoed");
    }
    vault.assert_recovered(code, &screen, &master_id);
}

#[test]
fn a_lost_key_comes_back_with_a_file_and_its_typed_password() {
    let vault = Vault::with_a_credential("password");
    let (key, _) = vault.create();
    let file = vault.root.join("exported-key");
    let typed = format!("{PASSWORD}\n");
    let corrected = format!("{PASSWORD}x\u{7f}\n");
    let export = ["recovery-key", "export", "--to", path(&file)];
    let (code, screen) = at_terminal(
        vault.command(&export),
        &[(NEW_PASSWORD, &typed), (NEW_PASSWORD_AGAIN, &corrected)],
    );
    assert_eq!(code, Some(0), "export failed: {screen}");
    assert!(!screen.contains(PASSWORD.trim()), "echoed");
    // A character that got lost on the way would be missing in both answers, and later
    // again. So the file is opened here with the password as the person knows it.
    let opened = recovery::read_export_file(&file)
        .unwrap()
        .open(&Secret::new(PASSWORD.into()))
        .expect("the file has another password than the one that was typed");
    assert!(opened.expose() == key.expose(), "another recovery key");

    let master_id = vault.lose_the_key();
    let recover = ["recover", "--recovery-file", path(&file)];
    let (code, screen) = at_terminal(vault.command(&recover), &[(FILE_PASSWORD, &corrected)]);
    assert!(!screen.contains(PASSWORD.trim()), "echoed");
    vault.assert_recovered(code, &screen, &master_id);
}

#[test]
fn a_wrong_word_brings_nothing_back_and_the_right_ones_still_do() {
    let vault = Vault::with_a_credential("wrong-word");
    let (_, words) = vault.create();
    let master_id = vault.lose_the_key();
    let (_, rest) = words.expose().split_once(' ').unwrap();
    let wrong = Secret::new(format!("unknownword {rest}\n"));
    let (code, screen) = at_terminal(vault.command(&["recover"]), &[(WORDS, wrong.expose())]);
    assert_eq!(code, Some(13));
    assert!(screen.contains("refused: recovery_input_invalid"));
    assert!(!screen.contains("unknownword"), "echoed");
    vault.assert_nothing_recovered();

    let right = Secret::new(format!("{}\n", words.expose()));
    let (code, screen) = at_terminal(vault.command(&["recover"]), &[(WORDS, right.expose())]);
    vault.assert_recovered(code, &screen, &master_id);
}

#[test]
fn ctrl_c_at_a_hidden_question_ends_the_command_and_brings_nothing_back() {
    let vault = Vault::with_a_credential("ctrl-c");
    vault.create();
    vault.lose_the_key();
    let (code, screen) = at_terminal(vault.command(&["recover"]), &[(WORDS, "half a wo\u{3}")]);
    #[cfg(unix)]
    assert_eq!(code, None, "a signal ends it");
    // How Windows reports that Ctrl-C ended a program.
    #[cfg(windows)]
    assert_eq!(code, Some(0xC000_013A_u32.cast_signed()));
    assert!(!screen.contains("half"), "echoed");
    vault.assert_nothing_recovered();
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}
