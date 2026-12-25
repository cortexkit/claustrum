//! Kill a writer at each recovery persistence boundary, then exercise the real
//! offline CLI against the crash bytes. The child calls the store's recovery-row
//! writes and the master-key and wrap-file writes directly, one step at a time,
//! so it can stop between commits without a test hook in release code.

#![cfg(unix)]

#[path = "support/isolated_cli.rs"]
mod isolated_cli;
#[path = "support/terminal_cli.rs"]
mod terminal_cli;

use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::{ckdev_binary, dev_command};
use credentials_core::{
    audit::AuditOp,
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        self, RecoveryChange, RecoveryChangeActor, RecoveryKey, RecoveryRowError, WrapRead,
    },
    resolver::{self, KeySlot, KeySource, ResolverConfig},
    secret::Secret,
    store::{read_audit_read_only, EncryptedStore},
    test_support::TestTempDir,
    usable::{open_store_read_only, read_db_key_id_read_only},
    CredentialKind, KeyId, MasterKey, VaultRecord,
};
use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

const CREDENTIAL: &str = "apikey:crash-cut";
const PAYLOAD: &[u8] = b"recovery crash-cut fixture";
const CHILD_CUT: &str = "CK_TEST_RECOVERY_CUT";
const CHILD_ROOT: &str = "CK_TEST_RECOVERY_CUT_ROOT";
const READY: &str = "recovery cut ready";
const WORDS_PREFIX: &str = "recovery cut words: ";
const ID_PREFIX: &str = "recovery key id ";
const NO_KEY: &str = "no recovery key kept: run ck auth recovery-key create";

fn words_a() -> RecoveryKey {
    RecoveryKey::new([0x41; 32])
}

fn words_b() -> RecoveryKey {
    RecoveryKey::new([0x42; 32])
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ChangeCut {
    Pending,
    Display,
    Wrap,
    Confirmed,
}

#[derive(Clone, Copy)]
enum RotationCut {
    Wrap,
    Commit,
    Promoted,
}

#[derive(Clone, Copy)]
enum Cut {
    Change(RecoveryChange, ChangeCut),
    Rotate(RotationCut),
    Discard { pending_deleted: bool },
}

impl Cut {
    fn starts_with_a(self) -> bool {
        !matches!(
            self,
            Self::Change(RecoveryChange::Created | RecoveryChange::Imported, _)
        )
    }
}

struct Vault {
    root: PathBuf,
    config: ResolverConfig,
}

impl Vault {
    fn new(root: &Path) -> Self {
        Self {
            root: root.into(),
            config: ResolverConfig {
                data_dir: root.join("data"),
                source: KeySource::OperatorPath {
                    path: root.join("master.key"),
                },
            },
        }
    }

    fn db(&self) -> PathBuf {
        self.config.data_dir.join("store.db")
    }

    fn descriptor(&self) -> StorageDescriptor {
        StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.db().to_str().unwrap().into(),
            },
        }
    }

    fn seed(&self, cut: Cut) -> KeyId {
        let master = resolver::bootstrap(&self.config).unwrap();
        let id = master.key_id();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&self.descriptor()).unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        let record =
            VaultRecord::new_static(CredentialKind::ApiKey, "operator", PAYLOAD.to_vec(), None);
        store.create(CREDENTIAL, &record).unwrap();
        if cut.starts_with_a() {
            store
                .stage_recovery_key(RecoveryChange::Created, &words_a())
                .unwrap();
            store
                .publish_recovery_wrap(&self.config.data_dir, &words_a())
                .unwrap();
            store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
        }
        id
    }

    fn db_id(&self) -> KeyId {
        read_db_key_id_read_only(&self.read_only()).unwrap()
    }

    fn read_only(&self) -> rusqlite::Connection {
        open_store_read_only(&self.db()).unwrap()
    }

    fn master(&self) -> MasterKey {
        resolver::resolve_for_db_read_only(&self.config, self.db_id()).unwrap()
    }

    fn slot(&self, slot: KeySlot) -> Option<KeyId> {
        self.config
            .source
            .backend()
            .load_slot(&self.config.data_dir, slot)
            .unwrap()
            .map(|master| master.key_id())
    }

    fn open_without_healing(&self) -> EncryptedStore {
        EncryptedStore::open_for_recovery(open_sqlite(&self.descriptor()).unwrap(), self.master())
            .unwrap()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = dev_command(ckdev_binary(env!("CARGO_BIN_EXE_ck-auth")));
        isolated_cli::isolate(&mut command);
        isolated_cli::assert_isolated(&command);
        isolated_cli::isolate_in(&mut command, &self.root.join("home"));
        let KeySource::OperatorPath { path } = &self.config.source else {
            unreachable!()
        };
        command
            .args(args)
            .arg("--data-dir")
            .arg(&self.config.data_dir)
            .arg("--key-path")
            .arg(path);
        command
    }

    fn wrap_opens(&self, id: KeyId, words: &RecoveryKey) -> bool {
        match recovery::read_wrap_file(&self.config.data_dir, id).unwrap() {
            WrapRead::Present(wrap) => wrap.open(words).is_ok_and(|master| master.key_id() == id),
            _ => false,
        }
    }

    fn assert_changes(&self, expected: &[(&str, &RecoveryKey)], expected_discard: bool) {
        let (discards, others): (Vec<_>, Vec<_>) = read_audit_read_only(&self.db(), None)
            .unwrap()
            .into_iter()
            .partition(|row| row.op == AuditOp::RecoveryKeyChangeDiscarded.as_str());
        assert_eq!(discards.len(), usize::from(expected_discard));
        for discard in discards {
            assert_eq!(discard.actor, "offline-cli");
            assert!(discard.payload_hash.is_none());
        }
        let changes: Vec<_> = others
            .into_iter()
            .filter(|row| row.op.starts_with("recovery_key_"))
            .map(|row| (row.op, row.payload_hash.unwrap()))
            .collect();
        let expected: Vec<_> = expected
            .iter()
            .map(|(op, key)| (op.to_string(), recovery::recovery_key_id(key)))
            .collect();
        assert_eq!(changes, expected);
    }
}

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

fn park_at_cut() -> ! {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "\n{READY}").unwrap();
    stdout.flush().unwrap();
    // The parent holds the only writer to this pipe and kills us while we wait.
    // If the parent dies first, EOF releases the parked child instead.
    let _ = io::stdin().read_exact(&mut [0]);
    panic!("cut driver lost its parent without SIGKILL");
}

#[test]
#[ignore = "subprocess entry point for the crash-cut tests"]
fn crash_cut_child() {
    let name = std::env::var(CHILD_CUT).expect("missing cut name");
    let root = PathBuf::from(std::env::var_os(CHILD_ROOT).expect("missing cut root"));
    let vault = Vault::new(&root);
    let mut store = vault.open_without_healing();
    let data = &vault.config.data_dir;
    let b = words_b();

    match named_cut(&name) {
        Cut::Change(op, at) => {
            store.stage_recovery_key(op, &b).unwrap();
            if at == ChangeCut::Pending {
                park_at_cut();
            }

            // Capture the operator's display in the parent's private pipe. Import
            // prints no words, so its staging and display cuts leave identical bytes.
            if op != RecoveryChange::Imported {
                let words = recovery::encode_words(&b);
                let id = recovery::recovery_key_id(&b);
                let mut stdout = io::stdout().lock();
                writeln!(stdout, "\n{WORDS_PREFIX}{}", words.expose()).unwrap();
                writeln!(stdout, "{ID_PREFIX}{id}").unwrap();
                stdout.flush().unwrap();
            }
            if at == ChangeCut::Display {
                park_at_cut();
            }

            store.publish_recovery_wrap(data, &b).unwrap();
            if at == ChangeCut::Wrap {
                park_at_cut();
            }
            store
                .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
                .unwrap();
            park_at_cut();
        }
        Cut::Rotate(at) => {
            let new_master = MasterKey::generate().unwrap();
            let kept = recovery::read_recovery_key(&vault.read_only(), &vault.master())
                .unwrap()
                .unwrap();
            resolver::stage_next(&vault.config, &new_master).unwrap();
            recovery::write_wrap_file(data, &kept, &new_master).unwrap();
            if matches!(at, RotationCut::Wrap) {
                park_at_cut();
            }
            store.rotate_master_key_with_report(new_master).unwrap();
            if matches!(at, RotationCut::Commit) {
                park_at_cut();
            }
            resolver::promote_next(&vault.config).unwrap();
            park_at_cut();
        }
        Cut::Discard { pending_deleted } => {
            store
                .stage_recovery_key(RecoveryChange::Replaced, &b)
                .unwrap();
            store.publish_recovery_wrap(data, &b).unwrap();
            let conn = rusqlite::Connection::open(vault.db()).unwrap();
            assert_eq!(
                conn.execute(
                    "UPDATE vault_secrets SET envelope = X'00' WHERE name = 'recovery_key_pending'",
                    [],
                )
                .unwrap(),
                1
            );
            drop(conn);
            let master = vault.master();
            assert!(matches!(
                recovery::read_pending_recovery_key(&vault.read_only(), &master),
                Err(RecoveryRowError::Unreadable)
            ));
            assert!(vault.wrap_opens(master.key_id(), &b));

            if pending_deleted {
                store.repair_pending_recovery_change(data).unwrap();
            } else {
                // Stop within repair, after publishing from the confirmed row but
                // before the transaction that deletes the pending row.
                let kept = recovery::read_recovery_key(&vault.read_only(), &master)
                    .unwrap()
                    .unwrap();
                store.publish_recovery_wrap(data, &kept).unwrap();
            }
            park_at_cut();
        }
    }
}

#[derive(Default)]
struct Displayed {
    words: Option<Secret<String>>,
    id: Option<String>,
}

fn kill_at_cut(vault: &Vault, name: &str) -> Displayed {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_cut_child", "--ignored", "--nocapture"])
        .env(CHILD_CUT, name)
        .env(CHILD_ROOT, &vault.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start cut driver");
    let stdout = child.stdout.take().unwrap();
    let (ready, signal) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut displayed = Displayed::default();
        for line in BufReader::new(stdout).lines() {
            let line = Secret::new(line.unwrap());
            if line.expose() == READY {
                ready.send(displayed).unwrap();
                return;
            }
            if let Some(words) = line.expose().strip_prefix(WORDS_PREFIX) {
                assert!(displayed.words.replace(Secret::new(words.into())).is_none());
            }
            if let Some(id) = line.expose().strip_prefix(ID_PREFIX) {
                assert!(displayed.id.replace(id.into()).is_none());
            }
        }
    });
    let displayed = signal.recv_timeout(Duration::from_secs(30));
    // Even on a timeout or an early child exit, kill and reap before reporting.
    let kill = child.kill();
    let exit = child.wait().expect("reap cut driver");
    reader.join().unwrap();
    let displayed = displayed.expect("cut driver did not signal the cut");
    kill.expect("SIGKILL cut driver");
    assert_eq!(exit.signal(), Some(libc::SIGKILL));
    displayed
}

fn change_audit_name(op: RecoveryChange) -> &'static str {
    match op {
        RecoveryChange::Created => "recovery_key_created",
        RecoveryChange::Replaced => "recovery_key_replaced",
        RecoveryChange::Imported => "recovery_key_imported",
    }
}

fn assert_confirmed(vault: &Vault, expected: Option<&RecoveryKey>) {
    let master = vault.master();
    let confirmed = recovery::read_recovery_key(&vault.read_only(), &master).unwrap();
    match (expected, confirmed) {
        (Some(expected), Some(confirmed)) => {
            assert!(
                confirmed.expose() == expected.expose(),
                "wrong confirmed words"
            );
            assert!(
                vault.wrap_opens(master.key_id(), &confirmed),
                "confirmed row and wrap disagree"
            );
        }
        (None, None) => assert!(matches!(
            recovery::read_wrap_file(&vault.config.data_dir, master.key_id()).unwrap(),
            WrapRead::Absent
        )),
        _ => panic!("unexpected presence or absence of the confirmed recovery row"),
    }
}

fn assert_refusal(exit: Option<i32>, output: &str, expected_exit: i32, code: &str) {
    assert_eq!(exit, Some(expected_exit), "expected {code}");
    assert!(output
        .lines()
        .any(|line| line == format!("refused: {code}")));
}

fn recover_with_words(vault: &Vault, words: &RecoveryKey) -> (Option<i32>, Secret<String>) {
    let words = recovery::encode_words(words);
    let answer = Secret::new(format!("{}\n", words.expose()));
    let (exit, screen) = terminal_cli::run(
        vault.command(&["recover"]),
        &[(
            "Recovery words (hidden): ",
            answer.expose().as_bytes(),
            true,
        )],
    );
    let screen = Secret::new(screen);
    assert!(
        !screen.expose().contains(words.expose()),
        "recover echoed the words"
    );
    (exit.code(), screen)
}

fn assert_contents(vault: &Vault) {
    let store = vault.open_without_healing();
    assert!(store.get(CREDENTIAL).unwrap().payload.expose() == PAYLOAD);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

fn assert_rotation_cut(vault: &Vault, at: RotationCut, old: KeyId, words: &RecoveryKey) {
    let (current, next) = (vault.slot(KeySlot::Current), vault.slot(KeySlot::Next));
    let new = match at {
        RotationCut::Wrap | RotationCut::Commit => {
            assert_eq!(current, Some(old));
            next.expect("rotation stages a new key before publishing its wrap")
        }
        RotationCut::Promoted => {
            assert_eq!(next, None);
            current.expect("promotion sets Current")
        }
    };
    assert_ne!(old, new);
    assert_eq!(
        vault.db_id(),
        if matches!(at, RotationCut::Wrap) {
            old
        } else {
            new
        }
    );
    assert!(
        vault.wrap_opens(old, words),
        "old master key still has its own wrap"
    );
    assert!(
        vault.wrap_opens(new, words),
        "new master key wrap was already published"
    );
    assert_confirmed(vault, Some(words));
}

fn assert_change_cut(
    vault: &Vault,
    op: RecoveryChange,
    at: ChangeCut,
    displayed: Displayed,
    old: Option<&RecoveryKey>,
    new: &RecoveryKey,
) {
    if op != RecoveryChange::Imported && at >= ChangeCut::Display {
        let expected = recovery::encode_words(new);
        let printed = displayed
            .words
            .expect("create did not display words before the cut");
        assert!(
            printed.expose() == expected.expose(),
            "wrong words displayed"
        );
        assert_eq!(displayed.id, Some(recovery::recovery_key_id(new)));
    } else {
        assert!(displayed.words.is_none(), "unexpected words before the cut");
        assert!(displayed.id.is_none());
    }

    let conn = vault.read_only();
    let master = vault.master();
    let pending = recovery::read_pending_recovery_key(&conn, &master).unwrap();
    if at == ChangeCut::Confirmed {
        assert!(pending.is_none(), "confirmation did not clear pending");
    } else {
        let pending = pending.expect("pending row missing at an interrupted change");
        assert_eq!(pending.change, op);
        assert!(pending.key.expose() == new.expose());
        // Staging --replace leaves the previous confirmed row alongside the pending row.
        let confirmed = recovery::read_recovery_key(&conn, &master).unwrap();
        assert!(confirmed.as_ref().map(RecoveryKey::expose) == old.map(RecoveryKey::expose));
    }
    if at < ChangeCut::Wrap {
        assert!(
            !vault.wrap_opens(master.key_id(), new),
            "new words published before step 4"
        );
    }
}

fn exercise_cut(name: &str, cut: Cut) {
    let root = TestTempDir::new(format!("recovery-cut-{name}-{}", std::process::id()));
    let root = root.canonicalize().unwrap();
    let original = Vault::new(&root.join("original"));
    let copy = Vault::new(&root.join("copy"));
    fs::create_dir(&original.root).unwrap();
    fs::create_dir(&copy.root).unwrap();
    let initial_master = original.seed(cut);
    let displayed = kill_at_cut(&original, name);

    // Include SQLite's write-ahead log: SIGKILL leaves committed pages there.
    // Copy before even reading the original's database, let alone healing it.
    copy_tree(&original.config.data_dir, &copy.config.data_dir);
    assert_eq!(copy.slot(KeySlot::Current), None);
    assert_eq!(copy.slot(KeySlot::Next), None);
    let db_id = copy.db_id();

    let a = words_a();
    let b = words_b();
    let previous = cut.starts_with_a().then_some(&a);
    let mut before: Vec<_> = previous
        .map(|key| ("recovery_key_created", key))
        .into_iter()
        .collect();
    let mut completed_change = None;
    let mut pending_after_heal = false;
    let kept = match cut {
        Cut::Change(op, at) => {
            assert_eq!(db_id, initial_master);
            assert_change_cut(&original, op, at, displayed, previous, &b);
            if at >= ChangeCut::Wrap {
                completed_change = Some((change_audit_name(op), &b));
                if at == ChangeCut::Confirmed {
                    before.extend(completed_change);
                }
                Some(&b)
            } else {
                previous
            }
        }
        Cut::Rotate(at) => {
            assert_rotation_cut(&original, at, initial_master, &a);
            Some(&a)
        }
        Cut::Discard { pending_deleted } => {
            assert_eq!(db_id, initial_master);
            pending_after_heal = !pending_deleted;
            if pending_deleted {
                assert!(!recovery::has_pending_recovery_key(&original.read_only()).unwrap());
            } else {
                assert!(matches!(
                    recovery::read_pending_recovery_key(&original.read_only(), &original.master()),
                    Err(RecoveryRowError::Unreadable)
                ));
            }
            let (exit, output) = recover_with_words(&copy, &b);
            assert_refusal(exit, output.expose(), 13, "recovery_input_invalid");
            Some(&a)
        }
    };
    let discarded = matches!(
        cut,
        Cut::Discard {
            pending_deleted: true
        }
    );
    original.assert_changes(&before, discarded);
    let mut after = before;
    if let Some(change) = completed_change {
        if !matches!(cut, Cut::Change(_, ChangeCut::Confirmed)) {
            after.push(change);
        }
    }

    // The copy has fresh destination slots, so an "already recovered" result
    // cannot satisfy this check.
    if let Some(kept) = kept {
        let (exit, output) = recover_with_words(&copy, kept);
        assert_eq!(exit, Some(0), "recover the pre-reopen copy");
        let receipt = format!("recovered {}", db_id.to_hex());
        assert!(output.expose().lines().any(|line| line == receipt));
        assert_eq!(copy.slot(KeySlot::Current), Some(db_id));
        assert!(!recovery::has_pending_recovery_key(&copy.read_only()).unwrap());
        assert_confirmed(&copy, Some(kept));
        // An import after wrap publish must be recorded as imported on the copy
        // too, not as a first create just because its confirmed row was absent.
        copy.assert_changes(&after, discarded);
        assert_contents(&copy);
    } else {
        let output = copy.command(&["recover"]).output().unwrap();
        assert_refusal(
            output.status.code(),
            std::str::from_utf8(&output.stderr).unwrap(),
            16,
            "recovery_wrap_missing",
        );
        assert_eq!(copy.slot(KeySlot::Current), None);
    }

    // Export opens and heals offline before preflight. With no TTY it cannot
    // release a key, append an export event, or start a new change of its own.
    let export = original.root.join("unused-export");
    let reopened = original
        .command(&["recovery-key", "export", "--to", export.to_str().unwrap()])
        .output()
        .unwrap();
    let (exit, code) = if pending_after_heal {
        (26, "recovery_change_unfinished")
    } else if kept.is_some() {
        (10, "needs_terminal")
    } else {
        (12, "no_recovery_key")
    };
    assert_refusal(
        reopened.status.code(),
        std::str::from_utf8(&reopened.stderr).unwrap(),
        exit,
        code,
    );
    assert_eq!(original.db_id(), db_id);
    assert_eq!(
        recovery::has_pending_recovery_key(&original.read_only()).unwrap(),
        pending_after_heal
    );
    assert_confirmed(&original, kept);
    if matches!(cut, Cut::Discard { .. }) {
        assert!(
            !original.wrap_opens(db_id, &b),
            "the repaired original still accepts B"
        );
    }
    original.assert_changes(&after, discarded);
    assert_contents(&original);

    let status = original.command(&["status"]).output().unwrap();
    assert!(status.status.success());
    let status = std::str::from_utf8(&status.stdout).unwrap();
    let ids: Vec<_> = status
        .lines()
        .filter(|line| line.starts_with(ID_PREFIX) || *line == NO_KEY)
        .collect();
    let expected = kept.map_or_else(
        || NO_KEY.to_owned(),
        |key| format!("{ID_PREFIX}{}", recovery::recovery_key_id(key)),
    );
    assert_eq!(ids, [expected]);
}

macro_rules! crash_cuts {
    ($($name:ident => $cut:expr),+ $(,)?) => {
        $(#[test]
        fn $name() {
            exercise_cut(stringify!($name), $cut);
        })+

        fn named_cut(name: &str) -> Cut {
            match name {
                $(stringify!($name) => $cut,)+
                _ => panic!("unknown cut {name}"),
            }
        }
    };
}

use ChangeCut::{Confirmed, Display, Pending, Wrap};
use RecoveryChange::{Created, Imported, Replaced};

crash_cuts! {
    create_after_pending => Cut::Change(Created, Pending),
    create_after_display => Cut::Change(Created, Display),
    create_after_wrap => Cut::Change(Created, Wrap),
    create_after_confirm => Cut::Change(Created, Confirmed),
    replace_after_pending => Cut::Change(Replaced, Pending),
    replace_after_display => Cut::Change(Replaced, Display),
    replace_after_wrap => Cut::Change(Replaced, Wrap),
    replace_after_confirm => Cut::Change(Replaced, Confirmed),
    import_after_pending => Cut::Change(Imported, Pending),
    import_after_display_step_without_output => Cut::Change(Imported, Display),
    import_after_wrap => Cut::Change(Imported, Wrap),
    import_after_confirm => Cut::Change(Imported, Confirmed),
    rotation_after_new_wrap => Cut::Rotate(RotationCut::Wrap),
    rotation_after_rewrap_commit => Cut::Rotate(RotationCut::Commit),
    rotation_after_promotion => Cut::Rotate(RotationCut::Promoted),
    discard_after_wrap_rewrite => Cut::Discard { pending_deleted: false },
    discard_after_pending_delete => Cut::Discard { pending_deleted: true },
}
