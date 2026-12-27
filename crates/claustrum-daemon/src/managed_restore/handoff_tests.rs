use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use cortexkit_restore::{
    answer::AnswerResult,
    call::Call,
    folder::{Computer, FolderEntry, Handoff, DOCUMENT_NAME},
    run::Phase,
};
use credentials_core::{contract::MODULE_ID, test_support::TestTempDir};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::VerifiedHandoff;
use crate::managed_restore::{
    call::ManagedCall,
    plan::{
        AdmittedPlan, BackupSelection, RECOVERY_ENTRY, SIGNED_ENVELOPES_ENTRY,
        SIGNED_PAYLOADS_ENTRY, STORE_ENTRY,
    },
    refusal::Refusal,
    step::VerifiedStep,
    test_support::{
        running_reply, TestDestination, BACKUP_DEVICE, COMMIT_HASH, DOCUMENT_SHA256, MACHINE,
        MANIFEST_ID, RUN,
    },
};

const BACKUP_RUN: &str = "a1234567890123456789012345678901b";
const LOST_MACHINE: &str = "synthetic-lost-machine";
const STORE_ROOT: &str = "prepared-db";
const STORE_FILE: &str = "opaque.backup";
const RECOVERY_ROOT: &str = "elsewhere/prepared-keys";
const RECOVERY_FILE: &str = "nested/synthetic-wrap";
const REQUIRED: &[&str] = &[STORE_ENTRY, RECOVERY_ENTRY];
const FULL: &[&str] = &[
    STORE_ENTRY,
    RECOVERY_ENTRY,
    SIGNED_PAYLOADS_ENTRY,
    SIGNED_ENVELOPES_ENTRY,
];
const UNREADABLE: &str = "folder_unreadable";

struct Fixture {
    prepared: TestTempDir,
    live: TestDestination,
    document: Handoff,
}

impl Fixture {
    fn new(historical: bool) -> Self {
        let prepared = TestTempDir::new("managed-restore-handoff");
        let live = TestDestination::new("handoff-live");
        let mut entries = vec![
            write_entry(
                &prepared,
                RECOVERY_ENTRY,
                RECOVERY_ROOT,
                "recovery",
                "folder",
                &[
                    (RECOVERY_FILE, b"synthetic recovery bytes"),
                    ("other-synthetic-wrap", b"unused synthetic recovery bytes"),
                ],
            ),
            write_entry(
                &prepared,
                STORE_ENTRY,
                STORE_ROOT,
                "store.db",
                "file",
                &[(STORE_FILE, b"synthetic store bytes")],
            ),
        ];
        if historical {
            entries.extend([
                write_entry(
                    &prepared,
                    SIGNED_ENVELOPES_ENTRY,
                    "old-envelopes",
                    "signed-envelopes",
                    "folder",
                    &[("synthetic-envelope", b"old envelope bytes")],
                ),
                write_entry(
                    &prepared,
                    SIGNED_PAYLOADS_ENTRY,
                    "old-payloads",
                    "signed-payloads",
                    "folder",
                    &[("synthetic-payload", b"old payload bytes")],
                ),
            ]);
        }
        let document = Handoff::new(MODULE_ID, entries)
            .with_run(BACKUP_RUN)
            .with_restore_run(RUN)
            .with_computer(Computer {
                machine_id: Some(LOST_MACHINE.into()),
                ..Computer::default()
            });
        document.write(&prepared).unwrap();
        Self {
            prepared,
            live,
            document,
        }
    }

    fn rewrite(&mut self, change: impl FnOnce(&mut Handoff)) {
        change(&mut self.document);
        self.document.write(&self.prepared).unwrap();
    }

    fn write_invalid_document(&self, change: impl FnOnce(&mut Value)) {
        let mut value = serde_json::to_value(&self.document).unwrap();
        change(&mut value);
        fs::write(
            self.prepared.join(DOCUMENT_NAME),
            serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
    }

    fn verify(&self, planned: &[&str]) -> Result<VerifiedHandoff, Refusal> {
        let digest = document_digest(&self.prepared);
        verify(&self.prepared, &self.live, &digest, planned)
    }

    fn assert_refused(&self, planned: &[&str], code: &str) {
        let prepared = snapshot(&self.prepared);
        let live = live_snapshot(&self.live);
        let writes = self.live.destination().store().subscribe_writes();
        let Err(refusal) = self.verify(planned) else {
            panic!("expected a refusal");
        };
        assert_refusal(refusal, code, &document_digest(&self.prepared));
        assert_eq!(snapshot(&self.prepared), prepared);
        assert!(live_snapshot(&self.live) == live);
        assert!(!writes.has_changed().unwrap());
    }
}

fn write_entry(
    prepared: &Path,
    id: &str,
    path: &str,
    target: &str,
    kind: &str,
    files: &[(&str, &[u8])],
) -> FolderEntry {
    for (name, bytes) in files {
        let file = prepared.join(path).join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
    }
    let mut entry = FolderEntry::new(id, path);
    entry.to = Some(target.into());
    entry.to_is = Some(kind.into());
    entry.digest = Some(entry_digest(files));
    entry
}

fn entry_digest(files: &[(&str, &[u8])]) -> String {
    let files: BTreeMap<_, _> = files.iter().copied().collect();
    let lines: String = files
        .into_iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    format!("{:x}", Sha256::digest(lines))
}

fn document_digest(folder: &Path) -> String {
    format!(
        "{:x}",
        Sha256::digest(fs::read(folder.join(DOCUMENT_NAME)).unwrap())
    )
}

fn verify(
    folder: &Path,
    live: &TestDestination,
    document_sha256: &str,
    planned: &[&str],
) -> Result<VerifiedHandoff, Refusal> {
    let destination = live.destination();
    let parsed = Call::parse([folder.to_str().unwrap(), "--check", "--run", RUN]).unwrap();
    let call = ManagedCall::try_from(&parsed).unwrap();
    let mut reply = running_reply(Phase::Check, folder, &destination);
    let plan = reply.plan.as_mut().unwrap();
    plan.modules[0].entries = planned.iter().copied().map(str::to_owned).collect();
    reply.plan_sha256 = Some(plan.canonical_digest().unwrap());
    reply.step.as_mut().unwrap().document_sha256 = Some(document_sha256.into());
    let reply = serde_json::to_vec(&reply).unwrap();
    let step = VerifiedStep::read(&call, &destination, Some(&reply)).expect("the step must verify");
    let backup = BackupSelection::new(BACKUP_DEVICE, MANIFEST_ID, COMMIT_HASH);
    let plan = AdmittedPlan::admit(&step, &backup).expect("the plan must admit");
    VerifiedHandoff::open(&plan)
}

fn assert_refusal(refusal: Refusal, code: &str, document_sha256: &str) {
    let debug = format!("{refusal:?}");
    let answer = refusal.into_answer();
    assert_eq!(answer.result, AnswerResult::Refused);
    let mut bytes = Vec::new();
    assert_eq!(answer.write_to(&mut bytes).unwrap(), 1);
    let output = std::str::from_utf8(&bytes).unwrap();
    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(wire["code"], code);
    assert!(wire.get("todo").is_none());
    for sentinel in [
        "synthetic",
        STORE_ENTRY,
        RECOVERY_ENTRY,
        STORE_FILE,
        RECOVERY_ROOT,
        RUN,
        document_sha256,
        "DigestMismatch",
        "DuplicateEntryPath",
    ] {
        assert!(!debug.contains(sentinel));
        assert!(!output.contains(sentinel));
    }
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    snapshot_with(root, |path| fs::read(path).unwrap())
}

#[derive(PartialEq, Eq)]
enum LiveFile {
    Bytes(Vec<u8>),
    #[cfg(windows)]
    Locked(u64, std::time::SystemTime),
}

fn live_snapshot(live: &TestDestination) -> BTreeMap<PathBuf, Option<LiveFile>> {
    snapshot_with(live.root(), |path| match fs::read(path) {
        Ok(bytes) => LiveFile::Bytes(bytes),
        // Windows locks the writer lease and parts of SQLite's shared index.
        // Compare their metadata under lock. The database, WAL and prepared
        // backup must still compare byte for byte.
        #[cfg(windows)]
        Err(e)
            if e.raw_os_error() == Some(33)
                && (path == live.root().join("store.db-shm")
                    || path.extension().is_some_and(|ext| ext == "lease")) =>
        {
            let metadata = fs::metadata(path).unwrap();
            LiveFile::Locked(metadata.len(), metadata.modified().unwrap())
        }
        Err(e) => panic!("cannot snapshot {:?}: {e}", path.file_name()),
    })
}

#[test]
fn live_snapshot_detects_a_committed_write_while_the_lease_is_held() {
    let live = TestDestination::new("handoff-control");
    let before = live_snapshot(&live);
    let db = rusqlite::Connection::open(live.root().join("store.db")).unwrap();
    db.execute_batch("CREATE TABLE synthetic_write (n INTEGER)")
        .unwrap();
    let after = live_snapshot(&live);
    assert!(["store.db", "store.db-wal"].iter().any(|name| {
        let path = Path::new(name);
        matches!(after.get(path), Some(Some(LiveFile::Bytes(_))))
            && before.get(path) != after.get(path)
    }));
}

fn snapshot_with<T>(root: &Path, read: impl Fn(&Path) -> T) -> BTreeMap<PathBuf, Option<T>> {
    let mut paths = BTreeMap::new();
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        for item in fs::read_dir(dir).unwrap() {
            let item = item.unwrap();
            let path = item.path();
            let kind = item.file_type().unwrap();
            let bytes = kind.is_file().then(|| read(&path));
            paths.insert(path.strip_prefix(root).unwrap().to_owned(), bytes);
            if kind.is_dir() {
                pending.push(path);
            }
        }
    }
    paths
}

#[test]
fn authenticates_two_and_four_entry_handoffs_in_a_different_order_than_planned() {
    for (historical, planned) in [(false, REQUIRED), (true, FULL)] {
        let fixture = Fixture::new(historical);
        let before = snapshot(&fixture.prepared);
        let handoff = fixture.verify(planned).unwrap();
        let (store, file) = handoff.store();
        assert_eq!(*store, fixture.document.entries[1]);
        assert_eq!(file, fixture.prepared.join(STORE_ROOT).join(STORE_FILE));
        let (recovery, root) = handoff.recovery();
        assert_eq!(*recovery, fixture.document.entries[0]);
        assert_eq!(root, fixture.prepared.join(RECOVERY_ROOT));
        assert_eq!(snapshot(&fixture.prepared), before);
    }
}

#[test]
fn distinguishes_the_wrong_module_from_the_wrong_document_digest() {
    let mut fixture = Fixture::new(false);
    let digest = document_digest(&fixture.prepared);
    assert_ne!(digest, DOCUMENT_SHA256);
    let Err(refusal) = verify(&fixture.prepared, &fixture.live, DOCUMENT_SHA256, REQUIRED) else {
        panic!("the step must not authorize a different document");
    };
    assert_refusal(refusal, "plan_changed", &digest);

    fixture.rewrite(|doc| doc.module = "synthetic-other-module".into());
    fixture.assert_refused(REQUIRED, "other_module");
}

#[test]
fn either_historical_tree_can_be_present_alone_but_still_needs_its_digest() {
    for remove in [SIGNED_ENVELOPES_ENTRY, SIGNED_PAYLOADS_ENTRY] {
        let mut fixture = Fixture::new(true);
        fixture.rewrite(|doc| doc.entries.retain(|entry| entry.id != remove));
        let planned: Vec<_> = FULL.iter().copied().filter(|id| *id != remove).collect();
        fixture.verify(&planned).unwrap();
        fixture.rewrite(|doc| doc.entries[2].digest = None);
        fixture.assert_refused(&planned, UNREADABLE);
    }
}

#[test]
fn extra_links_to_the_document_or_a_wrap_are_refused_even_when_no_bytes_changed() {
    for name in [
        PathBuf::from(DOCUMENT_NAME),
        Path::new(RECOVERY_ROOT).join(RECOVERY_FILE),
    ] {
        let fixture = Fixture::new(false);
        fixture.verify(REQUIRED).unwrap();
        let other = fixture.prepared.join("extra-link");
        fs::hard_link(fixture.prepared.join(name), &other).unwrap();
        fixture.assert_refused(REQUIRED, UNREADABLE);
        fs::remove_file(other).unwrap();
        fixture.verify(REQUIRED).unwrap();
    }
}

#[test]
fn checks_restore_run_and_source_machine_and_same_computer_claim() {
    for change in [
        (|doc: &mut Handoff| doc.restore_run = None) as fn(&mut Handoff),
        |doc| doc.restore_run = Some(BACKUP_RUN.into()),
        |doc| doc.computer = None,
        |doc| doc.computer.as_mut().unwrap().machine_id = Some(MACHINE.into()),
        |doc| doc.this_computer = true,
    ] {
        let mut fixture = Fixture::new(false);
        fixture.rewrite(change);
        fixture.assert_refused(REQUIRED, UNREADABLE);
    }
}

#[test]
fn refuses_missing_digests_and_corrupt_required_or_historical_bytes() {
    let mut fixture = Fixture::new(false);
    fixture.rewrite(|doc| doc.entries[0].digest = None);
    fixture.assert_refused(REQUIRED, UNREADABLE);

    for path in [
        "prepared-db/opaque.backup",
        "elsewhere/prepared-keys/nested/synthetic-wrap",
        "old-payloads/synthetic-payload",
        "old-envelopes/synthetic-envelope",
    ] {
        let fixture = Fixture::new(true);
        fs::write(fixture.prepared.join(path), b"corrupt synthetic bytes").unwrap();
        fixture.assert_refused(FULL, UNREADABLE);
    }
}

#[test]
fn refuses_missing_extra_unknown_and_duplicate_entries_with_the_current_digest() {
    Fixture::new(false).assert_refused(FULL, UNREADABLE);
    Fixture::new(true).assert_refused(REQUIRED, UNREADABLE);

    let mut fixture = Fixture::new(false);
    fixture.rewrite(|doc| doc.entries[0].id = "claustrum/synthetic-unplanned".into());
    fixture.assert_refused(REQUIRED, UNREADABLE);

    let fixture = Fixture::new(false);
    fixture.write_invalid_document(|doc| doc["entries"][0]["id"] = STORE_ENTRY.into());
    fixture.assert_refused(REQUIRED, UNREADABLE);
}

#[test]
fn refuses_wrong_targets_and_types_even_for_historical_entries() {
    for (index, field) in [(0, "to"), (1, "to_is"), (2, "to"), (3, "to_is")] {
        let mut fixture = Fixture::new(true);
        fixture.rewrite(|doc| {
            let entry = &mut doc.entries[index];
            if field == "to" {
                entry.to = Some("wrong-destination".into());
            } else {
                entry.to_is = Some(
                    if entry.to_is.as_deref() == Some("file") {
                        "folder"
                    } else {
                        "file"
                    }
                    .into(),
                );
            }
        });
        fixture.assert_refused(FULL, UNREADABLE);
    }
}

#[test]
fn refuses_empty_multi_file_and_nested_store_entries_even_with_matching_digests() {
    for files in [
        &[][..],
        &[
            (STORE_FILE, b"synthetic store bytes".as_slice()),
            ("companion", b"extra file"),
        ],
        &[("subfolder/backup", b"nested file".as_slice())],
    ] {
        let mut fixture = Fixture::new(false);
        let root = fixture.prepared.join(STORE_ROOT);
        fs::remove_dir_all(&root).unwrap();
        fs::create_dir(&root).unwrap();
        let entry = write_entry(
            &fixture.prepared,
            STORE_ENTRY,
            STORE_ROOT,
            "store.db",
            "file",
            files,
        );
        fixture.rewrite(|doc| doc.entries[1] = entry);
        fixture.assert_refused(REQUIRED, UNREADABLE);
    }
}

#[test]
fn refuses_declared_path_collisions_traversal_and_device_or_stream_paths() {
    for path in [
        "PREPARED-DB",
        "prepared-db/nested",
        "../recovery",
        "AUX.txt",
        "folder:stream",
    ] {
        let fixture = Fixture::new(false);
        fixture.write_invalid_document(|doc| doc["entries"][0]["path"] = path.into());
        fixture.assert_refused(REQUIRED, UNREADABLE);
    }
}

#[cfg(unix)]
#[test]
fn refuses_symlinks_at_entry_roots_and_inside_historical_trees() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new(false);
    let recovery = fixture.prepared.join(RECOVERY_ROOT);
    let moved = fixture.prepared.join("moved-recovery");
    fs::rename(&recovery, &moved).unwrap();
    symlink(moved, recovery).unwrap();
    fixture.assert_refused(REQUIRED, UNREADABLE);

    let fixture = Fixture::new(true);
    symlink(
        fixture.prepared.join(STORE_ROOT).join(STORE_FILE),
        fixture.prepared.join("old-payloads/private-link"),
    )
    .unwrap();
    fixture.assert_refused(FULL, UNREADABLE);
}

#[cfg(target_os = "linux")]
#[test]
fn refuses_special_files_and_descendant_names_that_can_alias_or_escape_on_windows() {
    let fixture = Fixture::new(true);
    let special = fixture.prepared.join("old-envelopes/synthetic-pipe");
    rustix::fs::mkfifoat(rustix::fs::CWD, special, rustix::fs::Mode::RUSR).unwrap();
    fixture.assert_refused(FULL, UNREADABLE);

    for names in [
        &["AUX.txt"][..],
        &["file:stream"],
        &[r"folder\file"],
        &["Synthetic-wrap", "synthetic-wrap"],
    ] {
        let mut fixture = Fixture::new(false);
        let root = fixture.prepared.join(RECOVERY_ROOT);
        fs::remove_dir_all(root).unwrap();
        let files: Vec<_> = names
            .iter()
            .map(|name| (*name, b"fixture bytes".as_slice()))
            .collect();
        let entry = write_entry(
            &fixture.prepared,
            RECOVERY_ENTRY,
            RECOVERY_ROOT,
            "recovery",
            "folder",
            &files,
        );
        fixture.rewrite(|doc| doc.entries[0] = entry);
        fixture.assert_refused(REQUIRED, UNREADABLE);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn refuses_distinct_declared_paths_with_case_colliding_parent_components() {
    let mut fixture = Fixture::new(false);
    let first = fixture.prepared.join("elsewhere/store-input");
    fs::rename(fixture.prepared.join(STORE_ROOT), first).unwrap();
    let second = fixture.prepared.join("Elsewhere");
    fs::create_dir(&second).unwrap();
    fs::rename(
        fixture.prepared.join(RECOVERY_ROOT),
        second.join("recovery-input"),
    )
    .unwrap();
    fixture.rewrite(|doc| {
        doc.entries[0].path = "Elsewhere/recovery-input".into();
        doc.entries[1].path = "elsewhere/store-input".into();
    });
    fixture.assert_refused(REQUIRED, UNREADABLE);
}

#[test]
fn refuses_a_hard_link_to_the_live_database_even_with_an_authenticated_digest() {
    let mut fixture = Fixture::new(false);
    let db = fixture.live.root().join("store.db");
    let bytes = fs::read(&db).unwrap();
    let file = fixture.prepared.join(STORE_ROOT).join(STORE_FILE);
    fs::remove_file(&file).unwrap();
    fs::hard_link(&db, &file).unwrap();
    fixture.rewrite(|doc| doc.entries[1].digest = Some(entry_digest(&[(STORE_FILE, &bytes)])));
    fixture.assert_refused(REQUIRED, UNREADABLE);
}

#[test]
fn refuses_a_prepared_root_inside_the_live_vault() {
    let fixture = Fixture::new(false);
    let folder = fixture.live.root().join("synthetic-prepared");
    for (relative, bytes) in snapshot(&fixture.prepared) {
        let path = folder.join(relative);
        if let Some(bytes) = bytes {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        } else {
            fs::create_dir_all(path).unwrap();
        }
    }
    let live = live_snapshot(&fixture.live);
    let writes = fixture.live.destination().store().subscribe_writes();
    let digest = document_digest(&folder);
    let Err(refusal) = verify(&folder, &fixture.live, &digest, REQUIRED) else {
        panic!("expected a refusal for the installed vault");
    };
    assert_refusal(refusal, UNREADABLE, &digest);
    assert!(live_snapshot(&fixture.live) == live);
    assert!(!writes.has_changed().unwrap());
}
