use super::*;
use crate::audit::AuditEntry;
use crate::recovery::lock_acceptance::LockSyncState;
use crate::recovery::lock_entry::{LockEntry, LockPublicHalves};
use crate::recovery::lock_file::LockFile;
use crate::recovery::lock_row::{LockVerdict, LockVerdictReason};
use crate::recovery::{
    recovery_key_id, write_wrap_file, RecoveryChange, RecoveryChangeActor, RecoveryKey,
};
use crate::test_support::{open_ready_sqlite, TestTempDir};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const ACCOUNT: &str = "01K00000000000000000000080";
const OTHER_ACCOUNT: &str = "01K00000000000000000000081";

struct Fixture {
    root: TestTempDir,
    key: MasterKey,
}

impl Fixture {
    fn new() -> Self {
        Self {
            root: TestTempDir::new("recovery-lock-store"),
            key: MasterKey::from_bytes([41; 32]),
        }
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    fn open(&self) -> EncryptedStore {
        let sqlite = open_ready_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: self.root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        EncryptedStore::open(sqlite, MasterKey::from_bytes(*self.key.as_bytes())).unwrap()
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join(format!(
            "recovery/master-key.{}.locked",
            self.key.key_id().to_hex()
        ))
    }

    fn lock_temp(&self) -> PathBuf {
        self.root.join(format!(
            "recovery/.master-key.{}.locked.tmp",
            self.key.key_id().to_hex()
        ))
    }

    fn own_files(&self) -> [(PathBuf, Vec<u8>); 2] {
        write_wrap_file(self.path(), &RecoveryKey::new([42; 32]), &self.key).unwrap();
        let dir = self.root.join("recovery");
        let id = self.key.key_id().to_hex();
        let wrap = dir.join(format!("master-key.{id}.wrapped"));
        let temp = dir.join(format!(".master-key.{id}.wrapped.tmp"));
        let bytes = fs::read(&wrap).unwrap();
        fs::write(&temp, &bytes).unwrap();
        [(wrap, bytes.clone()), (temp, bytes)]
    }

    fn assert_opens(&self, store: &EncryptedStore, key: &RecoveryKey) -> LockFile {
        let LockRead::Present(file) = read_lock_file(self.path(), self.key.key_id()).unwrap()
        else {
            panic!("expected a published lock file");
        };
        assert_eq!(file.open(key).unwrap().as_bytes(), self.key.as_bytes());
        let row = store.read_recovery_lock().unwrap().unwrap();
        let accepted = row.accepted.unwrap();
        assert_eq!(accepted.recovery_key_id, recovery_key_id(key));
        assert_eq!(accepted.file_sha256, file.sha256());
        file
    }
}

fn entry(key: u8) -> (RecoveryKey, VerifiedLockEntry) {
    let key = RecoveryKey::new([key; 32]);
    let entry = LockEntry::build(ACCOUNT, &key, None, None)
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    (key, entry)
}

fn wait_for_entry(store: &EncryptedStore, entry: &VerifiedLockEntry) -> RecoveryLockRow {
    let mut row = store
        .read_recovery_lock()
        .unwrap()
        .unwrap_or_else(|| RecoveryLockRow::new(ACCOUNT));
    row.waiting = Some(entry.entry().clone());
    row.verdict = Some(LockVerdict {
        entry_sha256: entry.link().body_sha256,
        reason: LockVerdictReason::EntryWaits,
    });
    store.write_recovery_lock(&row).unwrap();
    row
}

fn lock_audits(store: &EncryptedStore) -> Vec<AuditEntry> {
    store
        .read_audit(None)
        .unwrap()
        .into_iter()
        .filter(|entry| entry.op == "recovery_lock_set")
        .collect()
}

fn sync_input<'a>(
    entries: &'a [LockEntry],
    copy: Option<&'a str>,
    can_add: bool,
) -> LockSyncInput<'a> {
    LockSyncInput {
        account_id: ACCOUNT,
        entries,
        copy_recovery_key_id: copy,
        can_add,
    }
}

#[test]
fn lock_sync_accepts_before_reporting_copy_mismatch_and_repairs_without_a_new_audit() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (own, _) = entry(111);
    let (recovery, remote) = entry(112);
    write_wrap_file(fixture.path(), &own, &fixture.key).unwrap();
    let history = std::slice::from_ref(remote.entry());
    let peers = LockPeerSnapshot {
        paired_computers: Some(0),
        complete: true,
        peers: &[],
    };
    let own_id = recovery_key_id(&own);
    let expected_ids = vec![own_id.clone(), recovery_key_id(&recovery)];
    let sync = |history, copy| {
        store
            .sync_recovery_lock(
                fixture.path(),
                sync_input(history, copy, false),
                Some(&own),
                &peers,
            )
            .unwrap()
    };
    let first = sync(history, Some(&own_id));
    assert_eq!(first.state, LockSyncState::Waiting);
    assert_eq!(first.opens_with, expected_ids);
    assert!(first.add.is_none());
    let covered = sync(history, None);
    assert_eq!(covered.state, LockSyncState::Covered);
    let path = fixture.lock_path();
    let original = fs::read(&path).unwrap();
    let row = store.read_recovery_lock().unwrap().unwrap();
    assert_eq!(sync(history, None), covered);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(store.read_recovery_lock().unwrap().as_ref(), Some(&row));

    let empty = sync(&[], None);
    assert_eq!(empty.state, LockSyncState::Waiting);
    assert_eq!(empty.opens_with, expected_ids);
    assert_eq!(
        store.read_recovery_lock().unwrap().unwrap().accepted,
        row.accepted
    );
    let mut damaged = original;
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&path, &damaged).unwrap();
    let files = open_recovery_files(
        fixture.path(),
        fixture.key.key_id(),
        Some(&own),
        false,
        Some(&row),
    );
    assert_eq!(files.opens_with().as_slice(), std::slice::from_ref(&own_id));
    assert_eq!(sync(history, None), covered);
    fixture.assert_opens(&store, &recovery);
    fs::remove_file(&path).unwrap();
    assert_eq!(sync(history, None), covered);
    fixture.assert_opens(&store, &recovery);
    assert_eq!(lock_audits(&store).len(), 1);
}

#[test]
fn open_files_exclude_the_own_wrap_during_an_unfinished_change() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (own, _) = entry(111);
    let (other, lock) = entry(112);
    write_wrap_file(fixture.path(), &own, &fixture.key).unwrap();
    store
        .accept_recovery_lock(fixture.path(), &lock, LockSetActor::Engram)
        .unwrap();
    let row = store.read_recovery_lock().unwrap().unwrap();

    let opens_with = |pending| {
        open_recovery_files(
            fixture.path(),
            fixture.key.key_id(),
            Some(&own),
            pending,
            Some(&row),
        )
        .opens_with()
    };
    assert_eq!(
        opens_with(false),
        [recovery_key_id(&own), recovery_key_id(&other)]
    );
    assert_eq!(opens_with(true), [recovery_key_id(&other)]);
}

#[test]
fn lock_sync_repairs_an_accepted_lock_without_any_new_history() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (key, entry) = entry(112);
    store
        .accept_recovery_lock(fixture.path(), &entry, LockSetActor::Engram)
        .unwrap();
    let path = fixture.lock_path();
    for remove in [false, true] {
        if remove {
            fs::remove_file(&path).unwrap();
        } else {
            let mut damaged = fs::read(&path).unwrap();
            *damaged.last_mut().unwrap() ^= 1;
            fs::write(&path, damaged).unwrap();
        }
        let reply = store
            .sync_recovery_lock(
                fixture.path(),
                sync_input(&[], None, false),
                None,
                &LockPeerSnapshot::default(),
            )
            .unwrap();
        assert_eq!(reply.opens_with, [recovery_key_id(&key)]);
        fixture.assert_opens(&store, &key);
    }
    assert_eq!(lock_audits(&store).len(), 1);
}

#[test]
fn lock_sync_keeps_contradicted_files_but_does_not_count_them() {
    use crate::recovery::lock_acceptance::LockPeer;

    let fixture = Fixture::new();
    let store = fixture.open();
    let (key, entry) = entry(113);
    let id = recovery_key_id(&key);
    store
        .accept_recovery_lock(fixture.path(), &entry, LockSetActor::Engram)
        .unwrap();
    let bytes = fs::read(fixture.lock_path()).unwrap();
    let other_digest = LockPublicHalves::derive(&RecoveryKey::new([114; 32]))
        .unwrap()
        .halves_sha256();
    let peers = [LockPeer {
        recovery_key_id: Some(&id),
        halves_sha256: Some(&other_digest),
    }];
    let ready = LockPeerSnapshot {
        paired_computers: Some(1),
        complete: true,
        peers: &peers,
    };
    let history = std::slice::from_ref(entry.entry());
    let wrong = store
        .sync_recovery_lock(
            fixture.path(),
            sync_input(history, None, false),
            None,
            &ready,
        )
        .unwrap();
    assert_eq!(wrong.state, LockSyncState::WrongEntry);
    assert!(wrong.opens_with.is_empty());
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), bytes);
    assert_eq!(
        store
            .read_recovery_lock()
            .unwrap()
            .unwrap()
            .accepted
            .unwrap()
            .entry,
        *entry.entry()
    );
    drop(store);

    let store = fixture.open();
    let partial = LockPeerSnapshot::default();
    assert_eq!(
        store
            .sync_recovery_lock(fixture.path(), sync_input(&[], None, false), None, &partial)
            .unwrap(),
        wrong
    );
    write_wrap_file(fixture.path(), &key, &fixture.key).unwrap();
    let result = store
        .sync_recovery_lock(
            fixture.path(),
            sync_input(history, None, false),
            Some(&key),
            &ready,
        )
        .unwrap();
    assert_eq!(result.state, LockSyncState::Covered);
    assert_eq!(result.opens_with, [id]);
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), bytes);
    assert_eq!(lock_audits(&store).len(), 1);
}

#[test]
fn lock_sync_saves_the_rotation_signature_until_both_offer_gates_fit() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (a_key, a) = entry(115);
    let b_key = RecoveryKey::new([116; 32]);
    let c_key = RecoveryKey::new([117; 32]);
    let history = std::slice::from_ref(a.entry());
    let a_id = recovery_key_id(&a_key);
    let b_id = recovery_key_id(&b_key);
    let c_id = recovery_key_id(&c_key);
    let peers = LockPeerSnapshot {
        paired_computers: Some(0),
        complete: true,
        peers: &[],
    };
    let keep = |change, key| {
        store.stage_recovery_key(change, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::Vault)
            .unwrap();
    };
    let sync = |own, history, copy, can_add| {
        store
            .sync_recovery_lock(
                fixture.path(),
                sync_input(history, copy, can_add),
                Some(own),
                &peers,
            )
            .unwrap()
    };
    let prepared = || store.read_recovery_lock().unwrap().unwrap().prepared;

    keep(RecoveryChange::Created, &a_key);
    assert_eq!(
        sync(&a_key, history, Some(&a_id), false).state,
        LockSyncState::Covered
    );
    keep(RecoveryChange::Replaced, &b_key);
    let signed = prepared().unwrap();
    assert!(signed.validate(ACCOUNT).unwrap().verify_previous(&a));
    for (copy, can_add) in [
        (Some(b_id.as_str()), false),
        (Some(a_id.as_str()), true),
        (None, true),
    ] {
        assert!(sync(&b_key, history, copy, can_add).add.is_none());
        assert_eq!(prepared().as_ref(), Some(&signed));
    }
    let (_, noise) = entry(118);
    let unrelated = [a.entry().clone(), noise.entry().clone()];
    assert!(sync(&b_key, &unrelated, Some(&b_id), false).add.is_none());
    assert_eq!(prepared().as_ref(), Some(&signed));
    assert_eq!(
        sync(&b_key, &unrelated, Some(&b_id), true).add.as_ref(),
        Some(&signed)
    );

    keep(RecoveryChange::Imported, &a_key);
    assert!(prepared().is_none());
    assert!(sync(&a_key, history, Some(&a_id), true).add.is_none());
    keep(RecoveryChange::Replaced, &b_key);
    assert!(sync(&b_key, history, Some(&b_id), false).add.is_none());
    keep(RecoveryChange::Replaced, &c_key);
    assert!(sync(&c_key, history, Some(&c_id), false).add.is_none());
    let offer = sync(&c_key, history, Some(&c_id), true).add.unwrap();
    assert_ne!(offer, signed);
    let replacement = offer.validate(ACCOUNT).unwrap();
    assert_eq!(replacement.recovery_key_id(), c_id);
    assert_eq!(replacement.link().previous_sha256, None);
    assert_eq!(prepared().as_ref(), Some(&offer));
    let published = [a.entry().clone(), offer];
    let result = sync(&c_key, &published, Some(&c_id), true);
    assert_eq!(result.state, LockSyncState::Covered);
    assert!(result.add.is_none());
    assert!(prepared().is_none());
    assert_eq!(lock_audits(&store).len(), 2);
}

fn assert_unchanged_files(files: [(PathBuf, Vec<u8>); 2]) {
    for (path, expected) in files {
        assert_eq!(fs::read(path).unwrap(), expected);
    }
}

#[test]
fn acceptance_clears_the_question_and_audits_once() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (key, accepted) = entry(1);
    let (_, prepared) = entry(2);
    let mut row = wait_for_entry(&store, &accepted);
    row.prepared = Some(prepared.entry().clone());
    store.write_recovery_lock(&row).unwrap();

    store
        .accept_recovery_lock(
            fixture.path(),
            &accepted,
            LockSetActor::Person("operator_app:alfonso-desktop"),
        )
        .unwrap();
    fixture.assert_opens(&store, &key);
    let mut row = store.read_recovery_lock().unwrap().unwrap();
    assert!(row.waiting.is_none());
    assert!(row.verdict.is_none());
    assert!(row.prepared.is_none());
    let audit = lock_audits(&store);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].actor, "operator_app:alfonso-desktop");
    assert_eq!(
        audit[0].payload_hash.as_deref(),
        Some(accepted.recovery_key_id())
    );

    row.prepared = Some(prepared.entry().clone());
    store.write_recovery_lock(&row).unwrap();
    let before = fs::read(fixture.lock_path()).unwrap();
    let writes = store.subscribe_writes();
    store
        .accept_recovery_lock(fixture.path(), &accepted, LockSetActor::Engram)
        .unwrap();
    assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), before);
    assert_eq!(lock_audits(&store), audit);
    assert!(!writes.has_changed().unwrap());
}

#[test]
fn acceptance_refuses_an_entry_for_another_account_without_changes() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (_, accepted) = entry(1);
    store
        .accept_recovery_lock(fixture.path(), &accepted, LockSetActor::Engram)
        .unwrap();
    let foreign = LockEntry::build(OTHER_ACCOUNT, &RecoveryKey::new([2; 32]), None, None)
        .unwrap()
        .validate(OTHER_ACCOUNT)
        .unwrap();
    let row = store.read_recovery_lock().unwrap().unwrap();
    let file = fs::read(fixture.lock_path()).unwrap();
    let audit = store.read_audit(None).unwrap();

    assert!(matches!(
        store.accept_recovery_lock(fixture.path(), &foreign, LockSetActor::Engram),
        Err(RecoveryLockError::InvalidState)
    ));
    assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), file);
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn sync_decision_cannot_change_the_accepted_lock() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (_, accepted) = entry(1);
    store
        .accept_recovery_lock(fixture.path(), &accepted, LockSetActor::Engram)
        .unwrap();
    let row = store.read_recovery_lock().unwrap().unwrap();
    let file = fs::read(fixture.lock_path()).unwrap();
    let audit = store.read_audit(None).unwrap();
    let mut changed = row.clone();
    changed.accepted.as_mut().unwrap().file_sha256[0] ^= 1;

    assert!(matches!(
        store.write_recovery_lock(&changed),
        Err(RecoveryLockError::InvalidState)
    ));
    assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), file);
    assert_eq!(store.read_audit(None).unwrap(), audit);
}

#[test]
fn self_signed_replacement_does_not_authenticate_the_row() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (_, accepted) = entry(3);
    let (_, foreign) = entry(4);
    store
        .accept_recovery_lock(fixture.path(), &accepted, LockSetActor::Engram)
        .unwrap();
    let forged = AcceptedLockEntry {
        entry: foreign.entry().clone(),
        recovery_key_id: foreign.recovery_key_id().to_owned(),
        entry_sha256: foreign.link().body_sha256,
        file_sha256: [0; 32],
    };
    assert!(forged.verified(ACCOUNT).is_ok());
    store
        .with_raw_writer_mut(|conn| {
            conn.execute(
                "UPDATE recovery_lock SET accepted_entry = ?1",
                [serde_json::to_string(&forged).unwrap()],
            )
        })
        .unwrap();
    assert!(store.read_recovery_lock().unwrap().is_none());
    store.repair_recovery_lock(fixture.path()).unwrap();
    assert!(!fixture.lock_path().exists());
    assert_eq!(lock_audits(&store).len(), 1);
}

#[test]
fn failure_after_publication_repairs_the_committed_state_before_returning() {
    for replacing in [false, true] {
        let fixture = Fixture::new();
        let store = fixture.open();
        let (old_key, old) = entry(5);
        let (new_key, new) = entry(6);
        if replacing {
            store
                .accept_recovery_lock(fixture.path(), &old, LockSetActor::Engram)
                .unwrap();
        }
        let expected = wait_for_entry(&store, &new);
        let audit = lock_audits(&store);
        let err = store
            .accept_recovery_lock_with(
                fixture.path(),
                &new,
                LockSetActor::Engram,
                |dir, entry, master| {
                    write_lock_file(dir, entry, master)?;
                    let LockRead::Present(file) = read_lock_file(dir, master.key_id())? else {
                        panic!("the new file has to be visible before the error");
                    };
                    assert!(file.open(&new_key).is_ok());
                    Err(io::Error::other("parent sync failed after rename"))
                },
            )
            .unwrap_err();
        assert!(matches!(err, RecoveryLockError::File(_)));
        let mut row = store.read_recovery_lock().unwrap().unwrap();
        if replacing {
            let file = fixture.assert_opens(&store, &old_key);
            assert!(file.open(&new_key).is_err());
            row.accepted.as_mut().unwrap().file_sha256 =
                expected.accepted.as_ref().unwrap().file_sha256;
        } else {
            assert!(!fixture.lock_path().exists());
        }
        assert_eq!(row, expected);
        assert_eq!(lock_audits(&store), audit);
    }
}

#[test]
fn failed_sqlite_commit_leaves_the_question_and_repairs_the_previous_lock() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (old_key, old) = entry(7);
    let (new_key, new) = entry(8);
    store
        .accept_recovery_lock(fixture.path(), &old, LockSetActor::Engram)
        .unwrap();
    let expected = wait_for_entry(&store, &new);
    let audit = lock_audits(&store);
    let armed = Arc::new(AtomicBool::new(false));
    let observed_audit = Arc::new(AtomicBool::new(false));
    store
        .with_raw_writer_mut(|conn| {
            let observed_audit = Arc::clone(&observed_audit);
            conn.update_hook(Some(move |_, _db: &str, table: &str, _| {
                if table == "audit_log" {
                    observed_audit.store(true, Ordering::SeqCst);
                }
            }))?;
            let armed = Arc::clone(&armed);
            conn.commit_hook(Some(move || armed.swap(false, Ordering::SeqCst)))
        })
        .unwrap();
    let err = store
        .accept_recovery_lock_with(
            fixture.path(),
            &new,
            LockSetActor::Person("route-admin"),
            |dir, entry, master| {
                let digest = write_lock_file(dir, entry, master)?;
                armed.store(true, Ordering::SeqCst);
                Ok(digest)
            },
        )
        .unwrap_err();
    assert!(matches!(err, RecoveryLockError::Store(_)), "{err:?}");
    assert!(!armed.load(Ordering::SeqCst));
    assert!(observed_audit.load(Ordering::SeqCst));
    assert!(fixture
        .assert_opens(&store, &old_key)
        .open(&new_key)
        .is_err());
    let row = store.read_recovery_lock().unwrap().unwrap();
    assert_eq!(row.waiting, expected.waiting);
    assert_eq!(row.verdict, expected.verdict);
    assert_eq!(lock_audits(&store), audit);
}

#[test]
fn restart_repairs_uncommitted_publication_but_keeps_a_committed_replacement() {
    let fixture = Fixture::new();
    let (old_key, old) = entry(9);
    let (new_key, new) = entry(10);
    let store = fixture.open();
    let own_files = fixture.own_files();
    drop(store);
    write_lock_file(fixture.path(), &old, &fixture.key).unwrap();
    fs::copy(fixture.lock_path(), fixture.lock_temp()).unwrap();
    let store = fixture.open();
    store.repair_recovery_lock(fixture.path()).unwrap();
    assert!(!fixture.lock_path().exists());
    assert!(!fixture.lock_temp().exists());
    assert!(store.read_recovery_lock().unwrap().is_none());
    assert!(lock_audits(&store).is_empty());

    store
        .accept_recovery_lock(fixture.path(), &old, LockSetActor::Engram)
        .unwrap();
    drop(store);
    write_lock_file(fixture.path(), &new, &fixture.key).unwrap();
    fs::copy(fixture.lock_path(), fixture.lock_temp()).unwrap();
    let store = fixture.open();
    store.repair_recovery_lock(fixture.path()).unwrap();
    fixture.assert_opens(&store, &old_key);
    assert!(!fixture.lock_temp().exists());
    assert_eq!(lock_audits(&store).len(), 1);

    store
        .accept_recovery_lock(fixture.path(), &new, LockSetActor::Engram)
        .unwrap();
    let before = fs::read(fixture.lock_path()).unwrap();
    drop(store);
    let store = fixture.open();
    store.repair_recovery_lock(fixture.path()).unwrap();
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), before);
    fixture.assert_opens(&store, &new_key);
    let audit = lock_audits(&store);
    assert_eq!(audit.len(), 2);
    assert!(audit.iter().all(|entry| entry.actor == "reserved:engram"));
    assert_unchanged_files(own_files);
}

#[test]
fn repair_reseals_a_missing_lock_and_a_flipped_ciphertext_byte() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (key, entry) = entry(11);
    store
        .accept_recovery_lock(fixture.path(), &entry, LockSetActor::Engram)
        .unwrap();
    fs::remove_file(fixture.lock_path()).unwrap();
    store.repair_recovery_lock(fixture.path()).unwrap();
    fixture.assert_opens(&store, &key);
    let mut damaged = fs::read(fixture.lock_path()).unwrap();
    let final_ciphertext_byte = damaged.len() - 17;
    damaged[final_ciphertext_byte] ^= 1;
    fs::write(fixture.lock_path(), &damaged).unwrap();
    let LockRead::Present(file) = read_lock_file(fixture.path(), fixture.key.key_id()).unwrap()
    else {
        panic!("damage should not change the file's structure");
    };
    assert!(file.open(&key).is_err());
    store.repair_recovery_lock(fixture.path()).unwrap();
    fixture.assert_opens(&store, &key);
    assert_eq!(lock_audits(&store).len(), 1);
}

#[test]
fn status_reports_the_own_wrap_even_before_the_recovery_lock_table_exists() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (own, _) = entry(111);
    store
        .stage_recovery_key(RecoveryChange::Created, &own)
        .unwrap();
    write_wrap_file(fixture.path(), &own, &fixture.key).unwrap();
    store
        .confirm_recovery_key(RecoveryChangeActor::Vault)
        .unwrap();
    store.clear_writer_authorizer().unwrap();
    store
        .with_raw_writer_mut(|conn| conn.execute_batch("DROP TABLE recovery_lock"))
        .unwrap();

    let status = store
        .live_recovery_status(fixture.path(), (None, false))
        .unwrap();
    assert_eq!(status.coverage.recovery_opens_with, [recovery_key_id(&own)]);
    assert!(status.coverage.recovery_lock.is_none());
    assert!(status.coverage.recovery_lock_waiting.is_none());
}

#[test]
fn status_does_not_advise_using_the_fleet_key_when_a_lock_already_opens() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (key, lock) = entry(112);
    let id = recovery_key_id(&key);
    let fleet_id = recovery_key_id(&RecoveryKey::new([113; 32]));
    let status = || {
        store
            .live_recovery_status(fixture.path(), (Some(&fleet_id), false))
            .unwrap()
    };
    assert_eq!(
        status().lines(),
        [crate::recovery::use_fleet_key(&fleet_id)]
    );
    store
        .accept_recovery_lock(fixture.path(), &lock, LockSetActor::Engram)
        .unwrap();
    assert_eq!(
        status().lines(),
        [format!("Recovery key {id} opens this vault's backup.")]
    );
}

#[test]
fn database_failure_never_cleans_up_lock_files() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (_, entry) = entry(12);
    store
        .accept_recovery_lock(fixture.path(), &entry, LockSetActor::Engram)
        .unwrap();
    let bytes = fs::read(fixture.lock_path()).unwrap();
    fs::write(fixture.lock_temp(), &bytes).unwrap();
    store.clear_writer_authorizer().unwrap();
    store
        .with_raw_writer_mut(|conn| conn.execute_batch("DROP TABLE recovery_lock"))
        .unwrap();
    assert!(matches!(
        store.repair_recovery_lock(fixture.path()),
        Err(RecoveryLockError::Sqlite(_))
    ));
    assert!(matches!(
        store.drop_recovery_lock_for_other_account(fixture.path(), OTHER_ACCOUNT),
        Err(RecoveryLockError::Sqlite(_))
    ));
    assert_eq!(fs::read(fixture.lock_path()).unwrap(), bytes);
    assert_eq!(fs::read(fixture.lock_temp()).unwrap(), bytes);
}

#[test]
fn account_drop_retries_partial_cleanup_before_deleting_the_row() {
    let fixture = Fixture::new();
    let store = fixture.open();
    let (_, accepted) = entry(13);
    let (_, waiting) = entry(14);
    let own_files = fixture.own_files();
    store
        .accept_recovery_lock(fixture.path(), &accepted, LockSetActor::Engram)
        .unwrap();
    let mut row = wait_for_entry(&store, &waiting);
    row.prepared = Some(waiting.entry().clone());
    row.peer_contradicts_accepted = true;
    store.write_recovery_lock(&row).unwrap();
    fs::copy(fixture.lock_path(), fixture.lock_temp()).unwrap();
    store
        .drop_recovery_lock_for_other_account(fixture.path(), ACCOUNT)
        .unwrap();
    assert!(fixture.lock_temp().exists());

    // Model a cleanup interrupted after removing the current lock, with another
    // lock path that still cannot be removed as a file.
    fs::remove_file(fixture.lock_path()).unwrap();
    let previous_master = MasterKey::from_bytes([43; 32]);
    let blocked = fixture.root.join(format!(
        "recovery/master-key.{}.locked",
        previous_master.key_id().to_hex()
    ));
    fs::create_dir(&blocked).unwrap();
    assert!(matches!(
        store.drop_recovery_lock_for_other_account(fixture.path(), OTHER_ACCOUNT),
        Err(RecoveryLockError::File(_))
    ));
    assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
    drop(store);

    fs::remove_dir(&blocked).unwrap();
    write_lock_file(fixture.path(), &accepted, &previous_master).unwrap();
    let store = fixture.open();
    store
        .drop_recovery_lock_for_other_account(fixture.path(), OTHER_ACCOUNT)
        .unwrap();
    store.repair_recovery_lock(fixture.path()).unwrap();
    assert!(store.read_recovery_lock().unwrap().is_none());
    assert!(!blocked.exists());
    assert!(!fixture.lock_path().exists());
    assert!(!fixture.lock_temp().exists());
    assert_eq!(lock_audits(&store).len(), 1);
    assert_unchanged_files(own_files);
}

#[test]
fn account_drop_clears_a_waiting_only_or_prepared_only_row() {
    for prepared in [false, true] {
        let fixture = Fixture::new();
        let store = fixture.open();
        let (_, entry) = entry(15);
        let mut row = RecoveryLockRow::new(ACCOUNT);
        *if prepared {
            &mut row.prepared
        } else {
            &mut row.waiting
        } = Some(entry.entry().clone());
        store.write_recovery_lock(&row).unwrap();
        assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
        store
            .drop_recovery_lock_for_other_account(fixture.path(), OTHER_ACCOUNT)
            .unwrap();
        assert!(store.read_recovery_lock().unwrap().is_none());
        assert!(lock_audits(&store).is_empty());
    }
}
