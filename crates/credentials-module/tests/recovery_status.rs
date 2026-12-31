#![forbid(unsafe_code)]

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        inject_wrap_file_fault, lock_entry::LockEntry, lock_file::write_lock_file,
        lock_row::LockSetActor, read_status, recovery_key_id, seal_wrap_file, status_lines,
        RecoveryAudit, RecoveryChange, RecoveryChangeActor, RecoveryKey, WrapFileFault,
    },
    store::EncryptedStore,
    test_support::TestTempDir,
    MasterKey,
};
use std::{fs, path::PathBuf};

const NO_RECOVERY: &str = "no recovery key kept: run ck auth recovery-key create";
const UNFINISHED: &str = "recovery key change unfinished: it completes or is discarded when the vault next opens; if this persists, stop the vault module and run ck auth recovery-key create --replace --discard-pending";
const MISSING: &str = "recovery wrap missing for the current master key";
const UNREADABLE: &str =
    "recovery wrap unreadable for the current master key: check permissions on recovery/";
const ACCOUNT: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

struct Vault {
    store: EncryptedStore,
    dir: TestTempDir,
    wrap: PathBuf,
}

impl Vault {
    fn new(label: &str) -> Self {
        let dir = TestTempDir::new(format!("recovery-status-{label}-{}", std::process::id()));
        let master = MasterKey::from_bytes([0x19; 32]);
        let wrap = dir
            .join("recovery")
            .join(format!("master-key.{}.wrapped", master.key_id().to_hex()));
        let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_str().unwrap().into(),
            },
        })
        .unwrap();
        EncryptedStore::migrate_with_key(&sqlite, &master).unwrap();
        let store = EncryptedStore::open(sqlite, master).unwrap();
        Self { dir, store, wrap }
    }

    fn confirm(&self, change: RecoveryChange, key: &RecoveryKey) -> String {
        self.store.stage_recovery_key(change, key).unwrap();
        self.store.publish_recovery_wrap(&self.dir, key).unwrap();
        self.store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        format!("recovery key id {}", recovery_key_id(key))
    }

    fn accept_lock(&self, key: &RecoveryKey) {
        let entry = LockEntry::build(ACCOUNT, key, None, None).unwrap();
        self.store
            .accept_recovery_lock(
                &self.dir,
                &entry.validate(ACCOUNT).unwrap(),
                LockSetActor::Engram,
            )
            .unwrap();
    }

    fn lock_path(&self) -> PathBuf {
        self.wrap.with_extension("locked")
    }
}

#[test]
fn status_uses_the_latest_change_audit_id_without_custody_or_heal() {
    // The writer holds the lease and the master key exists only in memory.
    let vault = Vault::new("latest-audit");
    assert_eq!(status_lines(&vault.dir).unwrap(), [NO_RECOVERY]);

    let mut latest = String::new();
    for (change, marker) in [
        (RecoveryChange::Created, 0x31),
        (RecoveryChange::Replaced, 0x32),
        (RecoveryChange::Imported, 0x33),
    ] {
        latest = vault.confirm(change, &RecoveryKey::new([marker; 32]));
        // This newer audit row has a different payload (the master key id).
        vault
            .store
            .append_recovery_audit(RecoveryAudit::Used)
            .unwrap();
        assert_eq!(status_lines(&vault.dir).unwrap(), [latest.as_str()]);
    }

    let conn = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    let pending = RecoveryKey::new([0x34; 32]);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Replaced, &pending)
        .unwrap();
    vault
        .store
        .publish_recovery_wrap(&vault.dir, &pending)
        .unwrap();
    // A pending row with a matching wrap would be confirmed the next time the
    // vault opens the store (the startup repair), but status never opens
    // either: it reports only the pending flag and the last committed id.
    let seq: i64 = conn
        .query_row("SELECT MAX(seq) FROM audit_log", [], |row| row.get(0))
        .unwrap();
    assert_eq!(
        status_lines(&vault.dir).unwrap(),
        [latest.as_str(), UNFINISHED]
    );
    assert!(vault.store.has_pending_recovery_key().unwrap());
    assert_eq!(
        conn.query_row("SELECT MAX(seq) FROM audit_log", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        seq
    );
}

#[test]
fn status_distinguishes_inconclusive_wrap_reads_from_absence_and_bad_headers() {
    let vault = Vault::new("wrap-read");
    let key = RecoveryKey::new([0x41; 32]);
    let id = vault.confirm(RecoveryChange::Created, &key);
    {
        let _fault = inject_wrap_file_fault(&vault.dir, WrapFileFault::Read);
        assert_eq!(status_lines(&vault.dir).unwrap(), [id.as_str(), UNREADABLE]);
    }
    let mut bytes = fs::read(&vault.wrap).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&vault.wrap, bytes).unwrap();
    assert_eq!(status_lines(&vault.dir).unwrap(), [id.as_str()]);

    let wrong_master = MasterKey::from_bytes([0x42; 32]);
    let wrong_header = seal_wrap_file(&key, &wrong_master).unwrap();
    fs::write(&vault.wrap, wrong_header).unwrap();
    assert_eq!(status_lines(&vault.dir).unwrap(), [id.as_str(), MISSING]);

    fs::remove_file(&vault.wrap).unwrap();
    assert_eq!(status_lines(&vault.dir).unwrap(), [id.as_str(), MISSING]);
}

#[test]
fn status_lists_only_authenticated_backup_coverage_with_the_master_key() {
    let vault = Vault::new("live-coverage");
    let status = || {
        vault
            .store
            .live_recovery_status(&vault.dir, (None, false))
            .unwrap()
    };
    let own = RecoveryKey::new([0x51; 32]);
    let lock = RecoveryKey::new([0x52; 32]);
    let own_id = recovery_key_id(&own);
    let lock_id = recovery_key_id(&lock);
    assert!(status().coverage.recovery_opens_with.is_empty());
    let own_line = vault.confirm(RecoveryChange::Created, &own);
    assert_eq!(status().lines(), [own_line]);
    assert_eq!(status().coverage.recovery_opens_with, [own_id.as_str()]);
    vault.accept_lock(&own);
    assert_eq!(status().coverage.recovery_opens_with, [own_id.as_str()]);
    vault.accept_lock(&lock);
    assert_eq!(
        status().coverage.recovery_opens_with,
        [own_id.as_str(), lock_id.as_str()]
    );

    let mut row = vault.store.read_recovery_lock().unwrap().unwrap();
    row.peer_contradicts_accepted = true;
    vault.store.write_recovery_lock(&row).unwrap();
    assert_eq!(status().coverage.recovery_opens_with, [own_id.as_str()]);
    row.peer_contradicts_accepted = false;
    vault.store.write_recovery_lock(&row).unwrap();

    let mut bad_wrap = fs::read(&vault.wrap).unwrap();
    *bad_wrap.last_mut().unwrap() ^= 1;
    fs::write(&vault.wrap, bad_wrap).unwrap();
    assert_eq!(status().coverage.recovery_opens_with, [lock_id.as_str()]);
    let mut bad_lock = fs::read(vault.lock_path()).unwrap();
    *bad_lock.last_mut().unwrap() ^= 1;
    fs::write(vault.lock_path(), &bad_lock).unwrap();
    assert!(status().coverage.recovery_opens_with.is_empty());
    assert_eq!(fs::read(vault.lock_path()).unwrap(), bad_lock);
    assert_eq!(
        read_status(&vault.dir)
            .unwrap()
            .coverage
            .recovery_opens_with,
        [own_id.as_str(), lock_id.as_str()]
    );
}

#[test]
fn status_without_the_master_key_uses_headers_but_not_the_pending_wrap_or_row() {
    use credentials_core::recovery::lock_row::{LockVerdict, LockVerdictReason};

    let vault = Vault::new("structural-coverage");
    let own = RecoveryKey::new([0x61; 32]);
    let other = RecoveryKey::new([0x62; 32]);
    let kept_id = recovery_key_id(&own);
    let other_id = recovery_key_id(&other);
    vault.confirm(RecoveryChange::Created, &own);
    vault
        .store
        .stage_recovery_key(RecoveryChange::Replaced, &other)
        .unwrap();
    vault
        .store
        .publish_recovery_wrap(&vault.dir, &other)
        .unwrap();
    let status = || read_status(&vault.dir).unwrap();
    assert!(status().coverage.recovery_opens_with.is_empty());
    assert_eq!(status().wrap.unwrap().as_str(), "ok");

    vault.accept_lock(&own);
    assert_eq!(status().coverage.recovery_opens_with, [kept_id.as_str()]);
    vault.accept_lock(&other);
    let mut row = vault.store.read_recovery_lock().unwrap().unwrap();
    let waiting = LockEntry::build(ACCOUNT, &own, None, None).unwrap();
    row.verdict = Some(LockVerdict {
        entry_sha256: waiting.validate(ACCOUNT).unwrap().link().body_sha256,
        reason: LockVerdictReason::EntryWaits,
    });
    row.waiting = Some(waiting);
    vault.store.write_recovery_lock(&row).unwrap();
    let coverage = status().coverage;
    assert_eq!(coverage.recovery_opens_with, [other_id.as_str()]);
    assert!(coverage.recovery_lock.is_none());
    assert!(coverage.recovery_lock_waiting.is_none());

    let conn = rusqlite::Connection::open(vault.dir.join("store.db")).unwrap();
    conn.execute(
        "UPDATE recovery_lock SET sealed_digest = zeroblob(length(sealed_digest))",
        [],
    )
    .unwrap();
    let coverage = status().coverage;
    assert_eq!(coverage.recovery_opens_with, [other_id.as_str()]);
    assert!(coverage.recovery_lock.is_none());
    assert!(coverage.recovery_lock_waiting.is_none());
    let live = vault
        .store
        .live_recovery_status(&vault.dir, (None, false))
        .unwrap()
        .coverage;
    assert!(live.recovery_opens_with.is_empty());
    assert!(live.recovery_lock.is_none());
    assert!(live.recovery_lock_waiting.is_none());

    let wrong_master = MasterKey::from_bytes([0x63; 32]);
    let entry = LockEntry::build(ACCOUNT, &other, None, None)
        .unwrap()
        .validate(ACCOUNT)
        .unwrap();
    write_lock_file(&vault.dir, &entry, &wrong_master).unwrap();
    let wrong_path = vault.wrap.with_file_name(format!(
        "master-key.{}.locked",
        wrong_master.key_id().to_hex()
    ));
    fs::rename(wrong_path, vault.lock_path()).unwrap();
    assert!(status().coverage.recovery_opens_with.is_empty());
}
