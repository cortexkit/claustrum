#![forbid(unsafe_code)]

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        inject_wrap_file_fault, recovery_key_id, seal_wrap_file, status_lines, RecoveryAudit,
        RecoveryChange, RecoveryChangeActor, RecoveryKey, WrapFileFault,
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
