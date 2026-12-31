#![cfg(feature = "test-support")]

use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use credentials_core::{
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    recovery::{
        earlier_key_health_detail, heal_recovery, inject_wrap_file_fault, lock_entry::LockEntry,
        lock_file::write_lock_file, read_own_wrap_file, read_recovery_key, read_status,
        recovery_key_id, seal_wrap_file, write_wrap_file, RecoveryChange, RecoveryChangeActor,
        RecoveryFileKind, RecoveryHealError, RecoveryKey, RecoveryRowError, WrapFileFault,
        WrapRead,
    },
    store::EncryptedStore,
    test_support::TestTempDir,
    usable::open_store_read_only,
    MasterKey, RecordBinding,
};
use rusqlite::{Connection, OptionalExtension};
use std::{fs, path::PathBuf};

const KEPT: &str = "recovery_key";
const PENDING: &str = "recovery_key_pending";

#[test]
fn a_lock_for_the_pending_key_does_not_count_as_the_own_wrap() {
    let vault = Vault::new("lock-not-own");
    let kept = RecoveryKey::new([2; 32]);
    let pending = RecoveryKey::new([3; 32]);
    vault.keep(&kept);
    vault.stage(RecoveryChange::Replaced, &pending);
    fs::remove_file(vault.wrap_path()).unwrap();
    let account = "01K00000000000000000000080";
    let entry = LockEntry::build(account, &pending, None, None)
        .unwrap()
        .validate(account)
        .unwrap();
    write_lock_file(&vault.dir, &entry, &vault.master).unwrap();

    let status = read_status(&vault.dir).unwrap();
    assert!(status.change_pending);
    assert_eq!(status.wrap.unwrap().as_str(), "missing");

    vault.heal().unwrap();
    vault.assert_keeps(&kept);
    vault.assert_wrap_opens(&kept);
    assert!(!read_status(&vault.dir).unwrap().earlier_key_counts);
    assert!(!vault.dir.join("recovery/earlier-key-counts").exists());
}

struct Vault {
    store: EncryptedStore,
    dir: PathBuf,
    master: MasterKey,
    _root: TestTempDir,
}

impl Vault {
    fn new(name: &str) -> Self {
        let root = TestTempDir::new(format!("ck-recovery-heal-{name}-{}", std::process::id()));
        let dir = root.canonicalize().unwrap();
        let sqlite = credentials_core::test_support::open_ready_sqlite(&StorageDescriptor {
            module_id: MODULE_ID.into(),
            storage_namespace: STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        EncryptedStore::migrate(&sqlite).unwrap();
        let master = MasterKey::from_bytes([0x51; 32]);
        let store_key = MasterKey::from_bytes(*master.as_bytes());
        let store = EncryptedStore::open(sqlite, store_key).unwrap();
        Self {
            store,
            dir,
            master,
            _root: root,
        }
    }

    fn heal(&self) -> Result<(), RecoveryHealError> {
        heal_recovery(
            &self.dir,
            &self.store,
            &self.master,
            RecoveryChangeActor::Vault,
        )
    }

    fn wrap_path(&self) -> PathBuf {
        self.dir.join("recovery").join(format!(
            "master-key.{}.wrapped",
            self.master.key_id().to_hex()
        ))
    }

    fn publish(&self, key: &RecoveryKey) {
        write_wrap_file(&self.dir, key, &self.master).unwrap();
    }

    fn stage(&self, change: RecoveryChange, key: &RecoveryKey) {
        self.store.stage_recovery_key(change, key).unwrap();
    }

    fn keep(&self, key: &RecoveryKey) {
        self.stage(RecoveryChange::Created, key);
        self.publish(key);
        self.store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    }

    fn assert_wrap_opens(&self, key: &RecoveryKey) {
        let WrapRead::Present(file) = read_own_wrap_file(&self.dir, self.master.key_id()).unwrap()
        else {
            panic!("expected a structurally valid wrap");
        };
        assert!(file.open(key).unwrap().as_bytes() == self.master.as_bytes());
    }

    fn read_only(&self) -> Connection {
        open_store_read_only(&self.dir.join("store.db")).unwrap()
    }

    fn row(&self, name: &str) -> Option<(String, Vec<u8>)> {
        self.read_only()
            .query_row(
                "SELECT key_id, envelope FROM vault_secrets WHERE name = ?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap()
    }

    fn assert_keeps(&self, key: &RecoveryKey) {
        let kept = read_recovery_key(&self.read_only(), &self.master)
            .unwrap()
            .unwrap();
        assert!(kept.expose() == key.expose());
        assert!(self.row(PENDING).is_none());
    }

    // Alter the stored envelopes directly to reproduce corruption the write API rejects.
    fn sabotage_connection(&self) -> Connection {
        Connection::open(self.dir.join("store.db")).unwrap()
    }

    fn set_envelope(&self, name: &str, envelope: &[u8]) {
        assert_eq!(
            self.sabotage_connection()
                .execute(
                    "UPDATE vault_secrets SET envelope = ?1 WHERE name = ?2",
                    rusqlite::params![envelope, name],
                )
                .unwrap(),
            1
        );
    }
}

#[test]
fn published_pending_wrap_confirms_its_stored_operation_with_the_supplied_actor() {
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    for (change, op, actor, actor_name) in [
        (
            RecoveryChange::Created,
            "recovery_key_created",
            RecoveryChangeActor::Vault,
            "vault",
        ),
        (
            RecoveryChange::Replaced,
            "recovery_key_replaced",
            RecoveryChangeActor::OfflineCli,
            "offline-cli",
        ),
        (
            RecoveryChange::Imported,
            "recovery_key_imported",
            RecoveryChangeActor::Vault,
            "vault",
        ),
    ] {
        let vault = Vault::new(op);
        if change == RecoveryChange::Replaced {
            vault.keep(&a);
        }
        let before = vault.store.read_audit(None).unwrap().len();
        vault.stage(change, &b);
        vault.publish(&b);
        let wrap = fs::read(vault.wrap_path()).unwrap();

        heal_recovery(&vault.dir, &vault.store, &vault.master, actor).unwrap();

        vault.assert_keeps(&b);
        assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
        let audit = vault.store.read_audit(Some(1)).unwrap();
        assert_eq!(vault.store.read_audit(None).unwrap().len(), before + 1);
        assert_eq!(audit[0].op, op);
        assert_eq!(audit[0].actor, actor_name);
        assert!(audit[0].alarm);
        assert_eq!(audit[0].alarm_reason.as_deref(), Some("admin_write"));
        assert_eq!(audit[0].payload_hash, Some(recovery_key_id(&b)));
        assert_eq!(audit[0].credential_id, None);
        assert_eq!(vault.store.verify_audit_chain().unwrap(), None);
    }
}

#[test]
fn unopenable_pending_after_replace_leaves_both_rows_and_new_wrap_untouched() {
    let vault = Vault::new("broken-pending");
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    vault.keep(&a);
    vault.stage(RecoveryChange::Replaced, &b);
    vault.publish(&b);
    vault.set_envelope(PENDING, b"damaged");
    let (kept, pending, wrap) = (
        vault.row(KEPT),
        vault.row(PENDING),
        fs::read(vault.wrap_path()).unwrap(),
    );
    let audit = vault.store.read_audit(None).unwrap();

    let cause = vault.heal().unwrap_err();

    assert_eq!(cause, RecoveryHealError::UnopenablePending);
    assert_eq!(cause.health_detail(), "recovery maintenance failed: a recovery key change is unfinished: stop the vault module and run ck auth recovery-key create --replace --discard-pending");
    assert_eq!(vault.row(KEPT), kept);
    assert_eq!(vault.row(PENDING), pending);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    vault.assert_wrap_opens(&b);
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
}

#[test]
fn authenticated_pending_payload_with_wrong_length_or_op_is_unopenable_for_heal() {
    let vault = Vault::new("pending-payload");
    vault.stage(RecoveryChange::Created, &RecoveryKey::new([0; 32]));
    let mut invalid_op = [0; 33];
    invalid_op[0] = 4;
    for payload in [&[1; 32][..], &[1; 34], &[0; 33], &invalid_op] {
        let binding = RecordBinding {
            credential_id: PENDING,
            record_version: 0,
        };
        let envelope = credentials_core::seal(&vault.master, payload, &binding).unwrap();
        vault.set_envelope(PENDING, &envelope);
        let pending = vault.row(PENDING);

        assert_eq!(vault.heal(), Err(RecoveryHealError::UnopenablePending));
        assert_eq!(vault.row(PENDING), pending);
        assert!(vault.row(KEPT).is_none());
        assert!(!vault.wrap_path().exists());
    }
}

#[test]
fn inconclusive_pending_wrap_read_preserves_both_rows_and_retries_confirmation() {
    let vault = Vault::new("read-error-pending");
    let other = Vault::new("read-error-other");
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    vault.keep(&a);
    vault.stage(RecoveryChange::Replaced, &b);
    vault.publish(&b);
    other.publish(&a);
    let (kept, pending, wrap) = (
        vault.row(KEPT),
        vault.row(PENDING),
        fs::read(vault.wrap_path()).unwrap(),
    );
    let audit = vault.store.read_audit(None).unwrap();

    let fault = inject_wrap_file_fault(&vault.dir, WrapFileFault::Read);
    assert_eq!(vault.heal(), Err(RecoveryHealError::Io));
    other.assert_wrap_opens(&a);
    assert_eq!(vault.row(KEPT), kept);
    assert_eq!(vault.row(PENDING), pending);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
    drop(fault);

    vault.heal().unwrap();

    vault.assert_keeps(&b);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(
        vault.store.read_audit(Some(1)).unwrap()[0].op,
        "recovery_key_replaced"
    );
}

#[test]
fn pending_discard_stays_committed_when_confirmed_row_cannot_open() {
    let vault = Vault::new("broken-confirmed");
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    vault.keep(&a);
    vault.stage(RecoveryChange::Replaced, &b);
    vault.set_envelope(KEPT, b"damaged");
    let kept = vault.row(KEPT);
    let wrap = fs::read(vault.wrap_path()).unwrap();
    let audit = vault.store.read_audit(None).unwrap();

    let cause = vault.heal().unwrap_err();

    assert_eq!(cause, RecoveryHealError::UnopenableConfirmed);
    assert_eq!(cause.health_detail(), "recovery maintenance failed: stop the vault module and run ck auth recovery-key create --replace");
    assert!(vault.row(PENDING).is_none());
    assert_eq!(vault.row(KEPT), kept);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
}

#[test]
fn absent_or_failing_wrap_discards_pending_then_rewrites_from_confirmed() {
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    let unrelated = RecoveryKey::new([3; 32]);
    let other_master = MasterKey::from_bytes([0x52; 32]);
    for (name, replacement) in [
        ("absent", None),
        ("structural", Some(b"malformed".to_vec())),
        (
            "authentication",
            Some(
                seal_wrap_file(&unrelated, &MasterKey::from_bytes([0x51; 32]))
                    .unwrap()
                    .to_vec(),
            ),
        ),
        (
            "identity",
            Some(seal_wrap_file(&b, &other_master).unwrap().to_vec()),
        ),
    ] {
        let vault = Vault::new(name);
        vault.keep(&a);
        vault.stage(RecoveryChange::Replaced, &b);
        let kept = vault.row(KEPT);
        let audit = vault.store.read_audit(None).unwrap();
        if let Some(replacement) = replacement {
            fs::write(vault.wrap_path(), replacement).unwrap();
        } else {
            fs::remove_file(vault.wrap_path()).unwrap();
        }

        vault.heal().unwrap();

        vault.assert_keeps(&a);
        vault.assert_wrap_opens(&a);
        assert_eq!(vault.row(KEPT), kept);
        assert_eq!(vault.store.read_audit(None).unwrap(), audit);
    }
}

/// An older store put back beside today's folder brings an earlier recovery key back. The
/// person learns that until a new key is made.
#[test]
fn an_earlier_recovery_key_that_counts_again_is_named_until_a_new_one_is_made() {
    let vault = Vault::new("earlier-key");
    let old = RecoveryKey::new([1; 32]);
    let new = RecoveryKey::new([2; 32]);
    let noted = || read_status(&vault.dir).unwrap().earlier_key_counts;
    vault.keep(&old);
    let id = recovery_key_id(&old);
    // A repair of a lost or damaged wrap isn't that.
    for damaged in [None, Some(&b"half a wrap"[..])] {
        match damaged {
            None => fs::remove_file(vault.wrap_path()).unwrap(),
            Some(bytes) => fs::write(vault.wrap_path(), bytes).unwrap(),
        }
        vault.heal().unwrap();
        vault.assert_wrap_opens(&old);
        assert!(!noted());
        assert_eq!(earlier_key_health_detail(&vault.dir), None);
    }

    // The store that was put back lists the old key; the folder has the new key's wrap.
    vault.publish(&new);
    vault.heal().unwrap();
    vault.assert_wrap_opens(&old);
    let sentence = format!(
        "The recovery key with the ID {id} counts again, because an earlier state of the vault \
         was put back. If you made a newer one, it no longer opens this vault: make a new one \
         with ck auth recovery-key create --replace."
    );
    // It stays over the next starts.
    for _ in 0..2 {
        assert!(noted());
        assert_eq!(
            read_status(&vault.dir).unwrap().lines(),
            [format!("recovery key id {id}"), sentence.clone()]
        );
        assert_eq!(
            earlier_key_health_detail(&vault.dir),
            Some(sentence.clone())
        );
        vault.heal().unwrap();
    }

    let next = RecoveryKey::new([3; 32]);
    vault.stage(RecoveryChange::Replaced, &next);
    vault
        .store
        .publish_recovery_wrap(&vault.dir, &next)
        .unwrap();
    let confirm = || {
        vault
            .store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
    };
    confirm();
    assert!(!noted());
    // The note is gone too: the same old key, brought back on purpose, is no surprise.
    vault.stage(RecoveryChange::Imported, &old);
    vault.store.publish_recovery_wrap(&vault.dir, &old).unwrap();
    confirm();
    assert!(!noted());
}

/// A version without the note makes a new key and leaves the file.
#[test]
fn a_note_about_another_key_says_nothing() {
    let vault = Vault::new("earlier-key-left");
    vault.keep(&RecoveryKey::new([1; 32]));
    vault.publish(&RecoveryKey::new([2; 32]));
    vault.heal().unwrap();
    assert!(read_status(&vault.dir).unwrap().earlier_key_counts);
    vault.keep(&RecoveryKey::new([4; 32]));
    assert!(!read_status(&vault.dir).unwrap().earlier_key_counts);
}

#[test]
fn inconclusive_confirmed_wrap_read_does_not_rewrite_it() {
    let vault = Vault::new("read-error-confirmed");
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    vault.keep(&a);
    vault.publish(&b);
    let kept = vault.row(KEPT);
    let wrap = fs::read(vault.wrap_path()).unwrap();
    let audit = vault.store.read_audit(None).unwrap();

    let _fault = inject_wrap_file_fault(&vault.dir, WrapFileFault::Read);
    assert_eq!(vault.heal(), Err(RecoveryHealError::Io));
    assert_eq!(vault.row(KEPT), kept);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
}

#[test]
fn parent_sync_failure_after_rename_leaves_usable_wrap_and_next_heal_is_clean() {
    let vault = Vault::new("sync-error");
    let key = RecoveryKey::new([1; 32]);
    vault.keep(&key);
    fs::remove_file(vault.wrap_path()).unwrap();
    let kept = vault.row(KEPT);
    let audit = vault.store.read_audit(None).unwrap();

    let fault = inject_wrap_file_fault(&vault.dir, WrapFileFault::ParentSyncAfterRename);
    let cause = vault.heal().unwrap_err();

    assert_eq!(cause, RecoveryHealError::Io);
    assert_eq!(cause.health_detail(), "recovery maintenance failed: fix space or permissions on recovery/ and restart the vault module");
    vault.assert_wrap_opens(&key);
    let wrap = fs::read(vault.wrap_path()).unwrap();
    drop(fault);

    vault.heal().unwrap();

    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(vault.row(KEPT), kept);
    assert!(vault.row(PENDING).is_none());
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
}

#[test]
fn audit_append_failure_rolls_back_confirmation_and_does_not_rewrite_wrap() {
    let vault = Vault::new("append-error");
    let a = RecoveryKey::new([1; 32]);
    let b = RecoveryKey::new([2; 32]);
    vault.keep(&a);
    vault.stage(RecoveryChange::Replaced, &b);
    vault.publish(&b);
    let (kept, pending, wrap) = (
        vault.row(KEPT),
        vault.row(PENDING),
        fs::read(vault.wrap_path()).unwrap(),
    );
    let audit = vault.store.read_audit(None).unwrap();
    vault
        .sabotage_connection()
        .execute_batch(
            "CREATE TRIGGER reject_replace_audit BEFORE INSERT ON audit_log \
         WHEN NEW.op = 'recovery_key_replaced' BEGIN SELECT RAISE(ABORT, 'test rejection'); END;",
        )
        .unwrap();

    assert_eq!(vault.heal(), Err(RecoveryHealError::Io));
    assert_eq!(vault.row(KEPT), kept);
    assert_eq!(vault.row(PENDING), pending);
    assert_eq!(fs::read(vault.wrap_path()).unwrap(), wrap);
    assert_eq!(vault.store.read_audit(None).unwrap(), audit);
}

#[test]
fn deferred_file_rows_commit_with_the_keep_in_confirm_and_heal() {
    let files = [
        RecoveryFileKind::Passkey,
        RecoveryFileKind::Password,
        RecoveryFileKind::Passkey,
    ];
    for (name, fail_confirm, fail_live_heal) in [
        ("confirm-files", false, false),
        ("heal-files", true, false),
        ("heal-without-file-record", true, true),
    ] {
        let vault = Vault::new(name);
        let old_key = RecoveryKey::new([1; 32]);
        let key = RecoveryKey::new([2; 32]);
        vault.keep(&old_key);
        vault.stage(RecoveryChange::Replaced, &key);
        vault.publish(&key);
        let before = vault.store.read_audit(None).unwrap();
        let kept = vault.row(KEPT);
        let pending = vault.row(PENDING);
        let assert_rolled_back = || {
            assert!(vault.row(KEPT) == kept);
            assert!(vault.row(PENDING) == pending);
            assert_eq!(vault.store.read_audit(None).unwrap(), before);
        };
        let conn = vault.sabotage_connection();
        if fail_confirm {
            conn.execute_batch(
                "CREATE TRIGGER reject_second_file_row AFTER INSERT ON audit_log \
                 WHEN NEW.op = 'recovery_key_exported' \
                 BEGIN SELECT RAISE(FAIL, 'second file row rejected'); END;",
            )
            .unwrap();
        }

        let actor = RecoveryChangeActor::RouteAdmin;
        let confirmed = vault.store.confirm_recovery_key_with_files(actor, &files);
        if fail_confirm {
            assert!(matches!(confirmed, Err(RecoveryRowError::Store(error))
                if error.to_string().contains("second file row rejected")));
            assert_rolled_back();
            let heal = || {
                vault
                    .store
                    .heal_recovery_with_files(&vault.dir, actor, &files)
            };
            if fail_live_heal {
                assert_eq!(heal(), Err(RecoveryHealError::Io));
                assert_rolled_back();
                // Startup does not have the live caller's file record.
                vault.heal().unwrap();
            } else {
                conn.execute_batch("DROP TRIGGER reject_second_file_row")
                    .unwrap();
                heal().unwrap();
            }
        } else {
            confirmed.unwrap();
        }

        vault.assert_keeps(&key);
        let id = recovery_key_id(&key);
        let rows = vault.store.read_audit(None).unwrap();
        let rows = &rows[before.len()..];
        let expected: &[&str] = if fail_live_heal {
            &["recovery_key_replaced"]
        } else {
            &[
                "recovery_key_replaced",
                "recovery_key_passkey_exported",
                "recovery_key_exported",
                "recovery_key_passkey_exported",
            ]
        };
        assert_eq!(
            rows.iter().map(|row| row.op.as_str()).collect::<Vec<_>>(),
            expected
        );
        for row in rows {
            assert_eq!(
                row.actor,
                if fail_live_heal {
                    "vault"
                } else {
                    "route-admin"
                }
            );
            assert!(row.alarm);
            assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));
            assert_eq!(row.payload_hash.as_deref(), Some(id.as_str()));
            assert!(row.credential_id.is_none());
        }
        let status = vault
            .store
            .live_recovery_status(&vault.dir, (None, false))
            .unwrap();
        assert_eq!(status.key_id.as_deref(), Some(id.as_str()));
        assert_eq!(
            status.password_file_made_at_ms,
            rows.get(2).map(|row| row.ts_ms)
        );
        assert_eq!(
            status.passkey_file_made_at_ms,
            rows.get(3).map(|row| row.ts_ms)
        );
        assert_eq!(
            read_status(&vault.dir).unwrap().password_file_made_at_ms,
            None
        );
        assert_eq!(vault.store.verify_audit_chain().unwrap(), None);
    }
}

#[test]
fn vault_without_recovery_rows_stays_without_a_recovery_directory() {
    let vault = Vault::new("never-configured");

    vault.heal().unwrap();

    assert!(!vault.dir.join("recovery").exists());
    assert!(vault.store.read_audit(None).unwrap().is_empty());
}
