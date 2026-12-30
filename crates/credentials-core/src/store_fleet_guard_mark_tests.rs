use super::*;
use crate::{
    store::fleet_guard_state::{GuardBook, GuardTransitionError},
    test_support::{open_ready_sqlite, TestTempDir},
    CredentialKind, MasterKey, VaultRecord,
};
use cortexkit_store::{Isolation, StorageBackend, StorageDescriptor};
use serde_json::json;
use std::{
    collections::HashSet,
    sync::{Barrier, LazyLock},
};

const FLEET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BOOK_BOX: &str = "cccccccccccccccccccccccccccccccc";
const OWN: &str = "INSERT INTO fleet_local_revoke_intents
    (record_id, grant_id, row_key, fleet_id, issued_at_ms, state)
    VALUES ('own', 'grant', NULL, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 12, 'unbuilt');";
const UNVERIFIED: &str = r#"
    INSERT INTO fleet_held_records (record_id, record_digest, kind, fleet_id, phase, answer)
        VALUES ('removal', 'digest', {revoke}, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'held', '{}');
    INSERT INTO fleet_record_containers (record_id, record_digest, container_hash, container)
        VALUES ('removal', 'digest', 'hash', X'01');"#;
const REPLACING: &str = r#"
    INSERT INTO fleet_accepted_grants
        (grant_id, record_digest, issuer, fleet_id, computers, issued_at_ms,
        deliver_until_ms, replaces, accepted_at_ms)
        VALUES ('grant', 'digest', 'claustrum', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '[]',
        1, 200, '["earlier"]', 1);"#;
const OFF_TARGET: &str = "INSERT INTO fleet_secret_off_target_removal_intents
    (fleet_id, target_computer_id, record_id, record_digest, record, grant_id)
    VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'other', 'off-target', 'digest', X'01', 'grant');";
const RETURNED: &str = "INSERT INTO fleet_retained_signed_returns
    (fleet_id, record_id, record_digest, container_hash, container)
    VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'other', 'digest', 'return-hash', X'01');";

static FAIL_AFTER_REPLACE: LazyLock<Mutex<HashSet<PathBuf>>> = LazyLock::new(Default::default);

pub(super) fn after_replace(path: &Path) -> io::Result<()> {
    if FAIL_AFTER_REPLACE.lock().unwrap().remove(path) {
        Err(io::Error::other("injected failure after mark rename"))
    } else {
        Ok(())
    }
}

impl EncryptedStore {
    pub(crate) fn test_fail_fleet_guard_mark_after_rename(&self) {
        // SQLite reports the resolved path; on macOS the temporary folder is behind a link.
        let path = self.store.with_conn(mark_path).unwrap();
        assert!(FAIL_AFTER_REPLACE.lock().unwrap().insert(path));
    }
}

struct Rig {
    dir: TestTempDir,
    descriptor: StorageDescriptor,
}

impl Rig {
    fn new() -> (Self, EncryptedStore) {
        let dir = TestTempDir::new("fleet-guard-mark");
        let descriptor = StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("store.db").to_str().unwrap().into(),
            },
        };
        let rig = Self { dir, descriptor };
        let db = open_ready_sqlite(&rig.descriptor).unwrap();
        let key = MasterKey::from_bytes([62; 32]);
        EncryptedStore::migrate_with_key(&db, &key).unwrap();
        let vault = EncryptedStore::open(db, key).unwrap();
        vault.fleet_name_current(FLEET).unwrap();
        write(&vault, "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through, membership, mark_number)
            SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 0, '1', 'M', mark_number FROM fleet_guard_state WHERE singleton = 1
            ON CONFLICT (fleet_id) DO UPDATE SET paused = 0, last_through = '1', membership = 'M',
                invalidation_cause = NULL, mark_number = excluded.mark_number");
        (rig, vault)
    }

    fn reopen(&self) -> EncryptedStore {
        EncryptedStore::open(
            open_ready_sqlite(&self.descriptor).unwrap(),
            MasterKey::from_bytes([62; 32]),
        )
        .unwrap()
    }

    fn mark(&self) -> PathBuf {
        self.dir.join(NAME)
    }
}

fn write(vault: &EncryptedStore, sql: &str) {
    vault
        .fenced_write(|tx| tx.execute_batch(&sql.replace("{revoke}", &quoted_revoke(tx)?)))
        .unwrap();
}

fn committed(vault: &EncryptedStore) -> Mark {
    vault.store.with_conn(compute).unwrap().unwrap()
}

fn cause(vault: &EncryptedStore) -> Option<String> {
    vault
        .store
        .with_conn(|conn| {
            conn.query_row(
                "SELECT invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = ?1",
                [FLEET],
                |row| row.get(0),
            )
        })
        .unwrap()
}

fn book(hold: Option<&str>) -> GuardBook {
    GuardBook::decode(
        &json!({"box_id": BOOK_BOX, "fleet_id": FLEET, "membership": "M",
        "hold": hold, "devices": [], "computers": []}),
        BOOK_BOX,
    )
    .unwrap()
}

fn allowed(vault: &EncryptedStore) -> bool {
    vault
        .store
        .with_conn(|conn| vault.shared_fleet_allowed_in(&conn.unchecked_transaction()?, FLEET))
        .unwrap()
}

#[test]
fn unrelated_writes_and_rolled_back_changes_do_not_compute_or_publish() {
    let (rig, vault) = Rig::new();
    let before = vault.fleet_guard_mark.attempts.load(Ordering::Relaxed);
    let file = fs::read(rig.mark()).unwrap();
    let result: Result<(), _> = vault.fenced_write(|tx| {
        tx.execute_batch(OWN)?;
        Err(rusqlite::Error::InvalidQuery)
    });
    assert!(result.is_err());
    write(
        &vault,
        "INSERT INTO settings (name, value, updated_at_ms) VALUES ('usage.test', '1', 1)",
    );
    let local = VaultRecord::new_static(
        CredentialKind::ApiKey,
        "local",
        b"test fixture".to_vec(),
        None,
    );
    vault.create("apikey:local", &local).unwrap();
    vault.retry_fleet_guard_mark().unwrap();
    assert_eq!(
        vault.fleet_guard_mark.attempts.load(Ordering::Relaxed),
        before
    );
    assert_eq!(fs::read(rig.mark()).unwrap(), file);
}

#[test]
fn protected_inputs_share_the_transactional_change_tracker() {
    let (rig, vault) = Rig::new();
    for sql in [UNVERIFIED, RETURNED, OWN, OFF_TARGET, REPLACING] {
        let before = committed(&vault);
        write(&vault, sql);
        let after = committed(&vault);
        assert_ne!(before, after, "this input was omitted: {sql}");
        assert_eq!(read_mark(&rig.mark()), Some(after), "not published: {sql}");
    }
    for source in SOURCES {
        for column in source.columns.split(", ") {
            vault
                .fenced_write_defer_mark(
                    |tx| {
                        tx.execute_batch(&format!(
                            "UPDATE {} SET {column} = {column}",
                            source.table,
                        ))
                    },
                    |_| {},
                )
                .unwrap();
            assert!(
                vault.store.with_conn(dirty).unwrap(),
                "untracked {}.{column}",
                source.table
            );
            vault.retry_fleet_guard_mark().unwrap();
        }
    }
    let before = committed(&vault);
    write(
        &vault,
        "UPDATE fleet_held_records SET phase = 'accepted' WHERE record_id = 'removal'",
    );
    let verified = committed(&vault);
    assert_ne!(before, verified);
    assert_eq!(read_mark(&rig.mark()), Some(verified));
    write(
        &vault,
        "DELETE FROM fleet_held_records WHERE record_id = 'removal'",
    );
    assert_eq!(read_mark(&rig.mark()), Some(committed(&vault)));
    assert_ne!(Some(verified), read_mark(&rig.mark()));
    let before = committed(&vault);
    write(
        &vault,
        "INSERT INTO fleet_secret_off_target_containers
        (fleet_id, container_hash, container) VALUES ('fleet', 'off-target-waits', X'01')",
    );
    assert_eq!(committed(&vault), before);
}

#[test]
fn change_count_write_publishes_the_committed_mark() {
    let (rig, vault) = Rig::new();
    let before = read_mark(&rig.mark()).unwrap();
    vault
        .fenced_write_with_change_count(
            |tx| {
                tx.execute_batch(OWN)?;
                Ok(((), true))
            },
            |_| {},
        )
        .unwrap();
    let after = committed(&vault);
    assert_ne!(before, after);
    assert_eq!(read_mark(&rig.mark()), Some(after));
}

#[test]
fn mark_frames_and_sorts_encoded_entries() {
    let (rig, vault) = Rig::new();
    write(
        &vault,
        "UPDATE fleet_guard_state SET mark_number = zeroblob(32);",
    );
    write(
        &vault,
        "INSERT INTO fleet_retained_signed_returns
        (fleet_id, record_id, record_digest, container_hash, container)
        VALUES ('f', 'aa', 'd', 'first', X'01'), ('f', 'z', 'e', 'second', X'02')",
    );
    let mut sha = Sha256::new();
    sha.update(b"\0\0\0\x16ck-fleet-guard-mark/v1\0\0\0\x20");
    sha.update([0; 32]);
    // The length prefixes sort one byte before two, despite `z` sorting after `aa`.
    sha.update(b"\0\0\0\x0dsigned-return\0\0\0\x06\x03\0\0\0\x01z\0\0\0\x01e");
    sha.update(b"\0\0\0\x0dsigned-return\0\0\0\x07\x03\0\0\0\x02aa\0\0\0\x01d");
    let mark = read_mark(&rig.mark()).unwrap();
    assert_eq!(mark[..32], [0; 32]);
    assert_eq!(mark[32..], sha.finalize()[..]);
}

#[test]
fn raw_own_fields_survive_record_building_and_restart() {
    let (rig, vault) = Rig::new();
    let before = committed(&vault);
    write(
        &vault,
        "INSERT INTO fleet_local_revoke_intents
        (fleet_id, record_id, grant_id, row_key, action_id, more_grants, issued_at_ms, state)
        VALUES ('f', X'80', CAST(X'ff' AS TEXT), NULL, NULL, '[]', 1.5, 'unbuilt')",
    );
    let encoded = b"\x03\0\0\0\x01f\x04\0\0\0\x01\x80\x03\0\0\0\x01\xff\0\0\x03\0\0\0\x02[]\x02\0\0\0\x08\x3f\xf8\0\0\0\0\0\0";
    let digest: [u8; WORD_BYTES] = Sha256::digest(encoded).into();
    let field_digest = vault
        .store
        .with_conn(|conn| {
            conn.query_row(
        "SELECT record_id, fleet_id, grant_id, row_key, action_id, more_grants, issued_at_ms
            FROM fleet_local_revoke_intents", [], |row| own_field_digest(row, 7),
    )
        })
        .unwrap();
    assert_eq!(field_digest, digest);
    let with_row = committed(&vault);
    assert_ne!(before, with_row);
    assert_eq!(read_mark(&rig.mark()), Some(with_row));
    write(
        &vault,
        "UPDATE fleet_local_revoke_intents SET state = 'unsent', machine_id = 'box',
        record = X'00', record_digest = 'built'",
    );
    assert_eq!(committed(&vault), with_row);
    drop(vault);
    let reopened = rig.reopen();
    assert_eq!(committed(&reopened), with_row);
    assert_eq!(cause(&reopened), None);
}

#[test]
fn rolled_back_protected_changes_force_catch_up_after_two_restarts() {
    for (sql, verify) in [
        (UNVERIFIED, false),
        (UNVERIFIED, true),
        (OWN, false),
        (REPLACING, false),
        (RETURNED, false),
        (OFF_TARGET, false),
        (
            "UPDATE fleet_guard_state SET mark_number = randomblob(32)",
            false,
        ),
    ] {
        let (rig, vault) = Rig::new();
        let old = rig.dir.join("before.db");
        vault
            .store
            .with_conn(|conn| conn.execute("VACUUM INTO ?1", [old.to_str().unwrap()]))
            .unwrap();
        write(&vault, sql);
        if verify {
            write(
                &vault,
                "UPDATE fleet_held_records SET phase = 'accepted' WHERE record_id = 'removal'",
            );
        }
        drop(vault);
        fs::copy(old, rig.dir.join("store.db")).unwrap();
        let vault = rig.reopen();
        assert_eq!(
            cause(&vault).as_deref(),
            Some("mark_mismatch"),
            "rolled back: {sql}"
        );
        assert_eq!(read_mark(&rig.mark()), Some(committed(&vault)));
        drop(vault);
        let vault = rig.reopen();
        vault.start_fleet_guard().unwrap();
        vault
            .submit_fleet_guard_book(&book(None), || vault.retry_fleet_guard_mark())
            .unwrap();
        assert_eq!(cause(&vault).as_deref(), Some("mark_mismatch"));
        assert!(!allowed(&vault));
        let request = vault.fleet_guard_catch_up_request().unwrap().unwrap();
        vault
            .fleet_guard_rechecked(vault.fleet_guard_book_epoch().unwrap())
            .unwrap();
        vault
            .record_fleet_caught_up(Some(FLEET), 2, Some(&request))
            .unwrap();
        assert!(allowed(&vault));
    }
}

#[test]
fn missing_corrupt_and_other_vault_marks_never_open_shared_use() {
    let (other, second) = Rig::new();
    drop(second);
    for file in [
        None,
        Some(vec![0; 31]),
        Some(fs::read(other.mark()).unwrap()),
    ] {
        let (rig, vault) = Rig::new();
        let original = read_mark(&rig.mark()).unwrap();
        drop(vault);
        match file {
            None => fs::remove_file(rig.mark()).unwrap(),
            Some(file) => fs::write(rig.mark(), file).unwrap(),
        }
        let vault = rig.reopen();
        assert_eq!(cause(&vault).as_deref(), Some("mark_mismatch"));
        assert_ne!(
            read_mark(&rig.mark()).unwrap()[..WORD_BYTES],
            original[..WORD_BYTES]
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(rig.mark()).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}

#[test]
fn read_mark_rejects_one_trailing_byte() {
    let (rig, vault) = Rig::new();
    let expected = committed(&vault);
    let path = rig.mark();
    assert_eq!(read_mark(&path), Some(expected));
    let mut extended = expected.to_vec();
    extended.push(0);
    fs::write(&path, extended).unwrap();
    assert_eq!(read_mark(&path), None);
}

#[test]
fn mark_mismatch_invalidates_catch_up_for_other_fleets() {
    let (rig, vault) = Rig::new();
    const OTHER: &str = "dddddddddddddddddddddddddddddddd";
    vault
        .fenced_write(|tx| {
            tx.execute(
                "INSERT INTO fleet_paused_fleets (fleet_id, paused, last_through, membership, mark_number)
                 SELECT ?1, 0, '1', 'M', mark_number FROM fleet_guard_state WHERE singleton = 1",
                [OTHER],
            )
        })
        .unwrap();
    drop(vault);
    fs::remove_file(rig.mark()).unwrap();
    let reopened = rig.reopen();
    let state = |fleet| {
        reopened
            .store
            .with_conn(|conn| {
                conn.query_row(
                "SELECT paused, invalidation_cause FROM fleet_paused_fleets WHERE fleet_id = ?1",
                [fleet],
                |row| Ok((row.get::<_, bool>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            })
            .unwrap()
    };
    for fleet in [FLEET, OTHER] {
        assert_eq!(state(fleet), (true, Some("mark_mismatch".into())));
    }
}

#[test]
fn offline_local_revoke_leaves_a_mark_the_daemon_recognizes() {
    let (rig, vault) = Rig::new();
    drop(vault);
    let offline = rig.reopen();
    assert!(offline
        .with_fleet_record_transaction(|tx| {
            tx.queue_durable_local_revoke(
                FLEET,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ("row", None),
                true,
                BOOK_BOX,
                12,
            )
        })
        .unwrap());
    let expected = committed(&offline);
    drop(offline);
    let daemon = rig.reopen();
    assert_eq!(cause(&daemon), None);
    assert_eq!(committed(&daemon), expected);
    daemon.start_fleet_guard().unwrap();
    assert_eq!(cause(&daemon).as_deref(), Some("unresolved_own_removal"));
}

#[test]
fn a_failed_replacement_is_unpublished_even_when_its_bytes_are_visible() {
    let (rig, vault) = Rig::new();
    vault.start_fleet_guard().unwrap();
    vault
        .submit_fleet_guard_book(&book(None), || vault.retry_fleet_guard_mark())
        .unwrap();
    assert!(allowed(&vault));
    let mark_path = rig.mark();
    vault.test_fail_fleet_guard_mark_after_rename();
    let held = book(Some("test-hold"));
    assert!(matches!(
        vault.submit_fleet_guard_book(&held, || vault.retry_fleet_guard_mark()),
        Err(GuardTransitionError::Publish(_))
    ));
    assert!(!allowed(&vault));
    assert_eq!(fs::read(&mark_path).unwrap(), committed(&vault));
    assert_eq!(read_mark(&mark_path), None);
    assert!(matches!(
        vault.submit_fleet_guard_book(&book(None), || panic!("hold is still fenced")),
        Err(GuardTransitionError::StillPending)
    ));
    drop(vault);
    let vault = rig.reopen();
    assert_eq!(cause(&vault).as_deref(), Some("mark_mismatch"));
    assert_eq!(read_mark(&mark_path), Some(committed(&vault)));
    assert!(!allowed(&vault));
}

#[test]
fn retry_publishes_again_after_a_failed_rename_with_no_dirty_rows() {
    let (rig, vault) = Rig::new();
    let path = rig.mark();
    let before = read_mark(&path).unwrap();
    vault.test_fail_fleet_guard_mark_after_rename();
    write(&vault, OWN);
    let expected = committed(&vault);
    assert_ne!(before, expected);
    assert_eq!(fs::read(&path).unwrap(), expected);
    assert!(path.with_file_name(PENDING).is_file());
    assert!(!vault.store.with_conn(dirty).unwrap());
    vault.retry_fleet_guard_mark().unwrap();
    assert_eq!(read_mark(&path), Some(expected));
    assert!(!path.with_file_name(PENDING).exists());
}

#[test]
fn local_revoke_succeeds_when_publication_fails_and_its_retry_cannot_erase_later_commits() {
    let (rig, vault) = Rig::new();
    let path = rig.mark();
    let failed = Barrier::new(2);
    let later_published = Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            vault.test_fail_fleet_guard_mark_after_rename();
            let result = vault.with_fleet_record_transaction(|tx| {
                tx.queue_durable_local_revoke(
                    FLEET,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    ("row", None),
                    true,
                    BOOK_BOX,
                    12,
                )
            });
            failed.wait();
            later_published.wait();
            assert!(result.unwrap());
            vault.retry_fleet_guard_mark().unwrap();
        });
        failed.wait();
        let unpublished = vault.fleet_guard_mark_pending() && read_mark(&path).is_none();
        let commit = vault.fenced_write_defer_mark(
            |tx| tx.execute_batch(&UNVERIFIED.replace("{revoke}", &quoted_revoke(tx)?)),
            |_| {},
        );
        let acknowledged = vault.retry_fleet_guard_mark();
        let with_b = read_mark(&path);
        later_published.wait();
        assert!(unpublished);
        commit.unwrap();
        acknowledged.unwrap();
        assert_eq!(with_b, Some(committed(&vault)));
    });
    assert_eq!(read_mark(&path), Some(committed(&vault)));
}
