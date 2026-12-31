use super::*;
use crate::{
    agent_secret::{self, SecretMaterial, SecretScope},
    contract::{MODULE_ID, STORAGE_NAMESPACE},
    envelope::{self, RecordBinding},
    oauth::OAuthCredential,
    record::{CredentialKind, VaultRecord},
    recovery::{
        read_wrap_file,
        restore_context::{
            RestoreContextError, RestoreDocumentDigest, RestoreMachineId, RestoreModulePrefixes,
            RestorePlanDigest, RestoreRunId,
        },
        wrap_file_key_id, write_wrap_file,
    },
    secret::Secret,
    store::{module_secrets::ModuleSecretOwner, taxonomy_tests::rig},
    test_support::log_capture::CapturedLogs,
};
use cortexkit_store::{Isolation, StorageBackend};
use rusqlite::{params, types::Value, Connection};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[path = "store_restore_apply_tests.rs"]
mod apply;
#[path = "store_restore_race_tests.rs"]
mod races;
#[path = "store_restore_replay_tests.rs"]
mod replay;
#[path = "store_restore_rollback_tests.rs"]
mod rollback;
#[path = "store_restore_sign_ins_tests.rs"]
mod sign_ins;

const RUN: &str = "restore-run-sentinel";
const OLD_MACHINE: &str = "old-machine-sentinel";
const NEW_MACHINE: &str = "new-machine-sentinel";
const PAYLOAD: &[u8] = b"payload-sentinel";
const LABEL: &str = "label-sentinel";
const MODULE_NAME: &str = "probe.module-name-sentinel";
const MODULE_A: &str = "module-a";
const MODULE_B: &str = "module-b";
const SECRET_A: &str = "a-secret-name-sentinel";
const SECRET_B: &str = "b-secret-name-sentinel";
const SECRET_C: &str = "c-secret-name-sentinel";

fn context(
    document: u8,
    prefixes: BTreeMap<String, Vec<String>>,
) -> Result<RestoreRunContext, RestoreContextError> {
    RestoreRunContext::new(
        RestoreRunId::new(RUN)?,
        RestorePlanDigest::from_hex(&"12".repeat(32))?,
        RestoreDocumentDigest::from_hex(&format!("{document:02x}").repeat(32))?,
        Some(RestoreMachineId::new(OLD_MACHINE)?),
        RestoreMachineId::new(NEW_MACHINE)?,
        RestoreModulePrefixes::new(prefixes)?,
    )
}

fn descriptor(db: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: db.to_str().unwrap().into(),
        },
    }
}

struct WorkingCopy {
    db: PathBuf,
    wrap: WrapRead,
    recovery_key: RecoveryKey,
}

impl WorkingCopy {
    fn from_source(root: &Path, source: EncryptedStore) -> Self {
        let recovery_key = RecoveryKey::new([173; 32]);
        write_wrap_file(root, &recovery_key, &source.key).unwrap();
        let key_id = fs::read_dir(root.join("recovery"))
            .unwrap()
            .find_map(|file| wrap_file_key_id(&file.unwrap().file_name()))
            .unwrap();
        let wrap = read_wrap_file(root, key_id).unwrap();
        drop(source);

        let db = Self::copy_database(
            &root.join("store.db"),
            &root.join("disposable-path-sentinel"),
        );
        Self {
            db,
            wrap,
            recovery_key,
        }
    }

    fn copy_database(original: &Path, working: &Path) -> PathBuf {
        fs::create_dir(working).unwrap();
        let db = working.join("store.db");
        fs::copy(original, &db).unwrap();
        db
    }

    fn check(
        &self,
        dest: &EncryptedStore,
        context: &RestoreRunContext,
    ) -> Result<RestoreReport, RestoreError> {
        self.run(dest, context, RestoreMode::Check)
    }

    fn run(
        &self,
        dest: &EncryptedStore,
        context: &RestoreRunContext,
        mode: RestoreMode,
    ) -> Result<RestoreReport, RestoreError> {
        dest.restore_running_vault(
            &descriptor(&self.db),
            &self.wrap,
            &self.recovery_key,
            context,
            mode,
        )
    }
}

fn sql<T>(store: &EncryptedStore, f: impl FnOnce(&Connection) -> rusqlite::Result<T>) -> T {
    store.with_raw_conn(f).unwrap()
}

fn capture_restore_logs<T>(body: impl FnOnce() -> T) -> T {
    let logs = CapturedLogs::new();
    let result = logs.during(|| {
        // The operation need not log. A span field proves the capture was active.
        tracing::info_span!(target: "test.restore_check", "capture", probe = "restore capture active")
            .in_scope(body)
    });
    logs.assert_never_logged("restore capture active", ["-sentinel"]);
    result
}

fn destination_state(store: &EncryptedStore) -> (u64, Vec<i64>, i64, i64) {
    sql(store, |conn| {
        let epochs = conn
            .prepare("SELECT epoch FROM cortexkit_fence ORDER BY epoch")?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok((
            conn.total_changes(),
            epochs,
            conn.query_row("SELECT count(*) FROM audit_log", [], |row| row.get(0))?,
            conn.query_row("SELECT count(*) FROM restore_receipts", [], |row| {
                row.get(0)
            })?,
        ))
    })
}

type RowsByTable = BTreeMap<String, Vec<Vec<Value>>>;

fn destination_rows(store: &EncryptedStore) -> RowsByTable {
    sql(store, |conn| {
        let tables = conn
            .prepare(
                "SELECT name FROM sqlite_schema WHERE type='table' AND (name GLOB 'sync_*'
             OR name IN ('credentials', 'credential_categories', 'credential_provider_ids',
                         'agent_secrets', 'module_secrets', 'audit_log', 'restore_receipts'))",
            )?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tables
            .into_iter()
            .map(|name| {
                let mut statement =
                    conn.prepare(&format!("SELECT * FROM {name} ORDER BY rowid"))?;
                let column_count = statement.column_count();
                let values = statement
                    .query_map([], |row| (0..column_count).map(|i| row.get(i)).collect())?
                    .collect::<rusqlite::Result<_>>()?;
                Ok((name, values))
            })
            .collect()
    })
}

// Some historical rows would be refused by the current deposit checks. Seal them
// directly so the test exercises the restore's decision, not the fixture's writer.
fn put_key(store: &EncryptedStore, id: &str, kind: CredentialKind, state: &str, payload: &[u8]) {
    let record = match kind {
        CredentialKind::Oauth => VaultRecord::new_oauth(
            "provenance-sentinel",
            "fixture-adapter",
            OAuthCredential {
                access_token: "access-sentinel".to_owned().into(),
                refresh_token: "refresh-sentinel".to_owned().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            payload.to_vec(),
        ),
        _ => VaultRecord::new_static(kind, "provenance-sentinel", payload.to_vec(), None),
    };
    put_record(store, id, state, &record);
    if kind == CredentialKind::Oauth {
        sql(store, |conn| {
            conn.execute(
                "UPDATE credentials SET incarnation = lower(hex(randomblob(16))) WHERE credential_id = ?1",
                [id],
            )
        });
    }
}

fn put_record(store: &EncryptedStore, id: &str, state: &str, record: &VaultRecord) {
    let body = Zeroizing::new(record.encode().unwrap());
    let envelope = envelope::seal(
        &store.key,
        &body,
        &RecordBinding {
            credential_id: id,
            record_version: record.record_version,
        },
    )
    .unwrap();
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO credentials (credential_id, record_version, key_id, state, envelope, \
             updated_at_ms, created_at_ms, incarnation) \
             VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, 'source-incarnation')",
            params![
                id,
                record.record_version as i64,
                store.key_id().to_hex(),
                state,
                envelope
            ],
        )?;
        Ok(())
    });
}

fn put_secret(store: &EncryptedStore, name: &str) {
    let host = "localhost";
    let location = "authorization_bearer";
    let scope = SecretScope::ApiKey {
        host: host.into(),
        path_prefix: None,
        location: location.into(),
    };
    let material = SecretMaterial::ApiKey(Secret::new(PAYLOAD.to_vec()));
    let incarnation = format!("{:032x}", name.as_bytes()[0]);
    let sealed = agent_secret::seal(&store.key, &incarnation, name, &scope, &material).unwrap();
    sql(store, |conn| {
        conn.execute(
            "INSERT INTO agent_secrets (name, kind, incarnation, state, host, location, \
             record_version, key_id, envelope, created_at_ms) \
             VALUES (?1, ?2, ?3, 'active', ?4, ?5, 1, ?6, ?7, 1)",
            params![
                name,
                scope.kind(),
                incarnation,
                host,
                location,
                store.key_id().to_hex(),
                sealed
            ],
        )?;
        Ok(())
    });
}

fn put_module(store: &EncryptedStore, module: &str, name: &str, protected: bool) {
    store
        .put_module_secret(
            &ModuleSecretOwner::new(module).unwrap(),
            name,
            PAYLOAD,
            None,
            Some(protected),
        )
        .unwrap();
}

#[test]
fn restore_check_orders_all_decisions_and_leaves_the_destination_unchanged() {
    use CredentialKind::*;
    use RestoreItemType::*;
    use RestoreOutcome::*;
    use RestoreReason::*;

    let (root, source) = rig("restore-check-source", 171);
    let (_dest_root, dest) = rig("restore-check-dest", 172);
    let retired_id = "apikey:a-retired-id-sentinel";
    let taken_id = "apikey:c-taken-id-sentinel";
    let good_id = "opaque:last-id-sentinel";
    let invalid_id = "apikey:d-invalid-id-sentinel";
    // Seed out of order; identifier positions must derive from binary names, not rowid.
    for (id, kind, state) in [
        (good_id, Opaque, "active"),
        ("opaque:broca-deployment:5", Opaque, "active"),
        ("opaque:broca-deployment:4", Opaque, "active"),
        ("opaque:broca-deployment:3", Opaque, "active"),
        ("opaque:broca-deployment:2", Opaque, "active"),
        ("opaque:broca-deployment:1", Opaque, "retired"),
        ("opaque:broca-deployment:0", Opaque, "corrupt"),
        ("oauth:c-corrupt-id-sentinel", Oauth, "corrupt"),
        ("oauth:b-retired-id-sentinel", Oauth, "retired"),
        ("oauth:a-active-id-sentinel", Oauth, "active"),
        ("github_app:excluded-id-sentinel", ApiKey, "corrupt"),
        (taken_id, ApiKey, "active"),
        ("apikey:b-corrupt-id-sentinel", ApiKey, "corrupt"),
        (retired_id, ApiKey, "retired"),
    ] {
        put_key(&source, id, kind, state, PAYLOAD);
    }
    put_key(&source, invalid_id, ApiKey, "active", PAYLOAD);
    put_key(&dest, taken_id, ApiKey, "active", b"different bytes");
    put_key(
        &dest,
        "opaque:broca-deployment:2",
        ApiKey,
        "active",
        PAYLOAD,
    );
    put_key(
        &dest,
        "opaque:broca-deployment:3",
        Opaque,
        "active",
        PAYLOAD,
    );
    for name in [SECRET_C, SECRET_B, SECRET_A] {
        put_secret(&source, name);
    }
    put_module(&source, MODULE_B, MODULE_NAME, false);
    put_module(&source, "unlisted-module", MODULE_NAME, false);
    put_module(&source, MODULE_A, MODULE_NAME, false);
    put_module(&source, MODULE_A, "probe.protected-name-sentinel", true);
    sql(&source, |conn| {
        conn.execute("UPDATE credentials SET envelope = x'' WHERE credential_id = 'opaque:broca-deployment:4'", [])?;
        conn.execute(
            "INSERT INTO sync_credential_labels (credential_id, label) VALUES (?1, ?2)",
            params![good_id, LABEL],
        )?;
        conn.execute(
            "INSERT INTO credential_provider_ids VALUES (?1, 'not a provider id')",
            [invalid_id],
        )?;
        conn.execute(
            "UPDATE agent_secrets SET envelope = x'' WHERE name = ?1",
            [SECRET_A],
        )?;
        conn.execute(
            "UPDATE agent_secrets SET kind = 'local_program', host = NULL, location = NULL, \
                      scope_json = '{}', state = 'corrupt' WHERE name = ?1",
            [SECRET_C],
        )?;
        conn.execute(
            "UPDATE module_secrets SET envelope = x'' WHERE module_id = ?1 AND name = ?2",
            params![MODULE_A, MODULE_NAME],
        )?;
        Ok(())
    });
    let copy = WorkingCopy::from_source(root.path(), source);
    let context = context(
        34,
        BTreeMap::from([
            (MODULE_A.to_owned(), vec!["probe.".to_owned()]),
            (MODULE_B.to_owned(), vec!["probe.".to_owned()]),
        ]),
    )
    .unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();

    let report = capture_restore_logs(|| copy.check(&dest, &context)).unwrap();

    assert!(!report.replay);
    assert_eq!(report.summary.omitted(), 0);
    let entries: Vec<_> = report
        .summary
        .entries()
        .iter()
        .map(|entry| {
            (
                entry.item_type(),
                entry.position(),
                entry.outcome(),
                entry.reason(),
                entry.chat_number(),
                entry.module_id(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            (ChatKey, 9, Damaged, Some(Unreadable), Some(0), None),
            (ChatKey, 13, Damaged, Some(Unreadable), Some(4), None),
            (SavedSecret, 1, Damaged, Some(Unreadable), None, None),
            (
                ModuleItem,
                1,
                Damaged,
                Some(Unreadable),
                None,
                Some(MODULE_A)
            ),
            (OtherCredential, 2, Damaged, Some(Unreadable), None, None),
            (OtherCredential, 8, Damaged, Some(Unreadable), None, None),
            (ChatKey, 11, ChatKeyConflict, None, Some(2), None),
            (StaticKey, 4, Skipped, Some(NotAcceptedHere), None, None),
            (ChatKey, 10, Skipped, Some(NotActive), Some(1), None),
            (OtherCredential, 1, Skipped, Some(NotActive), None, None),
            (OtherCredential, 7, Skipped, Some(NotActive), None, None),
            (SignIn, 6, Skipped, Some(SignInAgain), None, None),
            (StaticKey, 3, AlreadyHere, None, None, None),
            (ChatKey, 12, AlreadyHere, None, Some(3), None),
            (StaticKey, 15, Restored, None, None, None),
            (ChatKey, 14, Restored, None, Some(5), None),
            (SavedSecret, 2, Restored, None, None, None),
            (ModuleItem, 3, Restored, None, None, Some(MODULE_B)),
        ]
    );

    let mut expected_counts = BTreeMap::new();
    for &(kind, _, outcome, reason, _, _) in &entries {
        *expected_counts
            .entry((kind, outcome, reason.map(|r| r as u8)))
            .or_insert(0) += 1;
    }
    expected_counts.insert((OtherCredential, Skipped, Some(NotPortable as u8)), 1);
    expected_counts.insert((SavedSecret, Skipped, Some(NotPortable as u8)), 1);
    expected_counts.insert((ModuleItem, Skipped, Some(NotPortable as u8)), 1);
    expected_counts.insert((ModuleItem, Skipped, Some(ModuleNameNotAllowed as u8)), 1);
    for kind in [
        StaticKey,
        ChatKey,
        SavedSecret,
        ModuleItem,
        OtherCredential,
        SignIn,
    ] {
        for outcome in [Damaged, ChatKeyConflict, Skipped, AlreadyHere, Restored] {
            for reason in [
                None,
                Some(Unreadable),
                Some(NotPortable),
                Some(NotActive),
                Some(ModuleNameNotAllowed),
                Some(ModuleFull),
                Some(SecretsHomeElsewhere),
                Some(NotAcceptedHere),
                Some(SignInAgain),
            ] {
                assert_eq!(
                    report.summary.count(kind, outcome, reason),
                    *expected_counts
                        .get(&(kind, outcome, reason.map(|r| r as u8)))
                        .unwrap_or(&0)
                );
            }
        }
    }

    assert!(!format!("{report:?} {context:?}").contains("-sentinel"));
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());
    let still_active: String = Connection::open(&copy.db)
        .unwrap()
        .query_row(
            "SELECT state FROM credentials WHERE credential_id = 'opaque:broca-deployment:4'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(still_active, "active");
}

#[test]
fn restore_lists_256_and_omits_only_the_257th_listable_row() {
    let context = context(34, BTreeMap::new()).unwrap();

    for (listable, omitted) in [(256u64, 0), (257, 1)] {
        let (_dest_root, dest) = rig("restore-bounded-dest", 174);
        let (root, source) = rig("restore-check-bounded-source", 175);
        for index in (0..listable).rev() {
            let id = format!("opaque:bounded-{index:03}");
            put_key(&source, &id, CredentialKind::Opaque, "active", PAYLOAD);
        }
        // The excluded credential precedes all the listed positions in that table.
        put_key(
            &source,
            "github_app:excluded",
            CredentialKind::Opaque,
            "active",
            PAYLOAD,
        );
        put_module(&source, MODULE_A, MODULE_NAME, false);

        let copy = WorkingCopy::from_source(root.path(), source);
        let summary = copy.check(&dest, &context).unwrap().summary;
        assert_eq!(summary.omitted(), omitted);
        assert_eq!(summary.entries().len(), 256);
        assert_eq!(
            summary.count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
            listable
        );
        assert_eq!(
            summary.count(
                RestoreItemType::OtherCredential,
                RestoreOutcome::Skipped,
                Some(RestoreReason::NotPortable)
            ),
            1
        );
        assert_eq!(
            summary.count(
                RestoreItemType::ModuleItem,
                RestoreOutcome::Skipped,
                Some(RestoreReason::ModuleNameNotAllowed)
            ),
            1
        );
        for (index, entry) in (2..=257).zip(summary.entries()) {
            assert_eq!(entry.item_type(), RestoreItemType::StaticKey);
            assert_eq!(entry.outcome(), RestoreOutcome::Restored);
            assert_eq!(entry.position(), index);
        }

        let applied = copy.run(&dest, &context, RestoreMode::Apply).unwrap();
        assert!(!applied.replay && applied.summary == summary);
        let before = destination_state(&dest);
        let watch = dest.subscribe_writes();
        for mode in [RestoreMode::Check, RestoreMode::Apply] {
            let replay = copy.run(&dest, &context, mode).unwrap();
            assert!(replay.replay && replay.summary == summary);
            assert_eq!(destination_state(&dest), before);
            assert!(!watch.has_changed().unwrap());
        }
    }
}

#[test]
fn restore_check_refuses_source_read_errors_instead_of_returning_partial_counts() {
    let (root, source) = rig("restore-check-read-error-source", 176);
    let (_dest_root, dest) = rig("restore-check-read-error-dest", 177);
    put_key(
        &source,
        "opaque:good",
        CredentialKind::Opaque,
        "active",
        PAYLOAD,
    );
    sql(&source, |conn| {
        conn.execute_batch("DROP TABLE module_secrets")
    });
    let copy = WorkingCopy::from_source(root.path(), source);
    let context = context(34, BTreeMap::new()).unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();

    assert_eq!(copy.check(&dest, &context), Err(RestoreError::Storage));
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());
}

#[test]
fn restore_check_validates_context_then_checks_receipts_even_without_the_source() {
    let (root, dest) = rig("restore-check-receipt", 178);
    let source = descriptor(&root.join("missing-path-sentinel").join("store.db"));
    let recovery_key = RecoveryKey::new([173; 32]);
    let check = |context: &RestoreRunContext| {
        dest.restore_running_vault(
            &source,
            &WrapRead::Invalid,
            &recovery_key,
            context,
            RestoreMode::Check,
        )
    };
    let original = context(34, BTreeMap::new()).unwrap();
    assert_eq!(
        check(&original),
        Err(RestoreError::Source(RestoreSourceError::StoreUnreadable))
    );
    let mut summary = RestoreSummaryBuilder::default();
    summary
        .record(
            RestoreItemType::ChatKey,
            1,
            RestoreOutcome::Restored,
            None,
            RestoreEntryDetail::ChatNumber(9),
        )
        .unwrap();
    let summary = summary.finish().unwrap();
    dest.fenced_write_or_rollback(|tx| Ok(restore_receipt::insert(tx, &original, &summary)))
        .unwrap()
        .unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();
    capture_restore_logs(|| {
        // A caller cannot supply this invalid map in a RestoreRunContext, even when
        // it names a run with a receipt and canonicalization would remove duplicates.
        assert_eq!(
            context(
                34,
                BTreeMap::from([(MODULE_A.into(), vec!["probe.".to_owned(); 17])])
            )
            .map(|validated| check(&validated)),
            Err(RestoreContextError::TooManyPrefixes)
        );
        let replay = check(&original).unwrap();
        assert!(replay.replay);
        assert_eq!(replay.summary, summary);
        let changed = context(35, BTreeMap::new()).unwrap();
        let mismatch = check(&changed).unwrap_err();
        assert_eq!(mismatch, RestoreError::ReceiptBindingMismatch);
        assert!(!format!("{replay:?} {mismatch:?} {mismatch}").contains("-sentinel"));
    });
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());

    let stored_summary = sql(&dest, |conn| {
        conn.query_row("SELECT summary FROM restore_receipts", [], |row| {
            row.get::<_, Vec<u8>>(0)
        })
    });
    for (binding, bytes) in [
        (vec![0; 31], stored_summary),
        (
            original.receipt_binding().to_vec(),
            b"summary-sentinel".to_vec(),
        ),
    ] {
        sql(&dest, |conn| {
            conn.execute(
                "UPDATE restore_receipts SET binding = ?1, summary = ?2",
                params![binding, bytes],
            )
        });
        let before = destination_state(&dest);
        let error = capture_restore_logs(|| check(&original)).unwrap_err();
        assert_eq!(error, RestoreError::ReceiptDamaged);
        assert!(!format!("{error:?} {error}").contains("-sentinel"));
        assert_eq!(destination_state(&dest), before);
        assert!(!watch.has_changed().unwrap());
    }
}

#[test]
fn restore_skip_refuses_placed_runs_and_rolls_back_if_its_audit_cannot_commit() {
    let (_root, dest) = rig("restore-skip-receipt", 179);
    let original = context(34, BTreeMap::new()).unwrap();
    let placed = RestoreSummaryBuilder::default().finish().unwrap();
    sql(&dest, |conn| {
        let tx = conn.unchecked_transaction()?;
        restore_receipt::insert(&tx, &original, &placed).unwrap();
        tx.commit()
    });
    let before = destination_rows(&dest);
    assert!(!dest.skip_restore_earlier_key(&original, None).unwrap());
    assert_eq!(
        dest.replay_restore_receipt(&original).unwrap(),
        Some(placed)
    );
    assert_eq!(destination_rows(&dest), before);

    sql(&dest, |conn| {
        conn.execute_batch(
            "DELETE FROM restore_receipts;
         CREATE TRIGGER reject_skip BEFORE INSERT ON audit_log
         WHEN NEW.credential_id = 'restore-key-use:skip'
         BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;",
        )
    });
    // SQLite counts attempted writes even after rollback. Compare persisted rows.
    let before = destination_rows(&dest);
    let writes = dest.subscribe_writes();
    assert_eq!(
        dest.skip_restore_earlier_key(&original, None),
        Err(RestoreError::Storage)
    );
    assert_eq!(dest.replay_restore_receipt(&original).unwrap(), None);
    assert_eq!(destination_rows(&dest), before);
    assert!(!writes.has_changed().unwrap());
}
