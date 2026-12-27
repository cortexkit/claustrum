use super::*;
use crate::{
    audit::{AuditCtx, AuditOp},
    test_support::open_ready_sqlite,
};
use rusqlite::{
    hooks::{Action, AuthAction, AuthContext, Authorization},
    ErrorCode,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};

const FIRST: &str = "apikey:a-first";
const SECOND: &str = "apikey:b-second";

fn fixture(root: &Path, source: EncryptedStore, dest: &EncryptedStore) -> WorkingCopy {
    put_key(&source, FIRST, CredentialKind::ApiKey, "active", PAYLOAD);
    put_key(&source, SECOND, CredentialKind::ApiKey, "active", PAYLOAD);
    sql(&source, |conn| {
        conn.execute(
            "UPDATE credentials SET this_computer_only=1 WHERE credential_id=?1",
            [SECOND],
        )
    });
    // The first row must also have a real outgoing sync item to roll back.
    assert_eq!(
        sql(dest, |conn| conn
            .execute("UPDATE sync_state SET ever_published = 1", [])),
        1
    );
    WorkingCopy::from_source(root, source)
}

fn assert_no_rollback_effects(dest: &EncryptedStore, before: &RowsByTable) {
    let after = destination_rows(dest);
    assert!(after.keys().eq(before.keys()));
    for (name, values) in before {
        assert!(
            after[name] == *values,
            "restore changed {name} despite rollback"
        );
    }
    assert_eq!(dest.verify_audit_chain().unwrap(), None);
}

fn assert_first_insert_completed(tx: &Transaction<'_>, id: &str) {
    assert_eq!(id, SECOND);
    for query in [
        "SELECT credential_id FROM credentials",
        "SELECT name FROM sync_owned_items",
        "SELECT credential_id FROM audit_log WHERE op='restore_item'",
    ] {
        let values = tx
            .prepare(query)
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(values, [FIRST]);
    }
    assert_eq!(
        tx.query_row("SELECT count(*) FROM restore_receipts", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
}

fn reopen_and_retry(
    path: &Path,
    copy: &WorkingCopy,
    request: &RestoreRunContext,
    before: &RowsByTable,
    checked: &RestoreReport,
) {
    let reopened = EncryptedStore::open_for_recovery(
        open_ready_sqlite(&descriptor(path)).unwrap(),
        crate::MasterKey::from_bytes([172; 32]),
    )
    .unwrap();
    let watch = reopened.subscribe_writes();
    assert_no_rollback_effects(&reopened, before);
    assert!(!watch.has_changed().unwrap());

    let report = copy.run(&reopened, request, RestoreMode::Apply).unwrap();
    assert_eq!(&report, checked);
    assert_eq!(
        report
            .summary
            .count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
        2
    );
    assert_eq!(destination_state(&reopened).3, 1);
    assert_eq!(reopened.verify_audit_chain().unwrap(), None);
    assert!(watch.has_changed().unwrap());
    for id in [FIRST, SECOND] {
        assert!(reopened.get(id).unwrap().payload.expose() == PAYLOAD);
        assert_eq!(reopened.is_this_computer_only(id).unwrap(), id == SECOND);
    }
    assert_eq!(destination_rows(&reopened)["sync_owned_items"].len(), 1);
}

#[derive(Clone, Copy)]
enum Fault {
    Audit,
    Mark,
    Read,
    ChangedClassification,
    Commit,
}

fn run_late_fault(fault: Fault) {
    let (root, source) = rig("restore-rollback-source", 171);
    let (dest_root, dest) = rig("restore-rollback-dest", 172);
    let path = dest_root.join("store.db");
    let request = context(5, BTreeMap::new()).unwrap();
    let copy = fixture(root.path(), source, &dest);
    let checked = copy.check(&dest, &request).unwrap();
    assert_eq!(
        checked
            .summary
            .count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
        2
    );
    install_trigger(&dest, fault);
    let before = destination_rows(&dest);
    let before_fence = destination_state(&dest).1;
    let watch = dest.subscribe_writes();
    let witnessed = Arc::new(AtomicBool::new(false));
    let armed = Arc::new(AtomicBool::new(false));
    let competing_writer = match fault {
        Fault::Commit => {
            let conn = Connection::open(&path).unwrap();
            conn.busy_timeout(std::time::Duration::ZERO).unwrap();
            Some(conn)
        }
        _ => None,
    };
    match fault {
        Fault::Audit => (),
        Fault::Mark => dest
            .with_raw_writer_mut(|conn| {
                watch_mark_refusal(conn, Arc::clone(&armed), Arc::clone(&witnessed));
                Ok(())
            })
            .unwrap(),
        Fault::Read | Fault::ChangedClassification => {
            let armed = Arc::clone(&armed);
            let witnessed = Arc::clone(&witnessed);
            *dest
                .restore_test_hooks
                .configure_source_reader
                .lock()
                .unwrap() = Some(Box::new(move |conn| {
                fault_source_reread(conn, fault, armed, witnessed);
            }));
        }
        Fault::Commit => dest
            .with_raw_writer_mut(|conn| {
                fail_commit(conn, Arc::clone(&armed), Arc::clone(&witnessed));
                Ok(())
            })
            .unwrap(),
    }
    *dest
        .restore_test_hooks
        .before_later_key_reread
        .lock()
        .unwrap() = Some(Box::new({
        let witnessed = Arc::clone(&witnessed);
        move |tx, id| {
            assert_first_insert_completed(tx, id);
            if let Some(competing_writer) = competing_writer {
                assert_eq!(
                    competing_writer
                        .execute_batch("BEGIN IMMEDIATE")
                        .unwrap_err()
                        .sqlite_error_code(),
                    Some(ErrorCode::DatabaseBusy)
                );
            }
            if matches!(fault, Fault::Audit) {
                witnessed.store(true, Ordering::SeqCst);
            }
            armed.store(true, Ordering::SeqCst);
        }
    }));

    let result = capture_restore_logs(|| copy.run(&dest, &request, RestoreMode::Apply));
    assert_eq!(result, Err(RestoreError::Storage));
    assert!(
        witnessed.load(Ordering::SeqCst),
        "did not reach the late failure"
    );
    assert_eq!(destination_state(&dest).1, before_fence);
    assert_no_rollback_effects(&dest, &before);
    assert!(!watch.has_changed().unwrap());
    drop(dest);
    reopen_and_retry(&path, &copy, &request, &before, &checked);
}

fn install_trigger(dest: &EncryptedStore, fault: Fault) {
    let statement = match fault {
        Fault::Audit => format!(
            "CREATE TEMP TRIGGER fail_restore_audit BEFORE INSERT ON main.audit_log
             WHEN NEW.op='restore_item' AND NEW.credential_id='{SECOND}'
             BEGIN SELECT RAISE(ABORT, 'diagnostic-sentinel'); END;"
        ),
        // The name is free when classified. Occupy it in sync only after the new
        // credential has been written, so the real mark helper refuses it as published.
        Fault::Mark => format!(
            "CREATE TEMP TRIGGER reserve_sync_name AFTER INSERT ON main.credentials
             WHEN NEW.credential_id='{SECOND}' BEGIN
                 INSERT INTO sync_owned_items (item_id, domain, name, version, created_at_ms, envelope)
                 VALUES ('late-restore-test', 'credential', NEW.credential_id, 1, 1, X'00');
             END;"
        ),
        _ => return,
    };
    sql(dest, |conn| conn.execute_batch(&statement));
}

fn watch_mark_refusal(conn: &mut Connection, armed: Arc<AtomicBool>, witnessed: Arc<AtomicBool>) {
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if armed.load(Ordering::SeqCst)
            && matches!(
                ctx.action,
                AuthAction::Read {
                    table_name: "sync_state",
                    column_name: "ever_published"
                }
            )
        {
            witnessed.store(true, Ordering::SeqCst);
        }
        Authorization::Allow
    }))
    .unwrap();
}

fn fault_source_reread(
    conn: &mut Connection,
    fault: Fault,
    armed: Arc<AtomicBool>,
    witnessed: Arc<AtomicBool>,
) {
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if armed.load(Ordering::SeqCst)
            && matches!(
                ctx.action,
                AuthAction::Read {
                    table_name: "credentials",
                    column_name: "state"
                }
            )
        {
            witnessed.store(true, Ordering::SeqCst);
            return match fault {
                Fault::Read => Authorization::Deny,
                // SQLite supplies NULL rather than failing the query. The same row
                // is no longer an active candidate when classified a second time.
                Fault::ChangedClassification => Authorization::Ignore,
                _ => unreachable!(),
            };
        }
        Authorization::Allow
    }))
    .unwrap();
}

fn fail_commit(conn: &mut Connection, armed: Arc<AtomicBool>, witnessed: Arc<AtomicBool>) {
    let inserted = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&inserted);
    let record_inserts = Arc::clone(&armed);
    conn.update_hook(Some(move |op, _db: &str, table: &str, _row_id| {
        if record_inserts.load(Ordering::SeqCst)
            && op == Action::SQLITE_INSERT
            && matches!(table, "credentials" | "audit_log" | "restore_receipts")
        {
            seen.lock().unwrap().push(table.to_owned());
        }
    }))
    .unwrap();
    conn.commit_hook(Some(move || {
        if !armed.swap(false, Ordering::SeqCst) {
            return false;
        }
        // Armed after the first complete insert. The second row, its mark and
        // creation audits, and the receipt must all reach SQLite before it refuses commit.
        witnessed.store(
            inserted.lock().unwrap().as_slice()
                == ["credentials", "audit_log", "audit_log", "restore_receipts"],
            Ordering::SeqCst,
        );
        true
    }))
    .unwrap();
}

#[test]
fn late_audit_failure_rolls_back_before_reopen_and_retry() {
    run_late_fault(Fault::Audit);
}

#[test]
fn late_inner_local_only_mark_refusal_rolls_back_before_reopen_and_retry() {
    run_late_fault(Fault::Mark);
}

#[test]
fn late_source_reread_failure_rolls_back_before_reopen_and_retry() {
    run_late_fault(Fault::Read);
}

#[test]
fn changed_source_classification_rolls_back_before_reopen_and_retry() {
    run_late_fault(Fault::ChangedClassification);
}

#[test]
fn commit_failure_after_inserts_and_receipt_rolls_back_before_reopen_and_retry() {
    run_late_fault(Fault::Commit);
}

#[test]
fn receipt_replay_distinguishes_miss_hit_mismatch_and_damage() {
    let (root, source) = rig("receipt-replay-source", 171);
    let (_dest_root, dest) = rig("receipt-replay-dest", 172);
    let request = context(5, BTreeMap::new()).unwrap();
    let copy = fixture(root.path(), source, &dest);

    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();
    assert_eq!(dest.replay_restore_receipt(&request), Ok(None));
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());

    let committed = copy.run(&dest, &request, RestoreMode::Apply).unwrap();
    assert!(!committed.replay);
    assert_eq!(
        committed
            .summary
            .count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
        2
    );
    fs::remove_file(&copy.db).unwrap();
    dest.remove_audited(FIRST, AuditCtx::admin(AuditOp::Remove))
        .unwrap();

    let watch = dest.subscribe_writes();
    let after_removal = destination_state(&dest);
    assert_eq!(
        dest.replay_restore_receipt(&request),
        Ok(Some(committed.summary))
    );
    assert!(dest.get(FIRST).is_err());

    let changed = context(6, BTreeMap::new()).unwrap();
    assert_eq!(
        dest.replay_restore_receipt(&changed),
        Err(RestoreError::ReceiptBindingMismatch)
    );
    assert_eq!(destination_state(&dest), after_removal);
    assert!(!watch.has_changed().unwrap());

    assert_eq!(
        sql(&dest, |conn| conn
            .execute("UPDATE restore_receipts SET summary = x'00'", [])),
        1
    );
    let after_damage = destination_state(&dest);
    assert_eq!(
        dest.replay_restore_receipt(&request),
        Err(RestoreError::ReceiptDamaged)
    );
    assert_eq!(destination_state(&dest), after_damage);
    assert!(!watch.has_changed().unwrap());
}

#[test]
fn receipt_replay_redacts_storage_read_failure() {
    let (_root, dest) = rig("receipt-read-failure-dest", 172);
    let request = context(5, BTreeMap::new()).unwrap();
    let before = destination_state(&dest);
    let watch = dest.subscribe_writes();

    dest.with_raw_writer_mut(|conn| {
        conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Read {
                table_name: "restore_receipts",
                ..
            } => Authorization::Deny,
            _ => Authorization::Allow,
        }))
    })
    .unwrap();
    let error = capture_restore_logs(|| dest.replay_restore_receipt(&request)).unwrap_err();
    assert_eq!(error, RestoreError::Storage);
    assert_eq!(error.to_string(), "restore storage failed");
    assert!(std::error::Error::source(&error).is_none());

    dest.clear_writer_authorizer().unwrap();
    assert_eq!(dest.replay_restore_receipt(&request), Ok(None));
    assert_eq!(destination_state(&dest), before);
    assert!(!watch.has_changed().unwrap());
}

#[test]
fn newer_epoch_after_classification_fences_apply_before_any_insert() {
    let (root, source) = rig("restore-fenced-source", 171);
    let (dest_root, dest) = rig("restore-fenced-dest", 172);
    let path = dest_root.join("store.db");
    let request = context(5, BTreeMap::new()).unwrap();
    let copy = fixture(root.path(), source, &dest);
    let checked = copy.check(&dest, &request).unwrap();
    assert_eq!(
        checked
            .summary
            .count(RestoreItemType::StaticKey, RestoreOutcome::Restored, None),
        2
    );
    let before = destination_rows(&dest);
    let before_changes = destination_state(&dest).0;
    let watch = dest.subscribe_writes();
    assert!(!dest.is_fenced_out());
    let newer = i64::try_from(dest.store.epoch() + 1).unwrap();
    let competing_writer = Mutex::new(Connection::open(&path).unwrap());
    let expected = checked.summary.clone();
    dest.set_restore_after_classification_hook(move |_, summary| {
        assert_eq!(summary, &expected);
        // Model the database left behind by a newer lease holder. The real store
        // must reject this epoch before invoking the restore write transaction body.
        assert_eq!(
            competing_writer
                .lock()
                .unwrap()
                .execute("UPDATE cortexkit_fence SET epoch=?1 WHERE id=0", [newer])
                .unwrap(),
            1
        );
    });
    assert_eq!(
        copy.run(&dest, &request, RestoreMode::Apply),
        Err(RestoreError::Storage)
    );
    let after = destination_state(&dest);
    assert!(dest.is_fenced_out());
    assert_eq!(after.0, before_changes);
    assert_eq!(after.1, [newer]);
    assert_no_rollback_effects(&dest, &before);
    assert!(!watch.has_changed().unwrap());
    drop(dest);
    reopen_and_retry(&path, &copy, &request, &before, &checked);
}
