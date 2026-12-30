use super::*;
use crate::{
    audit::{AuditOp, AuditRecord, RecoveryTransferApproverRoute},
    recovery::{recover::RecoveryPreflight, RecoveryKey, RecoveryRowError},
    recovery_transfer::{CardBinding, Endpoint, Statement},
    store::taxonomy_tests::rig,
    MasterKey,
};
use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;

const SEED: u8 = 63;
const END: u64 = 10_000;
const APPROVER_KEY: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const GIVING_MACHINE: &str = "33333333333333333333333333333333";

fn descriptor(dir: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: crate::contract::MODULE_ID.into(),
        storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    }
}

fn reopen(dir: &Path) -> EncryptedStore {
    let sqlite = open_sqlite(&descriptor(dir)).unwrap();
    EncryptedStore::open(sqlite, MasterKey::from_bytes([SEED; 32])).unwrap()
}

fn withdrawal(id: u32) -> RecoveryTransferWithdrawal {
    RecoveryTransferWithdrawal {
        request_id: format!("{id:032x}"),
        request_sha256: format!("{id:064x}"),
        expires_at_ms: END,
    }
}

fn progress(id: u32) -> RecoveryTransferProgress {
    RecoveryTransferProgress {
        request_id: format!("{id:032x}"),
        boot_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
        recovery_key_id: "cccccccccccccccccccccccccccccccc".into(),
        state: RecoveryTransferProgressState::Requesting,
        expires_at_ms: END,
        code: None,
    }
}

#[test]
fn withdrawal_writes_match_the_entire_obligation_and_preserve_interleaved_entries() {
    use RecoveryTransferWithdrawalError::Conflict;
    let (_dir, store) = rig("transfer-withdrawal-interleaved", SEED);
    let a = withdrawal(1);
    let b = withdrawal(2);
    store.insert_recovery_transfer_withdrawal(&a).unwrap();
    let stale = store.recovery_transfer_withdrawals().unwrap();
    store.insert_recovery_transfer_withdrawal(&b).unwrap();
    store.insert_recovery_transfer_withdrawal(&a).unwrap();
    assert_eq!(
        store.recovery_transfer_withdrawals().unwrap(),
        [a.clone(), b.clone()]
    );

    let different_digest = RecoveryTransferWithdrawal {
        request_sha256: b.request_sha256.clone(),
        ..a.clone()
    };
    let different_end = RecoveryTransferWithdrawal {
        expires_at_ms: END + 1,
        ..a.clone()
    };
    for different in [&different_digest, &different_end] {
        assert!(matches!(
            store.insert_recovery_transfer_withdrawal(different),
            Err(Conflict)
        ));
        assert!(!store
            .remove_recovery_transfer_withdrawal(different)
            .unwrap());
    }
    assert!(store.remove_recovery_transfer_withdrawal(&a).unwrap());
    store
        .insert_recovery_transfer_withdrawal(&different_digest)
        .unwrap();
    assert!(!store
        .remove_recovery_transfer_withdrawal(&stale[0])
        .unwrap());
    assert_eq!(
        store.recovery_transfer_withdrawals().unwrap(),
        [b.clone(), different_digest.clone()]
    );
    assert!(store.remove_recovery_transfer_withdrawal(&b).unwrap());
    assert!(store
        .remove_recovery_transfer_withdrawal(&different_digest)
        .unwrap());
    assert_eq!(
        store
            .with_raw_conn(|conn| read_setting(conn, WITHDRAWALS_SETTING))
            .unwrap(),
        None
    );
}

#[test]
fn withdrawal_set_accepts_sixty_four_and_refuses_the_next_distinct_id() {
    let (_dir, store) = rig("transfer-withdrawal-capacity", SEED);
    let accepted: Vec<_> = (0..64).map(withdrawal).collect();
    for entry in &accepted {
        store.insert_recovery_transfer_withdrawal(entry).unwrap();
    }
    store
        .insert_recovery_transfer_withdrawal(&accepted[0])
        .unwrap();
    let next = withdrawal(64);
    assert!(matches!(
        store.insert_recovery_transfer_withdrawal(&next),
        Err(RecoveryTransferWithdrawalError::Capacity)
    ));
    assert_eq!(store.recovery_transfer_withdrawals().unwrap(), accepted);
    assert!(store
        .remove_recovery_transfer_withdrawal(&accepted[0])
        .unwrap());
    store.insert_recovery_transfer_withdrawal(&next).unwrap();
    assert_eq!(
        store.recovery_transfer_withdrawals().unwrap().last(),
        Some(&next)
    );
}

#[test]
fn only_a_start_can_replace_progress_and_late_updates_leave_the_new_attempt_alone() {
    use RecoveryTransferProgressState::*;
    let (_dir, store) = rig("transfer-progress-interleaved", SEED);
    let a = progress(1);
    let b = progress(2);
    assert!(!store
        .update_recovery_transfer_progress(&a.request_id, Committing, END, None)
        .unwrap());
    store.start_recovery_transfer_progress(&a).unwrap();
    assert!(store
        .update_recovery_transfer_progress(&a.request_id, Cancelled, END, None)
        .unwrap());
    store.start_recovery_transfer_progress(&b).unwrap();
    assert!(!store
        .update_recovery_transfer_progress(
            &a.request_id,
            Failed,
            END,
            Some(RecoveryTransferProgressCode::Peer(RefusalCode::StoreError))
        )
        .unwrap());
    assert_eq!(store.recovery_transfer_progress().unwrap(), Some(b.clone()));
    assert!(store
        .update_recovery_transfer_progress(&b.request_id, Committing, END - 50, None)
        .unwrap());
    let code = Some(RecoveryTransferProgressCode::Peer(RefusalCode::StoreError));
    assert!(store
        .update_recovery_transfer_progress(&b.request_id, Failed, END - 50, code)
        .unwrap());
    assert_eq!(
        store.recovery_transfer_progress().unwrap(),
        Some(RecoveryTransferProgress {
            state: Failed,
            expires_at_ms: END - 50,
            code,
            ..b
        })
    );
}

#[test]
fn snapshot_and_ordinary_reopen_keep_only_public_transfer_bookkeeping() {
    let (dir, store) = rig("transfer-bookkeeping-snapshot", SEED);
    let entry = withdrawal(1);
    let saved = progress(2);
    store.insert_recovery_transfer_withdrawal(&entry).unwrap();
    store.start_recovery_transfer_progress(&saved).unwrap();
    let tip = store.audit_tip().unwrap();
    let snapshot = dir.join("snapshot.db");
    store
        .with_raw_conn(|conn| conn.execute("VACUUM INTO ?1", [snapshot.to_str().unwrap()]))
        .unwrap();
    let copy = crate::usable::open_store_read_only(&snapshot).unwrap();
    let read = |name| -> serde_json::Value {
        serde_json::from_str(&read_setting(&copy, name).unwrap().unwrap()).unwrap()
    };
    assert_eq!(
        read("recovery.transfer_withdrawals"),
        json!([{
            "request_id": entry.request_id, "request_sha256": entry.request_sha256, "expires_at_ms": END,
        }])
    );
    assert_eq!(
        read("recovery.transfer_progress"),
        json!({
            "request_id": saved.request_id, "boot_id": saved.boot_id, "recovery_key_id": saved.recovery_key_id,
            "state": "requesting", "expires_at_ms": END,
        })
    );

    drop(store);
    let reopened = reopen(&dir);
    assert_eq!(reopened.recovery_transfer_withdrawals().unwrap(), [entry]);
    assert_eq!(reopened.recovery_transfer_progress().unwrap(), Some(saved));
    assert_eq!(reopened.audit_tip().unwrap(), tip);
}

#[test]
fn recovering_with_fleet_reset_discards_both_settings_in_its_transaction() {
    let (dir, store) = rig("transfer-bookkeeping-recover", SEED);
    let entry = withdrawal(1);
    let saved = progress(2);
    store.insert_recovery_transfer_withdrawal(&entry).unwrap();
    store.start_recovery_transfer_progress(&saved).unwrap();
    let unrelated = "recovery.unrelated";
    store
        .fenced_write(|tx| write_setting_tx(tx, unrelated, "kept"))
        .unwrap();

    let rolled_back: Result<(), RecoveryRowError> = store.with_recovery_transaction(|tx| {
        tx.reset_fleet_records(1)?;
        Err(RecoveryRowError::MissingPending)
    });
    assert!(matches!(rolled_back, Err(RecoveryRowError::MissingPending)));
    assert_eq!(store.recovery_transfer_withdrawals().unwrap(), [entry]);
    assert_eq!(store.recovery_transfer_progress().unwrap(), Some(saved));

    let key = RecoveryKey::new([67; 32]);
    store
        .publish_recovery_wrap(&dir.canonicalize().unwrap(), &key)
        .unwrap();
    drop(store);
    let (recovered, _, _) = RecoveryPreflight::open(&descriptor(&dir))
        .unwrap()
        .authenticate(key)
        .unwrap()
        .commit()
        .unwrap();
    recovered
        .with_raw_conn(|conn| {
            assert_eq!(read_setting(conn, WITHDRAWALS_SETTING)?, None);
            assert_eq!(read_setting(conn, PROGRESS_SETTING)?, None);
            assert_eq!(read_setting(conn, unrelated)?.as_deref(), Some("kept"));
            Ok(())
        })
        .unwrap();
}

#[test]
fn transfer_settings_do_not_qualify_as_a_never_used_store() {
    let (dir, store) = rig("transfer-bookkeeping-not-unused", SEED);
    let unused = || crate::store::vault_never_held_anything(&dir);
    assert!(unused());
    let entry = withdrawal(1);
    store.insert_recovery_transfer_withdrawal(&entry).unwrap();
    assert!(!unused());
    assert!(store.remove_recovery_transfer_withdrawal(&entry).unwrap());
    assert!(unused());
    store
        .start_recovery_transfer_progress(&progress(1))
        .unwrap();
    assert!(!unused());
}

#[test]
fn a_stale_writer_cannot_change_transfer_bookkeeping_or_append_approval() {
    let (_dir, store) = rig("transfer-stale-writer", SEED);
    let first = withdrawal(1);
    let saved = progress(1);
    store.insert_recovery_transfer_withdrawal(&first).unwrap();
    store.start_recovery_transfer_progress(&saved).unwrap();
    let tip = store.audit_tip().unwrap();
    store
        .with_raw_conn(|conn| conn.execute("UPDATE cortexkit_fence SET epoch = epoch + 1", []))
        .unwrap();
    assert!(matches!(
        store.insert_recovery_transfer_withdrawal(&withdrawal(2)),
        Err(RecoveryTransferWithdrawalError::Store(_))
    ));
    assert!(store.remove_recovery_transfer_withdrawal(&first).is_err());
    assert!(store
        .start_recovery_transfer_progress(&progress(2))
        .is_err());
    assert!(store
        .update_recovery_transfer_progress(
            &saved.request_id,
            RecoveryTransferProgressState::Committing,
            END,
            None
        )
        .is_err());
    assert!(store
        .append_recovery_transfer_approved(
            &statement(),
            "card",
            RecoveryTransferApproverRoute::Phone,
            APPROVER_KEY
        )
        .is_err());
    assert!(store.is_fenced_out());
    assert_eq!(store.recovery_transfer_withdrawals().unwrap(), [first]);
    assert_eq!(store.recovery_transfer_progress().unwrap(), Some(saved));
    assert_eq!(store.audit_tip().unwrap(), tip);
}

fn statement() -> Statement {
    CardBinding {
        request_id: "11111111111111111111111111111111",
        sender: &Endpoint {
            computer: "fed-computer:22222222222222222222222222222222".into(),
            machine_id: GIVING_MACHINE.into(),
            name: "Giving computer".into(),
        },
        receiver: &Endpoint {
            computer: "fed-computer:44444444444444444444444444444444".into(),
            machine_id: "55555555555555555555555555555555".into(),
            name: "Receiving computer".into(),
        },
        fleet_id: "66666666666666666666666666666666",
        recovery_key_id: "77777777777777777777777777777777",
        receive_key_sha256: &"88".repeat(32),
        request_sha256: &"99".repeat(32),
    }
    .build(1, END)
    .unwrap()
}

#[test]
fn approval_audit_rollback_or_lost_result_leaves_zero_or_one_row_and_an_intact_chain() {
    let statement = statement();
    for (label, route, route_text, rollback) in [
        (
            "rolled-back",
            RecoveryTransferApproverRoute::Phone,
            "phone",
            true,
        ),
        (
            "lost-result-phone",
            RecoveryTransferApproverRoute::Phone,
            "phone",
            false,
        ),
        (
            "lost-result-desktop",
            RecoveryTransferApproverRoute::LocalDesktop,
            "local_desktop",
            false,
        ),
    ] {
        let (dir, store) = rig(label, SEED);
        let preceding = store
            .append_audit(&AuditRecord {
                op: AuditOp::RecoveryKeyExported,
                credential_id: None,
                payload_hash: None,
                actor: "vault".into(),
                alarm: None,
            })
            .unwrap();
        if rollback {
            store
                .with_raw_conn(|conn| {
                    conn.execute_batch(
                        "CREATE TRIGGER reject_transfer_append AFTER INSERT ON audit_log
                 WHEN NEW.op = 'recovery_key_transfer_approved'
                 BEGIN SELECT RAISE(ABORT, 'transfer append rolled back'); END;",
                    )
                })
                .unwrap();
        }

        let append = || -> Result<(), String> {
            store
                .append_recovery_transfer_approved(&statement, "a|b", route, APPROVER_KEY)
                .map_err(|error| error.to_string())?;
            // Simulate the receiver of the append result losing it after commit.
            Err("append result lost".into())
        };
        let error = append().unwrap_err();
        if rollback {
            assert!(error.contains("transfer append rolled back"), "{error}");
        } else {
            assert_eq!(error, "append result lost");
        }

        drop(store);
        let reopened = reopen(&dir);
        assert_eq!(reopened.verify_audit_chain().unwrap(), None);
        let rows = reopened.read_audit(None).unwrap();
        assert_eq!(rows.len(), 1 + usize::from(!rollback));
        assert_eq!(rows[0], preceding);
        if let Some(row) = rows.get(1) {
            assert_eq!(row.op, "recovery_key_transfer_approved");
            assert_eq!(row.actor, "vault");
            assert!(row.alarm);
            assert_eq!(row.alarm_reason.as_deref(), Some("admin_write"));
            assert_eq!(row.prev_mac, preceding.entry_mac);
            assert_eq!(
                row.payload_hash,
                Some(format!("{:x}", Sha256::digest(statement.bytes())))
            );
            assert_eq!(
                row.credential_id,
                Some(format!(
                    concat!(
                        "recovery-transfer|fed-computer:44444444444444444444444444444444|",
                        "55555555555555555555555555555555|77777777777777777777777777777777|",
                        "11111111111111111111111111111111|YXxi|{}|{}"
                    ),
                    route_text, APPROVER_KEY
                ))
            );
        }
    }
}

#[test]
fn transfer_approval_audit_waits_for_the_writer_and_refuses_a_stale_generation() {
    use crate::recovery_transfer::RefusalCode;

    let (_dir, store) = rig("transfer-audit-generation", SEED);
    store.fleet_name_current(&"01".repeat(16)).unwrap();
    let original = store.recovery_transfer_generation().unwrap();
    let statement = statement();
    let append = |generation| {
        store
            .append_recovery_transfer_approved_while_live(
                &statement,
                "guarded-card",
                RecoveryTransferApproverRoute::Phone,
                APPROVER_KEY,
                generation,
                || Ok(()),
            )
            .unwrap()
    };

    std::thread::scope(|scope| {
        let (entered, waiting) = std::sync::mpsc::channel();
        let mut append_task = None;
        store
            .fenced_write(|tx| {
                append_task = Some(scope.spawn(move || {
                    entered.send(()).unwrap();
                    append(original)
                }));
                waiting.recv().unwrap();
                crate::store::federation_store::write_setting_tx(
                    tx,
                    crate::store::fleet_store::CURRENT_FLEET_SETTING,
                    &"02".repeat(16),
                )
            })
            .unwrap();
        assert_eq!(
            append_task.unwrap().join().unwrap().unwrap_err(),
            RefusalCode::TransferBindingChanged
        );
    });
    assert!(store
        .read_audit(None)
        .unwrap()
        .iter()
        .all(|row| row.op != "recovery_key_transfer_approved"));
    assert!(append(store.recovery_transfer_generation().unwrap()).is_ok());
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn transfer_approval_audit_refuses_a_replaced_desktop_key() {
    use crate::{recovery_transfer::RefusalCode, store::approver_key::NewApproverKey};

    let (_dir, store) = rig("transfer-audit-desktop-key", SEED);
    let register = |scalar| {
        let held = store
            .keep_approver_key(
                GIVING_MACHINE,
                NewApproverKey::from_scalar_for_test(&[scalar; 32]),
            )
            .unwrap();
        store
            .with_raw_conn(|conn| {
                conn.execute(
                    "INSERT INTO fleet_desktop_key (singleton, public_key) VALUES (1, ?1)",
                    [&held.public_key],
                )
            })
            .unwrap();
        held.fingerprint
    };
    let old = register(1);
    store.delete_approver_key(1).unwrap();
    let replacement = register(2);
    assert_ne!(old, replacement);

    let before = store.read_audit(None).unwrap();
    let statement = statement();
    let generation = store.recovery_transfer_generation().unwrap();
    let append = |fingerprint: &str| {
        store
            .append_recovery_transfer_approved_while_live(
                &statement,
                "guarded-card",
                RecoveryTransferApproverRoute::LocalDesktop,
                fingerprint,
                generation,
                || Ok(()),
            )
            .unwrap()
    };
    let refused = append(&old);
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert_eq!(refused.unwrap_err(), RefusalCode::TransferApprovalInvalid);
    assert_eq!(
        append(&replacement).unwrap().op,
        "recovery_key_transfer_approved"
    );
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn transfer_approval_audit_honors_the_before_append_refusal() {
    use crate::recovery_transfer::RefusalCode;

    let (_dir, store) = rig("transfer-audit-callback", SEED);
    let before = store.read_audit(None).unwrap();
    let statement = statement();
    let generation = store.recovery_transfer_generation().unwrap();
    let append = |check| {
        store
            .append_recovery_transfer_approved_while_live(
                &statement,
                "guarded-card",
                RecoveryTransferApproverRoute::Phone,
                APPROVER_KEY,
                generation,
                || check,
            )
            .unwrap()
    };
    let refused = append(Err(RefusalCode::TransferExpired));
    assert_eq!(store.read_audit(None).unwrap(), before);
    assert_eq!(refused.unwrap_err(), RefusalCode::TransferExpired);
    assert_eq!(append(Ok(())).unwrap().op, "recovery_key_transfer_approved");
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}
