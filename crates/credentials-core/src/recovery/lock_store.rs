//! Fenced writes that keep the recovery lock file and the authenticated row in step.

use super::{append_audit_tx, EncryptedStore};
use crate::audit::{AlarmReason, AuditOp, AuditRecord};
use crate::recovery::lock_acceptance::{
    plan_lock_sync, LockAction, LockPeerSnapshot, LockSyncInput, LockSyncPlan, LockSyncResult,
};
use crate::recovery::lock_coverage::open_recovery_files;
use crate::recovery::lock_entry::VerifiedLockEntry;
use crate::recovery::lock_file::{read_lock_file, write_lock_file, LockRead};
use crate::recovery::lock_row::{
    delete_row_tx, read_row, remove_lock_files, write_row_tx, AcceptedLockEntry, LockSetActor,
    RecoveryLockError, RecoveryLockHealth, RecoveryLockRow,
};
use crate::recovery::{has_pending_recovery_key, read_recovery_key, RecoveryKey, RecoveryRowError};
use crate::store::StoreOpError;
use crate::MasterKey;
use claustrum_model::key::KeyId;
use rusqlite::Transaction;
use std::{io, path::Path};

enum Acceptance<'a> {
    Direct,
    Sync(&'a LockSyncPlan),
    Confirm(&'a RecoveryLockRow),
}

impl EncryptedStore {
    fn fenced_recovery_lock<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, RecoveryLockError>,
    ) -> Result<T, RecoveryLockError> {
        self.fenced_write_or_rollback(|tx| Ok(f(tx)))
            .map_err(RecoveryLockError::Store)?
    }

    pub fn read_recovery_lock(&self) -> Result<Option<RecoveryLockRow>, RecoveryLockError> {
        self.store
            .with_conn(|conn| Ok(read_row(conn, &self.key)))
            .map_err(RecoveryLockError::Store)?
    }

    /// Read facts for the health refresher. Use the same file checks as recovery status.
    pub fn recovery_lock_health(
        &self,
        data_dir: &Path,
    ) -> Result<RecoveryLockHealth, RecoveryRowError> {
        let snapshot = self
            .store
            .with_conn(|conn| {
                let read = || -> Result<_, RecoveryRowError> {
                    let tx = conn.unchecked_transaction()?;
                    let Some(row) = read_row(&tx, &self.key)? else {
                        return Ok(None);
                    };
                    let change_pending = has_pending_recovery_key(&tx)?;
                    let own = match read_recovery_key(&tx, &self.key) {
                        Ok(own) => own,
                        Err(RecoveryRowError::Unreadable) => None,
                        Err(error) => return Err(error),
                    };
                    Ok(Some((row, own, change_pending)))
                };
                Ok(read())
            })
            .map_err(StoreOpError::from)??;
        let Some((row, own, change_pending)) = snapshot else {
            return Ok(RecoveryLockHealth::default());
        };
        let files = open_recovery_files(
            data_dir,
            self.key_id(),
            own.as_ref(),
            change_pending,
            Some(&row),
        );
        Ok(RecoveryLockHealth {
            verdict: row.verdict.map(|verdict| verdict.reason),
            own_wrap_opens: files.own.is_some(),
            lock_file_opens: files.lock.is_some(),
        })
    }

    /// Keep a sync decision without changing the accepted entry or its account.
    /// The caller serializes recovery changes across reading and writing the row.
    pub fn write_recovery_lock(&self, row: &RecoveryLockRow) -> Result<(), RecoveryLockError> {
        self.fenced_recovery_lock(|tx| {
            let old = read_row(tx, &self.key)?;
            if old.as_ref() == Some(row) || (old.is_none() && row.is_empty()) {
                return Ok(());
            }
            if old
                .as_ref()
                .is_some_and(|old| old.account_id != row.account_id)
                || old.as_ref().and_then(|old| old.accepted.as_ref()) != row.accepted.as_ref()
            {
                return Err(RecoveryLockError::InvalidState);
            }
            for entry in [&row.waiting, &row.prepared].into_iter().flatten() {
                entry
                    .validate(&row.account_id)
                    .map_err(|_| RecoveryLockError::InvalidState)?;
            }
            write_row_tx(tx, &self.key, row)
        })
    }

    /// Synchronize after admission, the account drop/check and the pending/own-key checks.
    /// The caller holds the recovery change lock until the reply has been computed.
    pub fn sync_recovery_lock(
        &self,
        data_dir: &Path,
        input: LockSyncInput<'_>,
        own_key: Option<&RecoveryKey>,
        peers: &LockPeerSnapshot<'_>,
    ) -> Result<LockSyncResult, RecoveryLockError> {
        if !crate::valid_ulid(input.account_id) {
            return Err(RecoveryLockError::InvalidState);
        }
        let old = self.repair_recovery_lock_row(data_dir, Some(input.account_id))?;
        let plan = plan_lock_sync(&input, own_key, old.as_ref(), peers)
            .map_err(|_| RecoveryLockError::InvalidState)?;
        let row = if plan.action == LockAction::AcceptNewest {
            let entry = plan
                .newest
                .as_ref()
                .ok_or(RecoveryLockError::InvalidState)?;
            self.commit_recovery_lock_with(
                data_dir,
                entry,
                LockSetActor::Engram,
                Acceptance::Sync(&plan),
                write_lock_file,
            )?
        } else {
            let mut row = old.unwrap_or_else(|| RecoveryLockRow::new(input.account_id));
            row.waiting = match &plan.action {
                LockAction::Wait(entry) => Some(entry.clone()),
                _ => None,
            };
            row.verdict.clone_from(&plan.verdict);
            row.prepared.clone_from(&plan.prepared);
            row.peer_contradicts_accepted = plan.peer_contradicts_accepted;
            self.write_recovery_lock(&row)?;
            row
        };
        let files = open_recovery_files(data_dir, self.key_id(), own_key, false, Some(&row));
        Ok(LockSyncResult {
            state: plan.state(files.lock.is_some()),
            opens_with: files.opens_with(),
            add: plan.add,
        })
    }

    /// Publish for a validated entry the caller has decided to accept. Do not call
    /// this for an entry that still needs a decision. Serialize recovery changes
    /// until any repair after a failed commit has also finished.
    pub fn accept_recovery_lock(
        &self,
        data_dir: &Path,
        entry: &VerifiedLockEntry,
        actor: LockSetActor<'_>,
    ) -> Result<(), RecoveryLockError> {
        self.accept_recovery_lock_with(data_dir, entry, actor, write_lock_file)
    }

    /// Accept an approved entry only while the authenticated row used to check
    /// the approval still matches the row in the write transaction.
    pub fn accept_waiting_recovery_lock(
        &self,
        data_dir: &Path,
        row: &RecoveryLockRow,
        entry: &VerifiedLockEntry,
        actor: &str,
    ) -> Result<(), RecoveryLockError> {
        self.commit_recovery_lock_with(
            data_dir,
            entry,
            LockSetActor::Person(actor),
            Acceptance::Confirm(row),
            write_lock_file,
        )
        .map(drop)
    }

    fn accept_recovery_lock_with(
        &self,
        data_dir: &Path,
        entry: &VerifiedLockEntry,
        actor: LockSetActor<'_>,
        publish: impl FnOnce(&Path, &VerifiedLockEntry, &MasterKey) -> io::Result<[u8; 32]>,
    ) -> Result<(), RecoveryLockError> {
        self.commit_recovery_lock_with(data_dir, entry, actor, Acceptance::Direct, publish)
            .map(drop)
    }

    fn commit_recovery_lock_with(
        &self,
        data_dir: &Path,
        entry: &VerifiedLockEntry,
        actor: LockSetActor<'_>,
        acceptance: Acceptance<'_>,
        publish: impl FnOnce(&Path, &VerifiedLockEntry, &MasterKey) -> io::Result<[u8; 32]>,
    ) -> Result<RecoveryLockRow, RecoveryLockError> {
        let mut publishing = false;
        let result = self.fenced_recovery_lock(|tx| {
            let old = read_row(tx, &self.key)?;
            if matches!(acceptance, Acceptance::Confirm(expected)
                if old.as_ref() != Some(expected) || expected.waiting.as_ref() != Some(entry.entry()))
            {
                return Err(RecoveryLockError::InvalidState);
            }
            let mut row = old
                .clone()
                .unwrap_or_else(|| RecoveryLockRow::new(entry.account_id()));
            if row.account_id != entry.account_id() {
                return Err(RecoveryLockError::InvalidState);
            }
            let entry_sha256 = entry.link().body_sha256;
            let replacing = if let Some(accepted) = row
                .accepted
                .as_mut()
                .filter(|a| a.entry_sha256 == entry_sha256)
            {
                if !matches_digest(data_dir, self.key_id(), &accepted.file_sha256)? {
                    publishing = true;
                    accepted.file_sha256 = publish(data_dir, entry, &self.key)?;
                }
                false
            } else {
                publishing = true;
                let file_sha256 = publish(data_dir, entry, &self.key)?;
                row.accepted = Some(AcceptedLockEntry {
                    entry: entry.entry().clone(),
                    recovery_key_id: entry.recovery_key_id().to_owned(),
                    entry_sha256,
                    file_sha256,
                });
                row.prepared = None;
                true
            };
            row.waiting = None;
            row.verdict = None;
            row.peer_contradicts_accepted = false;
            if let Acceptance::Sync(plan) = acceptance {
                row.prepared.clone_from(&plan.prepared);
            }
            if old.as_ref() != Some(&row) {
                write_row_tx(tx, &self.key, &row)?;
            }
            if replacing {
                let (actor, alarm) = match actor {
                    LockSetActor::Engram => ("reserved:engram", None),
                    LockSetActor::Person(actor) => (actor, Some(AlarmReason::AdminWrite)),
                };
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &AuditRecord {
                        op: AuditOp::RecoveryLockSet,
                        credential_id: None,
                        payload_hash: Some(entry.recovery_key_id().to_owned()),
                        actor: actor.to_owned(),
                        alarm,
                    },
                )?;
            }
            Ok(row)
        });
        if result.is_err() && publishing {
            // Read the committed state again. It, not the failed attempt, decides
            // which file should exist. Retry on the next call if repair fails too.
            let _ = self.repair_recovery_lock(data_dir);
        }
        result
    }

    /// Bring the lock files back into agreement with the committed row, without
    /// changing the decision about which recovery key can open the vault.
    pub fn repair_recovery_lock(&self, data_dir: &Path) -> Result<(), RecoveryLockError> {
        self.repair_recovery_lock_row(data_dir, None).map(drop)
    }

    fn repair_recovery_lock_row(
        &self,
        data_dir: &Path,
        account_id: Option<&str>,
    ) -> Result<Option<RecoveryLockRow>, RecoveryLockError> {
        self.fenced_recovery_lock(|tx| {
            let Some(mut row) = read_row(tx, &self.key)? else {
                remove_lock_files(data_dir, true)?;
                return Ok(None);
            };
            if account_id.is_some_and(|id| id != row.account_id) {
                return Err(RecoveryLockError::InvalidState);
            }
            let Some(accepted) = row.accepted.as_mut() else {
                remove_lock_files(data_dir, true)?;
                return Ok(Some(row));
            };
            remove_lock_files(data_dir, false)?;
            if matches_digest(data_dir, self.key_id(), &accepted.file_sha256)? {
                return Ok(Some(row));
            }
            let entry = accepted
                .verified(&row.account_id)
                .map_err(|_| RecoveryLockError::InvalidState)?;
            accepted.file_sha256 = write_lock_file(data_dir, &entry, &self.key)?;
            write_row_tx(tx, &self.key, &row)?;
            Ok(Some(row))
        })
    }

    /// Drop state belonging to a different account. Call only when the local
    /// account is verified and before repairing lock files for that account.
    pub fn drop_recovery_lock_for_other_account(
        &self,
        data_dir: &Path,
        verified_account_id: &str,
    ) -> Result<(), RecoveryLockError> {
        if !crate::valid_ulid(verified_account_id) {
            return Err(RecoveryLockError::InvalidState);
        }
        self.fenced_recovery_lock(|tx| {
            if read_row(tx, &self.key)?.is_some_and(|row| row.account_id != verified_account_id) {
                remove_lock_files(data_dir, true)?;
                delete_row_tx(tx)?;
            }
            Ok(())
        })
    }
}

fn matches_digest(data_dir: &Path, key_id: KeyId, sha256: &[u8; 32]) -> io::Result<bool> {
    Ok(
        matches!(read_lock_file(data_dir, key_id)?, LockRead::Present(file) if file.sha256() == *sha256),
    )
}

#[cfg(test)]
#[path = "lock_store_tests.rs"]
mod tests;
