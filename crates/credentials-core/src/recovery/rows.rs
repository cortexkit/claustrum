//! Name-bound storage for kept and in-flight recovery keys.

use super::{
    lock_entry::LockEntry,
    lock_row::{read_row, write_row_tx, LockVerdictReason, RecoveryLockError},
    recovery_key_id, write_wrap_file, RecoveryKey, ENTROPY_BYTES,
};
use crate::audit::{AlarmReason, AuditCtx, AuditEntry, AuditOp, AuditRecord};
use crate::envelope::{self, RecordBinding};
use crate::store::{append_audit_tx, StoreOpError};
use crate::MasterKey;
use cortexkit_store::StoreError;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};
use std::{fmt, path::Path};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(crate) const RECOVERY_KEY_ROW: &str = "recovery_key";
pub(crate) const RECOVERY_KEY_PENDING_ROW: &str = "recovery_key_pending";
/// For code that only has to notice a change of the kept or the pending key.
pub(crate) const WATCHED_KEY_ROWS: [&str; 2] = [RECOVERY_KEY_ROW, RECOVERY_KEY_PENDING_ROW];

/// A pending change's on-disk op byte, preserved across interrupted changes.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryChange {
    Created = 1,
    Replaced = 2,
    Imported = 3,
}

impl RecoveryChange {
    fn from_byte(byte: u8) -> Result<Self, RecoveryRowError> {
        match byte {
            1 => Ok(Self::Created),
            2 => Ok(Self::Replaced),
            3 => Ok(Self::Imported),
            _ => Err(RecoveryRowError::Unreadable),
        }
    }

    fn audit_op(self) -> AuditOp {
        match self {
            Self::Created => AuditOp::RecoveryKeyCreated,
            Self::Replaced => AuditOp::RecoveryKeyReplaced,
            Self::Imported => AuditOp::RecoveryKeyImported,
        }
    }
}

/// The sealed pending row after opening and checking its op byte and length.
pub struct PendingRecoveryKey {
    pub change: RecoveryChange,
    pub key: RecoveryKey,
}

/// Who performed an audited recovery-key operation.
#[derive(Clone, Copy)]
pub enum RecoveryChangeActor {
    OfflineCli,
    Vault,
    AlfonsoDesktop,
    RouteAdmin,
}

impl RecoveryChangeActor {
    fn audit_context(self, op: AuditOp) -> AuditCtx<'static> {
        let admin = AuditCtx::admin(op);
        match self {
            Self::OfflineCli => admin,
            Self::Vault => AuditCtx {
                actor: "vault",
                ..admin
            },
            Self::AlfonsoDesktop => AuditCtx {
                actor: "operator_app:alfonso-desktop",
                ..admin
            },
            Self::RouteAdmin => AuditCtx {
                actor: "route-admin",
                ..admin
            },
        }
    }
}

/// The kind of a file already sealed for the pending key.
#[derive(Clone, Copy)]
pub enum RecoveryFileKind {
    Passkey,
    Password,
}

/// Audit events that do not themselves keep a new recovery key.
/// The writer computes the public identifier; callers cannot supply an arbitrary payload.
pub enum RecoveryAudit<'a> {
    Exported {
        key: &'a RecoveryKey,
        actor: RecoveryChangeActor,
    },
    /// A passkey file was sealed but has not yet been returned to the caller.
    PasskeyExported {
        key: &'a RecoveryKey,
        actor: &'a str,
    },
    Used,
    DerivedKeyServed(&'a RecoveryKey),
    RestoreKeyServed(RestoreKeyAudit),
}

pub struct RestoreKeyAudit {
    key_id: String,
    use_kind: RestoreKeyUse,
}

impl RestoreKeyAudit {
    pub fn new(key: &RecoveryKey, use_kind: RestoreKeyUse) -> Self {
        Self {
            key_id: recovery_key_id(key),
            use_kind,
        }
    }
}

#[derive(Clone, Copy)]
pub enum RestoreKeyUse {
    Try,
    List,
    Backup,
    Run,
}

impl RestoreKeyUse {
    fn audit_selector(self) -> &'static str {
        match self {
            Self::Try => "restore-key-use:try",
            Self::List => "restore-key-use:list",
            Self::Backup => "restore-key-use:backup",
            Self::Run => "restore-key-use:run",
        }
    }
}

#[derive(Debug)]
pub enum RecoveryRowError {
    Unreadable,
    MissingPending,
    Seal,
    FleetRevokeIntegrity,
    Store(StoreOpError),
}

impl fmt::Display for RecoveryRowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => f.write_str("recovery key row is unreadable"),
            Self::MissingPending => f.write_str("no pending recovery key change"),
            Self::Seal => f.write_str("cannot seal recovery key row"),
            Self::FleetRevokeIntegrity => f.write_str("store_integrity"),
            Self::Store(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for RecoveryRowError {}

impl From<StoreOpError> for RecoveryRowError {
    fn from(error: StoreOpError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for RecoveryRowError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(StoreError::Backend(error.to_string()).into())
    }
}

impl From<RecoveryLockError> for RecoveryRowError {
    fn from(error: RecoveryLockError) -> Self {
        Self::Store(StoreOpError::Store(error.to_string()))
    }
}

/// Check for a kept key without opening it, as status and create/replace preflight do.
pub fn has_recovery_key(conn: &Connection) -> Result<bool, RecoveryRowError> {
    row_exists(conn, RECOVERY_KEY_ROW)
}

/// Check for unfinished work without opening the row, including when its envelope is damaged.
/// Release and change preflights check this before looking for a kept key.
pub fn has_pending_recovery_key(conn: &Connection) -> Result<bool, RecoveryRowError> {
    row_exists(conn, RECOVERY_KEY_PENDING_ROW)
}

fn row_exists(conn: &Connection, name: &str) -> Result<bool, RecoveryRowError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM vault_secrets WHERE name = ?1)",
        [name],
        |r| r.get(0),
    )?)
}

/// Open the kept key for recovery preflight, heal, export or rotation.
/// An absent row is not an unreadable row. This works on a read-only connection.
pub fn read_recovery_key(
    conn: &Connection,
    master_key: &MasterKey,
) -> Result<Option<RecoveryKey>, RecoveryRowError> {
    read_sealed(conn, RECOVERY_KEY_ROW)?
        .map(|blob| open_recovery_key(master_key, &blob))
        .transpose()
}

fn open_recovery_key(master_key: &MasterKey, blob: &[u8]) -> Result<RecoveryKey, RecoveryRowError> {
    let plain = open_row(master_key, RECOVERY_KEY_ROW, blob)?;
    let bytes = plain
        .as_slice()
        .try_into()
        .map_err(|_| RecoveryRowError::Unreadable)?;
    Ok(RecoveryKey::new(bytes))
}

/// Comparison data for the confirmed row, without exposing sealed bytes or key material.
#[derive(PartialEq, Eq)]
pub enum ConfirmedRecoveryKeyState {
    NoKey,
    Readable(String),
    Unreadable([u8; 32]),
}

pub(crate) fn confirmed_recovery_key_state(
    conn: &Connection,
    master_key: &MasterKey,
) -> Result<ConfirmedRecoveryKeyState, RecoveryRowError> {
    let Some(blob) = read_sealed(conn, RECOVERY_KEY_ROW)? else {
        return Ok(ConfirmedRecoveryKeyState::NoKey);
    };
    match open_recovery_key(master_key, &blob) {
        Ok(key) => Ok(ConfirmedRecoveryKeyState::Readable(recovery_key_id(&key))),
        Err(RecoveryRowError::Unreadable) => Ok(ConfirmedRecoveryKeyState::Unreadable(
            Sha256::digest(blob).into(),
        )),
        Err(error) => Err(error),
    }
}

/// Open the pending change for heal or read-only recovery preflight, preserving its op byte.
/// A present but malformed row is an error, not an absent change.
pub fn read_pending_recovery_key(
    conn: &Connection,
    master_key: &MasterKey,
) -> Result<Option<PendingRecoveryKey>, RecoveryRowError> {
    read_secret(conn, master_key, RECOVERY_KEY_PENDING_ROW)?
        .map(|plain| {
            let (op, bytes) = plain.split_first().ok_or(RecoveryRowError::Unreadable)?;
            let change = RecoveryChange::from_byte(*op)?;
            let bytes = bytes.try_into().map_err(|_| RecoveryRowError::Unreadable)?;
            Ok(PendingRecoveryKey {
                change,
                key: RecoveryKey::new(bytes),
            })
        })
        .transpose()
}

fn read_secret(
    conn: &Connection,
    master_key: &MasterKey,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, RecoveryRowError> {
    read_sealed(conn, name)?
        .map(|blob| open_row(master_key, name, &blob))
        .transpose()
}

fn read_sealed(conn: &Connection, name: &str) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT envelope FROM vault_secrets WHERE name = ?1",
        [name],
        |r| r.get(0),
    )
    .optional()
}

fn open_row(
    master_key: &MasterKey,
    name: &str,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>, RecoveryRowError> {
    envelope::open(master_key, blob, &binding(name)).map_err(|_| RecoveryRowError::Unreadable)
}

/// Replace the confirmed row's envelope without sealing it, so tests can model row damage.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn overwrite_confirmed_recovery_envelope_for_test(
    conn: &Connection,
    envelope: &[u8],
) -> rusqlite::Result<usize> {
    conn.execute(
        "UPDATE vault_secrets SET envelope = ?1 WHERE name = ?2",
        params![envelope, RECOVERY_KEY_ROW],
    )
}

fn binding(name: &str) -> RecordBinding<'_> {
    RecordBinding {
        credential_id: name,
        record_version: 0,
    }
}

pub(super) fn write_secret_tx(
    tx: &Transaction<'_>,
    master_key: &MasterKey,
    name: &str,
    plaintext: &[u8],
) -> Result<(), RecoveryRowError> {
    let sealed = envelope::seal(master_key, plaintext, &binding(name))
        .map_err(|_| RecoveryRowError::Seal)?;
    tx.execute(
        "INSERT INTO vault_secrets (name, key_id, envelope) VALUES (?1, ?2, ?3) \
         ON CONFLICT(name) DO UPDATE SET key_id = excluded.key_id, envelope = excluded.envelope",
        params![name, master_key.key_id().to_hex(), sealed],
    )?;
    Ok(())
}

/// Recovery writes within an existing fenced transaction. Dropping this view does not commit it.
pub struct RecoveryTransaction<'tx, 'conn> {
    tx: &'tx Transaction<'conn>,
    master_key: &'tx MasterKey,
    audit_key: &'tx [u8; 32],
}

impl<'tx, 'conn> RecoveryTransaction<'tx, 'conn> {
    pub(crate) fn new(
        tx: &'tx Transaction<'conn>,
        master_key: &'tx MasterKey,
        audit_key: &'tx [u8; 32],
    ) -> Self {
        Self {
            tx,
            master_key,
            audit_key,
        }
    }

    pub(crate) fn reset_fleet_records(&self, restored_at_ms: i64) -> Result<(), RecoveryRowError> {
        crate::store::fleet_records::discard_for_recovery(self.tx, restored_at_ms).map_err(|error| {
            if matches!(&error, rusqlite::Error::FromSqlConversionFailure(_, _, cause)
                if matches!(cause.downcast_ref::<RecoveryRowError>(), Some(RecoveryRowError::FleetRevokeIntegrity)))
            {
                RecoveryRowError::FleetRevokeIntegrity
            } else {
                error.into()
            }
        })
    }

    pub(crate) fn discard_approver_key(&self) -> Result<(), RecoveryRowError> {
        Ok(crate::store::approver_key::discard_for_recovery(self.tx)?)
    }

    /// Stage a create, replace or import before publishing its master-key wrap.
    pub fn stage_pending(
        &self,
        change: RecoveryChange,
        key: &RecoveryKey,
    ) -> Result<(), RecoveryRowError> {
        let mut plain = Zeroizing::new([0; 1 + ENTROPY_BYTES]);
        plain[0] = change as u8;
        plain[1..].copy_from_slice(key.expose());
        write_secret_tx(
            self.tx,
            self.master_key,
            RECOVERY_KEY_PENDING_ROW,
            plain.as_slice(),
        )
    }

    /// Finish create, replace, import or heal after the wrap is known to open under the pending key.
    /// Read the op from the sealed row, not from caller input.
    pub fn confirm_pending(&self, actor: RecoveryChangeActor) -> Result<(), RecoveryRowError> {
        self.confirm_pending_with_files(actor, &[])
    }

    pub(crate) fn confirm_pending_with_files(
        &self,
        actor: RecoveryChangeActor,
        files: &[RecoveryFileKind],
    ) -> Result<(), RecoveryRowError> {
        let pending = read_pending_recovery_key(self.tx, self.master_key)?
            .ok_or(RecoveryRowError::MissingPending)?;
        self.write_kept_key(pending.change, &pending.key)?;
        self.discard_pending()?;
        self.audit_kept_key(pending.change, actor, &pending.key)?;
        for file in files {
            let op = match file {
                RecoveryFileKind::Passkey => AuditOp::RecoveryKeyPasskeyExported,
                RecoveryFileKind::Password => AuditOp::RecoveryKeyExported,
            };
            self.append_record(actor.audit_context(op), Some(recovery_key_id(&pending.key)))?;
        }
        Ok(())
    }

    /// Delete pending state during heal, explicit repair, or recovery. Never open it first:
    /// recovery can resolve even a damaged pending row after opening the folder's wrap.
    pub fn discard_pending(&self) -> Result<(), RecoveryRowError> {
        self.tx.execute(
            "DELETE FROM vault_secrets WHERE name = ?1",
            [RECOVERY_KEY_PENDING_ROW],
        )?;
        Ok(())
    }

    pub(crate) fn repair_pending(
        &self,
        data_dir: &Path,
        actor: RecoveryChangeActor,
    ) -> Result<(), RecoveryRowError> {
        if !has_pending_recovery_key(self.tx)? {
            return Ok(());
        }
        // Keep the wrap write inside the fenced transaction so a stale writer cannot
        // overwrite the new writer's wrap. Make it durable before deleting pending state.
        match read_recovery_key(self.tx, self.master_key) {
            Ok(Some(confirmed)) => write_wrap_file(data_dir, &confirmed, self.master_key)
                .map_err(|error| StoreOpError::Store(error.to_string()))?,
            Ok(None) | Err(RecoveryRowError::Unreadable) => (),
            Err(error) => return Err(error),
        }
        self.discard_pending()?;
        self.append_record(
            actor.audit_context(AuditOp::RecoveryKeyChangeDiscarded),
            None,
        )?;
        Ok(())
    }

    /// Adopt the key that opened a restored wrap and audit the adoption. The recovery caller
    /// can append `RecoveryAudit::Used` and discard pending state in the same transaction.
    pub fn keep_key(
        &self,
        change: RecoveryChange,
        actor: RecoveryChangeActor,
        key: &RecoveryKey,
    ) -> Result<(), RecoveryRowError> {
        self.write_kept_key(change, key)?;
        self.audit_kept_key(change, actor, key)?;
        Ok(())
    }

    fn write_kept_key(
        &self,
        change: RecoveryChange,
        key: &RecoveryKey,
    ) -> Result<(), RecoveryRowError> {
        if let Some(mut row) = read_row(self.tx, self.master_key)? {
            let old = match read_recovery_key(self.tx, self.master_key) {
                Ok(old) => old,
                // Recovery can adopt the entered key even if the old row is damaged.
                Err(RecoveryRowError::Unreadable) => None,
                Err(error) => return Err(error),
            };
            if !old
                .as_ref()
                .is_some_and(|old| bool::from(old.expose().ct_eq(key.expose())))
            {
                let accepted = row
                    .accepted
                    .as_ref()
                    .map(|entry| entry.verified(&row.account_id))
                    .transpose()
                    .map_err(|_| RecoveryLockError::InvalidState)?;
                // Only the confirmed old key can sign this link. Once the new key
                // replaces it, there is no way to make the signature again.
                let prepared = match (change, accepted.as_ref(), old.as_ref()) {
                    (
                        RecoveryChange::Replaced | RecoveryChange::Imported,
                        Some(entry),
                        Some(old),
                    ) if entry.held_by(old) && !entry.held_by(key) => Some(
                        LockEntry::build(&row.account_id, key, Some(entry), Some(old))
                            .map_err(|_| RecoveryLockError::InvalidState)?,
                    ),
                    _ => None,
                };
                let clear_verdict = row.verdict.as_ref().is_some_and(|verdict| {
                    matches!(
                        verdict.reason,
                        LockVerdictReason::OwnKeyDiffers | LockVerdictReason::PeerDiffers
                    )
                });
                if prepared != row.prepared || clear_verdict {
                    row.prepared = prepared;
                    if clear_verdict {
                        row.verdict = None;
                    }
                    write_row_tx(self.tx, self.master_key, &row)?;
                }
            }
        }
        write_secret_tx(self.tx, self.master_key, RECOVERY_KEY_ROW, key.expose())
    }

    /// Record an export, recovery attempt or derived-key release before proceeding.
    /// No path or key bytes become audit fields.
    pub fn append_audit(&self, event: RecoveryAudit<'_>) -> Result<AuditEntry, RecoveryRowError> {
        let (ctx, id) = match event {
            RecoveryAudit::Exported { key, actor } => (
                actor.audit_context(AuditOp::RecoveryKeyExported),
                recovery_key_id(key),
            ),
            RecoveryAudit::PasskeyExported { key, actor } => (
                AuditCtx {
                    op: AuditOp::RecoveryKeyPasskeyExported,
                    actor,
                    alarm: Some(AlarmReason::AdminWrite),
                },
                recovery_key_id(key),
            ),
            RecoveryAudit::Used => (
                AuditCtx::admin(AuditOp::RecoveryUsed),
                self.master_key.key_id().to_hex(),
            ),
            RecoveryAudit::DerivedKeyServed(key) => (
                AuditCtx {
                    op: AuditOp::RecoveryDerivedKeyServed,
                    actor: "reserved:engram",
                    alarm: None,
                },
                recovery_key_id(key),
            ),
            RecoveryAudit::RestoreKeyServed(RestoreKeyAudit { key_id, use_kind }) => {
                return Ok(append_audit_tx(
                    self.tx,
                    self.audit_key,
                    &AuditRecord {
                        op: AuditOp::RestoreKeyServed,
                        credential_id: Some(use_kind.audit_selector().into()),
                        payload_hash: Some(key_id),
                        actor: "reserved:engram".into(),
                        alarm: None,
                    },
                )?);
            }
        };
        self.append_record(ctx, Some(id))
    }

    fn audit_kept_key(
        &self,
        change: RecoveryChange,
        actor: RecoveryChangeActor,
        key: &RecoveryKey,
    ) -> Result<AuditEntry, RecoveryRowError> {
        self.append_record(
            actor.audit_context(change.audit_op()),
            Some(recovery_key_id(key)),
        )
    }

    fn append_record(
        &self,
        ctx: AuditCtx<'_>,
        id: Option<String>,
    ) -> Result<AuditEntry, RecoveryRowError> {
        Ok(append_audit_tx(
            self.tx,
            self.audit_key,
            &AuditRecord {
                op: ctx.op,
                credential_id: None,
                payload_hash: id,
                actor: ctx.actor.into(),
                alarm: ctx.alarm,
            },
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::{
        lock_entry::VerifiedLockEntry,
        lock_row::{LockSetActor, LockVerdict},
        lock_vectors_test::self_signed_body,
        status_lines,
    };
    use crate::store::{verify_audit_chain_read_only, EncryptedStore, AUDIT_KEY_SECRET_NAME};
    use crate::test_support::open_ready_sqlite;
    use crate::test_support::TestTempDir;
    use crate::usable::{open_store_read_only, read_db_key_id_read_only};
    use cortexkit_store::{Isolation, SqliteStore, StorageBackend, StorageDescriptor};
    use std::path::PathBuf;

    const ACCOUNT: &str = "01K00000000000000000000080";

    struct Fixture {
        _root: TestTempDir,
        path: PathBuf,
        key: MasterKey,
    }

    impl Fixture {
        fn master_key() -> MasterKey {
            MasterKey::from_bytes([0x51; 32])
        }

        fn new(test: &str) -> Self {
            let root = TestTempDir::new(format!("ck-recovery-rows-{test}-{}", std::process::id()));
            let path = root.canonicalize().unwrap().join("store.db");
            Self {
                _root: root,
                path,
                key: Self::master_key(),
            }
        }

        fn open_sqlite(&self) -> SqliteStore {
            open_ready_sqlite(&StorageDescriptor {
                module_id: crate::contract::MODULE_ID.into(),
                storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
                isolation: Isolation::Module,
                backend: StorageBackend::Sqlite {
                    path: self.path.to_string_lossy().into_owned(),
                },
            })
            .unwrap()
        }

        fn open_store(&self) -> EncryptedStore {
            let store = self.open_sqlite();
            EncryptedStore::migrate(&store).unwrap();
            EncryptedStore::open(store, Self::master_key()).unwrap()
        }

        fn read_only(&self) -> Connection {
            open_store_read_only(&self.path).unwrap()
        }
    }

    fn sealed_row(conn: &Connection, name: &str) -> (String, Vec<u8>) {
        conn.query_row(
            "SELECT key_id, envelope FROM vault_secrets WHERE name = ?1",
            [name],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    }

    fn stage_and_confirm(store: &EncryptedStore, change: RecoveryChange, key: &RecoveryKey) {
        store.stage_recovery_key(change, key).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::Vault)
            .unwrap();
    }

    fn accept_lock(
        fixture: &Fixture,
        store: &EncryptedStore,
        entry: &LockEntry,
    ) -> VerifiedLockEntry {
        let accepted = entry.validate(ACCOUNT).unwrap();
        store
            .accept_recovery_lock(
                fixture.path.parent().unwrap(),
                &accepted,
                LockSetActor::Engram,
            )
            .unwrap();
        accepted
    }

    #[test]
    fn lock_key_change_replace_and_import_prepare_a_link_signed_by_the_old_key() {
        for (change, adopt) in [
            (RecoveryChange::Replaced, false),
            (RecoveryChange::Imported, false),
            (RecoveryChange::Imported, true),
        ] {
            let fixture = Fixture::new("prepare-next-lock");
            let store = fixture.open_store();
            let old = RecoveryKey::new([0x61; 32]);
            let new = RecoveryKey::new([0x62; 32]);
            stage_and_confirm(&store, RecoveryChange::Created, &old);
            let accepted = accept_lock(
                &fixture,
                &store,
                &LockEntry::build(ACCOUNT, &old, None, None).unwrap(),
            );

            if adopt {
                store
                    .with_recovery_transaction(|tx| {
                        tx.keep_key(change, RecoveryChangeActor::OfflineCli, &new)
                    })
                    .unwrap();
            } else {
                stage_and_confirm(&store, change, &new);
            }

            let row = store.read_recovery_lock().unwrap().unwrap();
            assert_eq!(row.accepted.unwrap().entry, *accepted.entry());
            let prepared = row.prepared.unwrap().validate(ACCOUNT).unwrap();
            assert_eq!(prepared.recovery_key_id(), recovery_key_id(&new));
            assert!(prepared.held_by(&new));
            assert!(prepared.verify_previous(&accepted));
            assert!(store.confirmed_recovery_key_matches(&new).unwrap());
            assert!(!store.confirmed_recovery_key_matches(&old).unwrap());
            assert!(!has_pending_recovery_key(&fixture.read_only()).unwrap());
        }
    }

    #[test]
    fn lock_key_change_drops_prepared_if_only_the_old_id_matches() {
        let fixture = Fixture::new("different-lock-signer");
        let store = fixture.open_store();
        let old = RecoveryKey::new([0x63; 32]);
        let foreign = RecoveryKey::new([0x64; 32]);
        let new = RecoveryKey::new([0x65; 32]);
        stage_and_confirm(&store, RecoveryChange::Created, &old);
        let unrelated = LockEntry::build(ACCOUNT, &foreign, None, None).unwrap();
        let mut body: serde_json::Value = serde_json::from_slice(&unrelated.body_bytes()).unwrap();
        body["recovery_key_id"] = recovery_key_id(&old).into();
        let entry = self_signed_body(&foreign, &serde_jcs::to_vec(&body).unwrap());
        let accepted = accept_lock(&fixture, &store, &entry);
        assert_eq!(accepted.recovery_key_id(), recovery_key_id(&old));
        assert!(!accepted.held_by(&old));
        let mut row = store.read_recovery_lock().unwrap().unwrap();
        row.prepared = Some(LockEntry::build(ACCOUNT, &old, None, None).unwrap());
        row.verdict = Some(LockVerdict {
            entry_sha256: accepted.link().body_sha256,
            reason: LockVerdictReason::OwnKeyDiffers,
        });
        store.write_recovery_lock(&row).unwrap();

        stage_and_confirm(&store, RecoveryChange::Replaced, &new);

        row.prepared = None;
        row.verdict = None;
        assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
    }

    #[test]
    fn lock_key_change_drops_the_prepared_entry_on_another_change_or_a_return() {
        let fixture = Fixture::new("drop-prepared-lock");
        let store = fixture.open_store();
        let first = RecoveryKey::new([0x66; 32]);
        let second = RecoveryKey::new([0x67; 32]);
        let third = RecoveryKey::new([0x68; 32]);
        stage_and_confirm(&store, RecoveryChange::Created, &first);
        let accepted = accept_lock(
            &fixture,
            &store,
            &LockEntry::build(ACCOUNT, &first, None, None).unwrap(),
        );
        stage_and_confirm(&store, RecoveryChange::Replaced, &second);
        let mut row = store.read_recovery_lock().unwrap().unwrap();
        assert!(row
            .prepared
            .as_ref()
            .unwrap()
            .validate(ACCOUNT)
            .unwrap()
            .verify_previous(&accepted));

        stage_and_confirm(&store, RecoveryChange::Replaced, &third);

        row.prepared = None;
        assert_eq!(store.read_recovery_lock().unwrap().as_ref(), Some(&row));
        row.prepared = Some(LockEntry::build(ACCOUNT, &third, None, None).unwrap());
        store.write_recovery_lock(&row).unwrap();
        store
            .with_recovery_transaction(|tx| {
                tx.keep_key(
                    RecoveryChange::Imported,
                    RecoveryChangeActor::OfflineCli,
                    &first,
                )
            })
            .unwrap();
        row.prepared = None;
        assert_eq!(store.read_recovery_lock().unwrap(), Some(row));
        assert!(store.confirmed_recovery_key_matches(&first).unwrap());
    }

    #[test]
    fn importing_the_kept_key_again_keeps_the_link_signed_by_the_replaced_one() {
        let fixture = Fixture::new("same-key-keeps-prepared");
        let store = fixture.open_store();
        let old = RecoveryKey::new([0x6b; 32]);
        let new = RecoveryKey::new([0x6c; 32]);
        stage_and_confirm(&store, RecoveryChange::Created, &old);
        accept_lock(
            &fixture,
            &store,
            &LockEntry::build(ACCOUNT, &old, None, None).unwrap(),
        );
        stage_and_confirm(&store, RecoveryChange::Replaced, &new);
        let before = store.read_recovery_lock().unwrap().unwrap();
        assert!(before.prepared.is_some());

        // The replaced key is gone, so this link couldn't be signed again.
        stage_and_confirm(&store, RecoveryChange::Imported, &new);

        assert_eq!(store.read_recovery_lock().unwrap(), Some(before));
    }

    #[test]
    fn lock_key_change_rolls_back_the_prepared_link_if_confirmation_fails() {
        let fixture = Fixture::new("prepared-rollback");
        let store = fixture.open_store();
        let old = RecoveryKey::new([0x69; 32]);
        let new = RecoveryKey::new([0x6a; 32]);
        stage_and_confirm(&store, RecoveryChange::Created, &old);
        accept_lock(
            &fixture,
            &store,
            &LockEntry::build(ACCOUNT, &old, None, None).unwrap(),
        );
        store
            .stage_recovery_key(RecoveryChange::Imported, &new)
            .unwrap();
        let before = store.read_recovery_lock().unwrap();
        let conn = Connection::open(&fixture.path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER reject_import BEFORE INSERT ON audit_log \
            WHEN NEW.op = 'recovery_key_imported' BEGIN SELECT RAISE(ABORT, 'reject import'); END;",
        )
        .unwrap();

        let result = store.confirm_recovery_key(RecoveryChangeActor::Vault);
        assert!(
            matches!(result, Err(RecoveryRowError::Store(error)) if error.to_string().contains("reject import"))
        );
        assert_eq!(store.read_recovery_lock().unwrap(), before);
        assert!(store.confirmed_recovery_key_matches(&old).unwrap());
        assert!(has_pending_recovery_key(&fixture.read_only()).unwrap());

        conn.execute_batch("DROP TRIGGER reject_import").unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::Vault)
            .unwrap();
        assert!(store
            .read_recovery_lock()
            .unwrap()
            .unwrap()
            .prepared
            .is_some());
        assert!(store.confirmed_recovery_key_matches(&new).unwrap());
    }

    #[test]
    fn confirm_reseals_the_exact_pending_key_under_its_new_binding() {
        let fixture = Fixture::new("confirm");
        let store = fixture.open_store();
        let conn = fixture.read_only();
        let key = RecoveryKey::new([0xa3; 32]);
        let pending_binding = RecordBinding {
            credential_id: RECOVERY_KEY_PENDING_ROW,
            record_version: 0,
        };
        let kept_binding = RecordBinding {
            credential_id: RECOVERY_KEY_ROW,
            record_version: 0,
        };
        assert!(read_recovery_key(&conn, &fixture.key).unwrap().is_none());
        assert!(read_pending_recovery_key(&conn, &fixture.key)
            .unwrap()
            .is_none());

        store
            .stage_recovery_key(RecoveryChange::Imported, &key)
            .unwrap();
        let (master_id, pending) = sealed_row(&conn, RECOVERY_KEY_PENDING_ROW);
        assert_eq!(master_id, fixture.key.key_id().to_hex());
        let plaintext = envelope::open(&fixture.key, &pending, &pending_binding).unwrap();
        assert_eq!(plaintext.len(), 33);
        assert_eq!(plaintext[0], 3);
        assert!(&plaintext[1..] == key.expose());
        assert!(envelope::open(&fixture.key, &pending, &kept_binding).is_err());
        assert!(!has_recovery_key(&conn).unwrap());

        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        assert!(!has_pending_recovery_key(&conn).unwrap());
        let (master_id, kept) = sealed_row(&conn, RECOVERY_KEY_ROW);
        assert_eq!(master_id, fixture.key.key_id().to_hex());
        let plaintext = envelope::open(&fixture.key, &kept, &kept_binding).unwrap();
        assert!(plaintext.as_slice() == key.expose());
        assert!(envelope::open(&fixture.key, &kept, &pending_binding).is_err());
        let audit = store.read_audit(Some(1)).unwrap();
        assert_eq!(audit[0].op, "recovery_key_imported");
    }

    #[test]
    fn desktop_confirmation_records_the_alfonso_desktop_actor() {
        let fixture = Fixture::new("desktop-confirm");
        let store = fixture.open_store();
        let key = RecoveryKey::new([0xab; 32]);
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store
            .publish_recovery_wrap(fixture.path.parent().unwrap(), &key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::AlfonsoDesktop)
            .unwrap();

        let audit = store.read_audit(Some(1)).unwrap();
        assert_eq!(audit[0].op, "recovery_key_created");
        assert_eq!(audit[0].actor, "operator_app:alfonso-desktop");
    }

    #[test]
    fn key_id_readers_select_only_the_audit_anchor_when_both_recovery_rows_exist() {
        let fixture = Fixture::new("anchor");
        let store = fixture.open_store();
        let key = RecoveryKey::new([0xa3; 32]);
        store
            .stage_recovery_key(RecoveryChange::Created, &key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &key)
            .unwrap();
        drop(store);

        let store = fixture.open_sqlite();
        let conn = fixture.read_only();
        // Distinct fingerprints ensure that either recovery row gives the wrong answer.
        store
            .with_conn_fenced(|tx| {
                for (name, id) in [
                    (RECOVERY_KEY_ROW, "0101010101010101"),
                    (RECOVERY_KEY_PENDING_ROW, "0202020202020202"),
                ] {
                    assert_eq!(
                        tx.execute(
                            "UPDATE vault_secrets SET key_id = ?1 WHERE name = ?2",
                            params![id, name]
                        )?,
                        1
                    );
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            EncryptedStore::read_db_key_id(&store).unwrap(),
            Some(fixture.key.key_id())
        );
        assert_eq!(read_db_key_id_read_only(&conn), Some(fixture.key.key_id()));
        store
            .with_conn_fenced(|tx| {
                tx.execute(
                    "DELETE FROM vault_secrets WHERE name = ?1",
                    [AUDIT_KEY_SECRET_NAME],
                )?;
                Ok(())
            })
            .unwrap();
        assert!(has_recovery_key(&conn).unwrap());
        assert!(has_pending_recovery_key(&conn).unwrap());
        assert_eq!(EncryptedStore::read_db_key_id(&store).unwrap(), None);
        assert_eq!(read_db_key_id_read_only(&conn), None);
    }

    #[test]
    fn confirmation_rolls_back_both_rows_if_audit_append_fails() {
        let fixture = Fixture::new("audit-failure");
        let sqlite = fixture.open_sqlite();
        EncryptedStore::migrate(&sqlite).unwrap();
        sqlite.with_conn_fenced(|tx| tx.execute_batch(
            "CREATE TRIGGER reject_replace_audit BEFORE INSERT ON audit_log \
             WHEN NEW.op = 'recovery_key_replaced' BEGIN SELECT RAISE(ABORT, 'test rejection'); END;",
        )).unwrap();
        let store = EncryptedStore::open(sqlite, Fixture::master_key()).unwrap();
        let conn = fixture.read_only();
        let old_key = RecoveryKey::new([2; 32]);
        let new_key = RecoveryKey::new([3; 32]);
        store
            .stage_recovery_key(RecoveryChange::Created, &old_key)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &new_key)
            .unwrap();
        let kept_before = sealed_row(&conn, RECOVERY_KEY_ROW);
        let pending_before = sealed_row(&conn, RECOVERY_KEY_PENDING_ROW);
        let audit_before = store.read_audit(None).unwrap();

        assert!(matches!(
            store.confirm_recovery_key(RecoveryChangeActor::OfflineCli),
            Err(RecoveryRowError::Store(_))
        ));
        assert!(sealed_row(&conn, RECOVERY_KEY_ROW) == kept_before);
        assert!(sealed_row(&conn, RECOVERY_KEY_PENDING_ROW) == pending_before);
        assert!(store.read_audit(None).unwrap() == audit_before);
    }

    #[test]
    fn failed_passkey_export_append_rolls_back_the_insert() {
        let fixture = Fixture::new("passkey-audit-failure");
        let sqlite = fixture.open_sqlite();
        EncryptedStore::migrate(&sqlite).unwrap();
        // A SQLite FAIL after the insert leaves the row in the transaction until rollback.
        sqlite
            .with_conn_fenced(|tx| {
                tx.execute_batch(
                    "CREATE TRIGGER reject_passkey_audit AFTER INSERT ON audit_log \
                     WHEN NEW.op = 'recovery_key_passkey_exported' \
                     BEGIN SELECT RAISE(FAIL, 'passkey audit rejected'); END;",
                )
            })
            .unwrap();
        let store = EncryptedStore::open(sqlite, Fixture::master_key()).unwrap();
        let key = RecoveryKey::new([0x45; 32]);
        let audit_before = store.read_audit(None).unwrap();

        let result = store.append_recovery_audit(RecoveryAudit::PasskeyExported {
            key: &key,
            actor: "operator_app:alfonso-desktop",
        });

        assert!(matches!(result, Err(RecoveryRowError::Store(error))
            if error.to_string().contains("passkey audit rejected")));
        assert!(store.read_audit(None).unwrap() == audit_before);
    }

    #[test]
    fn caller_commits_or_rolls_back_adoption_pending_deletion_and_recovery_audit_together() {
        let fixture = Fixture::new("composition");
        let store = fixture.open_store();
        let conn = fixture.read_only();
        let key = RecoveryKey::new([0xab; 32]);
        store
            .stage_recovery_key(RecoveryChange::Imported, &key)
            .unwrap();
        let pending = sealed_row(&conn, RECOVERY_KEY_PENDING_ROW);
        let audit_before = store.read_audit(None).unwrap();

        let adopt = |tx: &RecoveryTransaction<'_, '_>| {
            tx.append_audit(RecoveryAudit::Used)?;
            tx.discard_pending()?;
            tx.keep_key(
                RecoveryChange::Imported,
                RecoveryChangeActor::OfflineCli,
                &key,
            )
        };
        let refused = store.with_recovery_transaction(|tx| {
            adopt(tx)?;
            tx.confirm_pending(RecoveryChangeActor::Vault)
        });
        assert!(matches!(refused, Err(RecoveryRowError::MissingPending)));
        assert!(!has_recovery_key(&conn).unwrap());
        assert!(sealed_row(&conn, RECOVERY_KEY_PENDING_ROW) == pending);
        assert!(store.read_audit(None).unwrap() == audit_before);

        store.with_recovery_transaction(adopt).unwrap();
        assert!(!has_pending_recovery_key(&conn).unwrap());
        assert!(
            read_recovery_key(&conn, &fixture.key)
                .unwrap()
                .unwrap()
                .expose()
                == key.expose()
        );
        let audit = store.read_audit(Some(2)).unwrap();
        assert_eq!(
            audit.iter().map(|row| row.op.as_str()).collect::<Vec<_>>(),
            ["recovery_used", "recovery_key_imported"]
        );
    }

    #[test]
    fn malformed_pending_rows_remain_present_but_do_not_open() {
        let fixture = Fixture::new("malformed");
        let sqlite = fixture.open_sqlite();
        EncryptedStore::migrate(&sqlite).unwrap();
        let conn = fixture.read_only();
        for plain in [&[3; 32][..], &[0; 33], &[3; 34]] {
            sqlite
                .with_conn_fenced(|tx| {
                    write_secret_tx(tx, &fixture.key, RECOVERY_KEY_PENDING_ROW, plain).unwrap();
                    Ok(())
                })
                .unwrap();
            assert!(has_pending_recovery_key(&conn).unwrap());
            assert!(matches!(
                read_pending_recovery_key(&conn, &fixture.key),
                Err(RecoveryRowError::Unreadable)
            ));
        }
        let store = EncryptedStore::open(sqlite, Fixture::master_key()).unwrap();
        store.discard_pending_recovery_key().unwrap();
        assert!(!has_pending_recovery_key(&conn).unwrap());
    }

    #[test]
    fn verify_audit_accepts_recovery_ops_with_only_public_ids() {
        let fixture = Fixture::new("audit");
        let store = fixture.open_store();
        let first = RecoveryKey::new([0x16; 32]);
        let second = RecoveryKey::new([0x23; 32]);
        let imported = RecoveryKey::new([0x34; 32]);
        store
            .stage_recovery_key(RecoveryChange::Created, &first)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        store
            .append_recovery_audit(RecoveryAudit::Exported {
                key: &first,
                actor: RecoveryChangeActor::OfflineCli,
            })
            .unwrap();
        store
            .append_recovery_audit(RecoveryAudit::Exported {
                key: &first,
                actor: RecoveryChangeActor::RouteAdmin,
            })
            .unwrap();
        store
            .append_recovery_audit(RecoveryAudit::PasskeyExported {
                key: &first,
                actor: "operator_app:test-actor",
            })
            .unwrap();
        store
            .stage_recovery_key(RecoveryChange::Replaced, &second)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::Vault)
            .unwrap();
        store
            .stage_recovery_key(RecoveryChange::Imported, &imported)
            .unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();
        store.append_recovery_audit(RecoveryAudit::Used).unwrap();
        store
            .append_recovery_audit(RecoveryAudit::DerivedKeyServed(&imported))
            .unwrap();

        let rows = store.read_audit(None).unwrap();
        let first_id = recovery_key_id(&first);
        let second_id = recovery_key_id(&second);
        let imported_id = recovery_key_id(&imported);
        let master_id = fixture.key.key_id().to_hex();
        let expected = [
            (
                "recovery_key_created",
                &first_id,
                "offline-cli",
                Some("admin_write"),
            ),
            (
                "recovery_key_exported",
                &first_id,
                "offline-cli",
                Some("admin_write"),
            ),
            (
                "recovery_key_exported",
                &first_id,
                "route-admin",
                Some("admin_write"),
            ),
            (
                "recovery_key_passkey_exported",
                &first_id,
                "operator_app:test-actor",
                Some("admin_write"),
            ),
            (
                "recovery_key_replaced",
                &second_id,
                "vault",
                Some("admin_write"),
            ),
            (
                "recovery_key_imported",
                &imported_id,
                "offline-cli",
                Some("admin_write"),
            ),
            (
                "recovery_used",
                &master_id,
                "offline-cli",
                Some("admin_write"),
            ),
            (
                "recovery_derived_key_served",
                &imported_id,
                "reserved:engram",
                None,
            ),
        ];
        assert_eq!(rows.len(), expected.len());
        for (row, (op, id, actor, alarm)) in rows.iter().zip(expected) {
            assert!(row.op == op);
            assert!(row.credential_id.is_none());
            assert!(row.payload_hash.as_deref() == Some(id.as_str()));
            assert!(row.actor == actor);
            assert_eq!(row.alarm, alarm.is_some());
            assert!(row.alarm_reason.as_deref() == alarm);
        }
        assert_eq!(
            verify_audit_chain_read_only(&fixture.path, &fixture.key).unwrap(),
            None
        );
    }

    #[test]
    fn status_ignores_a_newer_passkey_export_id() {
        let fixture = Fixture::new("status-passkey-audit");
        let data_dir = fixture.path.parent().unwrap();
        let store = fixture.open_store();
        let kept = RecoveryKey::new([0x56; 32]);
        store
            .stage_recovery_key(RecoveryChange::Imported, &kept)
            .unwrap();
        store.publish_recovery_wrap(data_dir, &kept).unwrap();
        store
            .confirm_recovery_key(RecoveryChangeActor::OfflineCli)
            .unwrap();

        // A different export id makes a lookup that includes exports report the wrong key.
        let different = RecoveryKey::new([0x67; 32]);
        let kept_id = recovery_key_id(&kept);
        let export_id = recovery_key_id(&different);
        assert_ne!(kept_id, export_id);
        store
            .append_recovery_audit(RecoveryAudit::PasskeyExported {
                key: &different,
                actor: "operator_app:alfonso-desktop",
            })
            .unwrap();
        let audit = store.read_audit(None).unwrap();
        let last = audit.last().unwrap();
        assert_eq!(last.op, "recovery_key_passkey_exported");
        assert!(last.payload_hash.as_deref() == Some(export_id.as_str()));

        assert_eq!(
            status_lines(data_dir).unwrap(),
            [format!("recovery key id {kept_id}")]
        );
    }
}
