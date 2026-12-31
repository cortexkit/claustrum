use super::{
    earlier_key, has_pending_recovery_key, has_recovery_key,
    lock_coverage::{open_recovery_files, structural_recovery_files},
    lock_row::{read_row, LockVerdictReason, RecoveryLockRow},
    read_own_wrap_file, read_recovery_key, recovery_key_id, RecoveryRowError, WrapRead,
};
use crate::{audit::AuditOp, federation::is_lower_hex_16_bytes, usable, MasterKey};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::{io, path::Path};

pub struct RecoveryStatus {
    pub key_id: Option<String>,
    /// The key is an earlier one that counts again since an older store was put back.
    pub earlier_key_counts: bool,
    pub change_pending: bool,
    pub wrap: Option<RecoveryWrapStatus>,
    pub unreadable: bool,
    pub kept_at_ms: Option<i64>,
    pub passkey_file_made_at_ms: Option<i64>,
    pub password_file_made_at_ms: Option<i64>,
    pub passkey_file_older_key: bool,
    pub fleet_key_id: Option<String>,
    pub fleet_key_conflict: bool,
    pub coverage: RecoveryCoverageStatus,
}

/// Backup coverage shared by the desktop, admin and command-line status reports.
#[derive(Default, Deserialize, Serialize)]
pub struct RecoveryCoverageStatus {
    pub recovery_opens_with: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_lock: Option<RecoveryLockStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_lock_waiting: Option<RecoveryLockWaiting>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryLockStatus {
    NeedsPerson,
    WrongEntry,
}

#[derive(Deserialize, Serialize)]
pub struct RecoveryLockWaiting {
    pub recovery_key_id: String,
    pub entry_sha256: String,
}

impl RecoveryCoverageStatus {
    pub fn attach(&self, report: &mut serde_json::Value) {
        use serde_json::json;

        report["recovery_opens_with"] = json!(self.recovery_opens_with);
        if let Some(lock) = &self.recovery_lock {
            report["recovery_lock"] = json!(lock);
        }
        if let Some(waiting) = &self.recovery_lock_waiting {
            report["recovery_lock_waiting"] = json!(waiting);
        }
    }

    fn authenticated(row: Option<&RecoveryLockRow>, recovery_opens_with: Vec<String>) -> Self {
        let recovery_lock =
            row.and_then(|row| row.verdict.as_ref())
                .map(|verdict| match verdict.reason {
                    LockVerdictReason::OwnKeyDiffers | LockVerdictReason::PeerDiffers => {
                        RecoveryLockStatus::WrongEntry
                    }
                    LockVerdictReason::EntryWaits | LockVerdictReason::KnownIdOtherHalves => {
                        RecoveryLockStatus::NeedsPerson
                    }
                });
        let recovery_lock_waiting = row.and_then(|row| {
            let entry = row.waiting.as_ref()?.validate(&row.account_id).ok()?;
            Some(RecoveryLockWaiting {
                recovery_key_id: entry.recovery_key_id().to_owned(),
                entry_sha256: entry.link().body_sha256_hex(),
            })
        });
        Self {
            recovery_opens_with,
            recovery_lock,
            recovery_lock_waiting,
        }
    }
}

#[derive(Clone, Copy)]
pub enum RecoveryWrapStatus {
    /// The wrap has the expected structure and public header id; it has not been opened.
    Ok,
    Missing,
    Unreadable,
}

impl RecoveryWrapStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing => "missing",
            Self::Unreadable => "unreadable",
        }
    }
}

/// Read the recovery portion of status from plaintext only, without key access or a lease.
pub fn read_status(data_dir: &Path) -> io::Result<RecoveryStatus> {
    read_status_with_fleet(data_dir, (None, false))
}

/// Read plaintext recovery status and include any fleet information supplied by the live module.
pub fn read_status_with_fleet(
    data_dir: &Path,
    fleet: (Option<&str>, bool),
) -> io::Result<RecoveryStatus> {
    read_status_with_context(data_dir, fleet, None)
}

/// Read status with the available master key, without taking a writer lease.
pub fn read_status_with_context(
    data_dir: &Path,
    (fleet_key_id, fleet_key_conflict): (Option<&str>, bool),
    master_key: Option<&MasterKey>,
) -> io::Result<RecoveryStatus> {
    let mut conn = usable::open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    // Read the key state and audit in one snapshot so a concurrent confirmation
    // cannot make status pair the new confirmed row with an older audit id.
    let read = conn.transaction().map_err(io::Error::other)?;
    let confirmed = has_recovery_key(&read).map_err(io::Error::other)?;
    let change_pending = has_pending_recovery_key(&read).map_err(io::Error::other)?;
    let master_id = usable::read_db_key_id_read_only(&read);
    let (key_id, times, unreadable, own_key) = if let Some(master_key) = master_key {
        match read_recovery_key(&read, master_key) {
            Ok(Some(key)) => {
                let id = recovery_key_id(&key);
                let times = audit_times(&read, &id).map_err(io::Error::other)?;
                (Some(id), times, false, Some(key))
            }
            Ok(None) => (None, AuditTimes::default(), false, None),
            Err(RecoveryRowError::Unreadable) => (None, AuditTimes::default(), true, None),
            Err(error) => return Err(io::Error::other(error)),
        }
    } else if confirmed {
        let id = last_kept_key_id(&read).map_err(io::Error::other)?;
        if !is_lower_hex_16_bytes(&id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recovery key id",
            ));
        }
        (Some(id), AuditTimes::default(), false, None)
    } else {
        (None, AuditTimes::default(), false, None)
    };
    let wrap = (master_key.is_none() && confirmed).then(|| {
        // Status checks the structure and public header id, not whether the wrap opens.
        match master_id.map(|id| read_own_wrap_file(data_dir, id)) {
            Some(Ok(WrapRead::Present(file))) if Some(file.header_id()) == master_id => {
                RecoveryWrapStatus::Ok
            }
            Some(Err(_)) => RecoveryWrapStatus::Unreadable,
            _ => RecoveryWrapStatus::Missing,
        }
    });
    let coverage = if let Some(master_key) = master_key {
        if master_id == Some(master_key.key_id()) {
            let row = read_status_lock_row(&read, master_key)?;
            let files = open_recovery_files(
                data_dir,
                master_key.key_id(),
                own_key.as_ref(),
                change_pending,
                row.as_ref(),
            );
            RecoveryCoverageStatus::authenticated(row.as_ref(), files.opens_with())
        } else {
            RecoveryCoverageStatus::default()
        }
    } else {
        let own = key_id
            .as_ref()
            .filter(|_| !change_pending && matches!(wrap, Some(RecoveryWrapStatus::Ok)));
        RecoveryCoverageStatus {
            recovery_opens_with: structural_recovery_files(data_dir, master_id, own.cloned())
                .opens_with(),
            ..RecoveryCoverageStatus::default()
        }
    };
    Ok(RecoveryStatus {
        earlier_key_counts: key_id
            .as_deref()
            .is_some_and(|id| earlier_key::is_noted(data_dir, id)),
        key_id,
        change_pending,
        wrap,
        unreadable,
        kept_at_ms: times.kept_at_ms,
        passkey_file_made_at_ms: times.passkey_file_made_at_ms,
        password_file_made_at_ms: times.password_file_made_at_ms,
        passkey_file_older_key: times.passkey_file_made_at_ms.is_none() && times.other_key_exported,
        fleet_key_id: fleet_key_id
            .filter(|id| !fleet_key_conflict && is_lower_hex_16_bytes(id))
            .map(str::to_owned),
        fleet_key_conflict,
        coverage,
    })
}

fn read_status_lock_row(
    conn: &Connection,
    master_key: &MasterKey,
) -> io::Result<Option<RecoveryLockRow>> {
    // A CLI reading a store that has not migrated yet has no lock row to report.
    let has_table = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'recovery_lock')",
        [],
        |row| row.get::<_, bool>(0),
    ).map_err(io::Error::other)?;
    if has_table {
        read_row(conn, master_key).map_err(io::Error::other)
    } else {
        Ok(None)
    }
}

/// Said when the entry in the cloud backup has other public halves than the key that it names,
/// and nobody can say yes to it.
pub const LOCK_ENTRY_MISMATCH: &str =
    "The entry in your cloud backup doesn't match your recovery key. Nothing changes on this computer.";

/// Said when a key that this computer or a paired one keeps shows that the entry is false.
pub fn lock_wrong_entry(own_words_open: bool) -> String {
    let words = if own_words_open {
        " Your 24 words still open this computer's backup."
    } else {
        ""
    };
    format!(
        "The entry for your recovery key in the cloud backup isn't yours. \
         Somebody may control one of your computers. \
         Check the computers in your backup, and remove any that you don't know.{words}"
    )
}

/// The advice for a computer that keeps no recovery key while the person's other computers
/// agree on one. A second key would mean a second paper to keep safe.
pub fn use_fleet_key(id: &str) -> String {
    format!(
        "Your other computers have a recovery key (ID {id}). Use the same one here: \
         ck auth recovery-key import --expect-id {id}"
    )
}

/// The id of the recovery key that the store lists, or `None` if it lists none or can't tell.
pub fn listed_key_id(conn: &Connection) -> Option<String> {
    has_recovery_key(conn).ok().filter(|listed| *listed)?;
    last_kept_key_id(conn)
        .ok()
        .filter(|id| is_lower_hex_16_bytes(id))
}

fn last_kept_key_id(conn: &Connection) -> rusqlite::Result<String> {
    conn.query_row(
        "SELECT payload_hash FROM audit_log WHERE op IN (?1, ?2, ?3) \
         ORDER BY seq DESC LIMIT 1",
        params![
            AuditOp::RecoveryKeyCreated.as_str(),
            AuditOp::RecoveryKeyReplaced.as_str(),
            AuditOp::RecoveryKeyImported.as_str(),
        ],
        |row| row.get(0),
    )
}

#[derive(Default)]
struct AuditTimes {
    kept_at_ms: Option<i64>,
    passkey_file_made_at_ms: Option<i64>,
    password_file_made_at_ms: Option<i64>,
    other_key_exported: bool,
}

fn audit_times(conn: &Connection, key_id: &str) -> rusqlite::Result<AuditTimes> {
    // Keep and file export records store the recovery key id in payload_hash.
    let mut statement = conn.prepare(
        "SELECT op, ts_ms, payload_hash FROM audit_log \
         WHERE (op IN (?1, ?2, ?3, ?5) AND payload_hash = ?6) \
            OR (op = ?4 AND payload_hash IS NOT NULL) ORDER BY seq DESC",
    )?;
    let mut rows = statement.query(params![
        AuditOp::RecoveryKeyCreated.as_str(),
        AuditOp::RecoveryKeyReplaced.as_str(),
        AuditOp::RecoveryKeyImported.as_str(),
        AuditOp::RecoveryKeyPasskeyExported.as_str(),
        AuditOp::RecoveryKeyExported.as_str(),
        key_id,
    ])?;
    let mut times = AuditTimes::default();
    while let Some(row) = rows.next()? {
        let op: String = row.get(0)?;
        if op == AuditOp::RecoveryKeyPasskeyExported.as_str() {
            if times.passkey_file_made_at_ms.is_none() {
                let exported_id: String = row.get(2)?;
                if exported_id == key_id {
                    times.passkey_file_made_at_ms = Some(row.get(1)?);
                } else if is_lower_hex_16_bytes(&exported_id) {
                    times.other_key_exported = true;
                }
            }
        } else if op == AuditOp::RecoveryKeyExported.as_str() {
            if times.password_file_made_at_ms.is_none() {
                times.password_file_made_at_ms = Some(row.get(1)?);
            }
        } else if times.kept_at_ms.is_none() {
            times.kept_at_ms = Some(row.get(1)?);
        }
        if times.kept_at_ms.is_some()
            && times.passkey_file_made_at_ms.is_some()
            && times.password_file_made_at_ms.is_some()
        {
            break;
        }
    }
    Ok(times)
}

impl RecoveryStatus {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let opens_with = &self.coverage.recovery_opens_with;
        let waiting = self.coverage.recovery_lock_waiting.as_ref();
        match (&self.key_id, &self.fleet_key_id) {
            (Some(id), _) => lines.push(format!("recovery key id {id}")),
            // The account has a key already, so this computer needs a yes and no second key.
            (None, _) if waiting.is_some() => {}
            (None, Some(fleet)) if opens_with.is_empty() => lines.push(use_fleet_key(fleet)),
            (None, None) if opens_with.is_empty() => {
                lines.push("no recovery key kept: run ck auth recovery-key create".into());
            }
            _ => {}
        }
        match opens_with.as_slice() {
            [] => {}
            [id] if Some(id) == self.key_id.as_ref() => {}
            [id] => lines.push(format!("Recovery key {id} opens this vault's backup.")),
            ids => lines.push(format!(
                "Recovery keys {} open this vault's backup.",
                ids.join(", ")
            )),
        }
        match (&self.coverage.recovery_lock, waiting) {
            (Some(RecoveryLockStatus::NeedsPerson), Some(waiting)) => lines.push(format!(
                "Your account's recovery key (ID {}) doesn't open this computer's backup yet. \
                 If the key is yours, let it: ck auth recovery-key cover",
                waiting.recovery_key_id
            )),
            (Some(RecoveryLockStatus::NeedsPerson), None) => lines.push(LOCK_ENTRY_MISMATCH.into()),
            (Some(RecoveryLockStatus::WrongEntry), _) => {
                let own_words_open = self
                    .key_id
                    .as_ref()
                    .is_some_and(|id| opens_with.contains(id));
                lines.push(lock_wrong_entry(own_words_open));
            }
            (None, _) => {}
        }
        if let Some(id) = self.key_id.as_deref().filter(|_| self.earlier_key_counts) {
            lines.push(earlier_key::sentence(id));
        }
        if self.change_pending {
            lines.push("recovery key change unfinished: it completes or is discarded when the vault next opens; \
                        if this persists, stop the vault module and run ck auth recovery-key create --replace --discard-pending".into());
        }
        match self.wrap {
            Some(RecoveryWrapStatus::Unreadable) => lines.push(
                "recovery wrap unreadable for the current master key: check permissions on recovery/".into(),
            ),
            Some(RecoveryWrapStatus::Missing) => {
                lines.push("recovery wrap missing for the current master key".into());
            }
            Some(RecoveryWrapStatus::Ok) | None => (),
        }
        lines
    }
}

/// Render the recovery portion of status from plaintext only, without key access or a lease.
pub fn status_lines(data_dir: &Path) -> io::Result<Vec<String>> {
    Ok(read_status(data_dir)?.lines())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_computer_without_a_key_is_told_to_use_the_key_of_the_others() {
        let id = "a".repeat(32);
        let mut status = RecoveryStatus {
            key_id: None,
            earlier_key_counts: false,
            change_pending: false,
            wrap: None,
            unreadable: false,
            kept_at_ms: None,
            passkey_file_made_at_ms: None,
            password_file_made_at_ms: None,
            passkey_file_older_key: false,
            fleet_key_id: Some(id.clone()),
            fleet_key_conflict: false,
            coverage: RecoveryCoverageStatus::default(),
        };
        assert_eq!(
            status.lines(),
            [format!(
                "Your other computers have a recovery key (ID {id}). Use the same one here: \
                 ck auth recovery-key import --expect-id {id}"
            )]
        );

        // Nothing is known about other computers, so the person makes a key.
        status.fleet_key_id = None;
        assert_eq!(
            status.lines(),
            ["no recovery key kept: run ck auth recovery-key create"]
        );
        status.fleet_key_id = Some(id);
        status.key_id = Some("b".repeat(32));
        assert_eq!(
            status.lines(),
            [format!("recovery key id {}", "b".repeat(32))]
        );
    }

    #[test]
    fn a_question_about_the_accounts_key_names_its_command_instead_of_another_key() {
        let (own, account) = ("b".repeat(32), "a".repeat(32));
        let mut status = RecoveryStatus {
            key_id: None,
            earlier_key_counts: false,
            change_pending: false,
            wrap: None,
            unreadable: false,
            kept_at_ms: None,
            passkey_file_made_at_ms: None,
            password_file_made_at_ms: None,
            passkey_file_older_key: false,
            fleet_key_id: None,
            fleet_key_conflict: false,
            coverage: RecoveryCoverageStatus {
                recovery_opens_with: Vec::new(),
                recovery_lock: Some(RecoveryLockStatus::NeedsPerson),
                recovery_lock_waiting: Some(RecoveryLockWaiting {
                    recovery_key_id: account.clone(),
                    entry_sha256: "c".repeat(64),
                }),
            },
        };
        let question = format!(
            "Your account's recovery key (ID {account}) doesn't open this computer's backup yet. \
             If the key is yours, let it: ck auth recovery-key cover"
        );
        assert_eq!(status.lines(), [question.as_str()]);
        status.fleet_key_id = Some("d".repeat(32));
        assert_eq!(status.lines(), [question.as_str()]);

        // Without an entry to say yes to, the command could do nothing.
        status.coverage.recovery_lock_waiting = None;
        status.key_id = Some(own.clone());
        let own_line = format!("recovery key id {own}");
        assert_eq!(status.lines(), [own_line.as_str(), LOCK_ENTRY_MISMATCH]);

        status.coverage.recovery_lock = Some(RecoveryLockStatus::WrongEntry);
        assert_eq!(status.lines(), [own_line.clone(), lock_wrong_entry(false)]);
        status.coverage.recovery_opens_with = vec![own];
        assert_eq!(status.lines(), [own_line, lock_wrong_entry(true)]);
        assert!(lock_wrong_entry(true).ends_with("still open this computer's backup."));
    }

    #[test]
    fn audit_times_use_the_newest_password_export_for_the_kept_id() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE audit_log (seq INTEGER PRIMARY KEY, op TEXT, ts_ms INTEGER, payload_hash TEXT);
             INSERT INTO audit_log (op, ts_ms, payload_hash) VALUES
                ('recovery_key_created', 10, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                ('recovery_key_exported', 20, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                ('recovery_key_passkey_exported', 30, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                ('recovery_key_exported', 40, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'),
                ('recovery_key_exported', 50, 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb'),
                ('recovery_key_words_shown', 60, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');",
        )
        .unwrap();

        let times = audit_times(&conn, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        assert_eq!(times.kept_at_ms, Some(10));
        assert_eq!(times.passkey_file_made_at_ms, Some(30));
        assert_eq!(times.password_file_made_at_ms, Some(40));
        assert!(!times.other_key_exported);
    }
}
