use super::{
    has_pending_recovery_key, has_recovery_key, read_recovery_key, read_wrap_file, recovery_key_id,
    RecoveryRowError, WrapRead,
};
use crate::{audit::AuditOp, federation::is_lower_hex_16_bytes, usable, MasterKey};
use rusqlite::{params, Connection};
use std::{io, path::Path};

pub struct RecoveryStatus {
    pub key_id: Option<String>,
    pub change_pending: bool,
    pub wrap: Option<RecoveryWrapStatus>,
    pub unreadable: bool,
    pub kept_at_ms: Option<i64>,
    pub passkey_file_made_at_ms: Option<i64>,
    pub passkey_file_older_key: bool,
    pub fleet_key_id: Option<String>,
    pub fleet_key_conflict: bool,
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

pub(crate) fn read_status_with_context(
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
    let (key_id, times, unreadable) = if let Some(master_key) = master_key {
        match read_recovery_key(&read, master_key) {
            Ok(Some(key)) => {
                let id = recovery_key_id(&key);
                let times = audit_times(&read, &id).map_err(io::Error::other)?;
                (Some(id), times, false)
            }
            Ok(None) => (None, AuditTimes::default(), false),
            Err(RecoveryRowError::Unreadable) => (None, AuditTimes::default(), true),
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
        (Some(id), AuditTimes::default(), false)
    } else {
        (None, AuditTimes::default(), false)
    };
    let wrap = (master_key.is_none() && confirmed).then(|| {
        // Status checks the structure and public header id, not whether the wrap opens.
        let key_id = usable::read_db_key_id_read_only(&read);
        match key_id.map(|id| read_wrap_file(data_dir, id)) {
            Some(Ok(WrapRead::Present(file))) if Some(file.header_id()) == key_id => {
                RecoveryWrapStatus::Ok
            }
            Some(Err(_)) => RecoveryWrapStatus::Unreadable,
            _ => RecoveryWrapStatus::Missing,
        }
    });
    Ok(RecoveryStatus {
        key_id,
        change_pending,
        wrap,
        unreadable,
        kept_at_ms: times.kept_at_ms,
        passkey_file_made_at_ms: times.passkey_file_made_at_ms,
        passkey_file_older_key: times.passkey_file_made_at_ms.is_none() && times.other_key_exported,
        fleet_key_id: fleet_key_id
            .filter(|id| !fleet_key_conflict && is_lower_hex_16_bytes(id))
            .map(str::to_owned),
        fleet_key_conflict,
    })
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
    other_key_exported: bool,
}

fn audit_times(conn: &Connection, key_id: &str) -> rusqlite::Result<AuditTimes> {
    // Both keep and passkey export records store the recovery key id in payload_hash.
    let mut statement = conn.prepare(
        "SELECT op = ?4, ts_ms, payload_hash FROM audit_log \
         WHERE (op IN (?1, ?2, ?3) AND payload_hash = ?5) \
            OR (op = ?4 AND payload_hash IS NOT NULL) ORDER BY seq DESC",
    )?;
    let mut rows = statement.query(params![
        AuditOp::RecoveryKeyCreated.as_str(),
        AuditOp::RecoveryKeyReplaced.as_str(),
        AuditOp::RecoveryKeyImported.as_str(),
        AuditOp::RecoveryKeyPasskeyExported.as_str(),
        key_id,
    ])?;
    let mut times = AuditTimes::default();
    while let Some(row) = rows.next()? {
        if row.get::<_, bool>(0)? {
            if times.passkey_file_made_at_ms.is_none() {
                let exported_id: String = row.get(2)?;
                if exported_id == key_id {
                    times.passkey_file_made_at_ms = Some(row.get(1)?);
                } else if is_lower_hex_16_bytes(&exported_id) {
                    times.other_key_exported = true;
                }
            }
        } else if times.kept_at_ms.is_none() {
            times.kept_at_ms = Some(row.get(1)?);
        }
        if times.kept_at_ms.is_some() && times.passkey_file_made_at_ms.is_some() {
            break;
        }
    }
    Ok(times)
}

impl RecoveryStatus {
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![match &self.key_id {
            Some(id) => format!("recovery key id {id}"),
            None => "no recovery key kept: run ck auth recovery-key create".into(),
        }];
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
