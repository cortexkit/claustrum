use super::{has_pending_recovery_key, has_recovery_key, read_wrap_file, WrapRead};
use crate::{audit::AuditOp, usable};
use std::{io, path::Path};

pub struct RecoveryStatus {
    pub key_id: Option<String>,
    pub change_pending: bool,
    pub wrap: Option<RecoveryWrapStatus>,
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
    let mut conn = usable::open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    // Read the row flags and audit id in one snapshot so a concurrent confirmation
    // cannot make status pair the new confirmed row with an older audit id.
    let read = conn.transaction().map_err(io::Error::other)?;
    let confirmed = has_recovery_key(&read).map_err(io::Error::other)?;
    let change_pending = has_pending_recovery_key(&read).map_err(io::Error::other)?;
    let key_id = if confirmed {
        let id: String = read
            .query_row(
                "SELECT payload_hash FROM audit_log WHERE op IN (?1, ?2, ?3) \
                 ORDER BY seq DESC LIMIT 1",
                [
                    AuditOp::RecoveryKeyCreated.as_str(),
                    AuditOp::RecoveryKeyReplaced.as_str(),
                    AuditOp::RecoveryKeyImported.as_str(),
                ],
                |row| row.get(0),
            )
            .map_err(io::Error::other)?;
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid recovery key id",
            ));
        }
        Some(id)
    } else {
        None
    };
    let wrap = confirmed.then(|| {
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
    })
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
