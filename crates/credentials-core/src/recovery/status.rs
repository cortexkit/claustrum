use super::{has_pending_recovery_key, has_recovery_key, read_wrap_file, WrapRead};
use crate::{audit::AuditOp, usable};
use std::{io, path::Path};

/// Render the recovery portion of status from plaintext only, without key access or a lease.
pub fn status_lines(data_dir: &Path) -> io::Result<Vec<String>> {
    let mut conn = usable::open_store_read_only(&data_dir.join("store.db"))
        .map_err(|error| io::Error::other(error.to_string()))?;
    // Read the row flags and audit id in one snapshot so a concurrent confirmation
    // cannot make status pair the new confirmed row with an older audit id.
    let read = conn.transaction().map_err(io::Error::other)?;
    let confirmed = has_recovery_key(&read).map_err(io::Error::other)?;
    let pending = has_pending_recovery_key(&read).map_err(io::Error::other)?;
    let mut lines = Vec::new();
    if confirmed {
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
        lines.push(format!("recovery key id {id}"));
    } else {
        lines.push("no recovery key kept: run ck auth recovery-key create".into());
    }
    if pending {
        lines.push("recovery key change unfinished: it completes or is discarded when the vault next opens; \
                    if this persists, stop the vault module and run ck auth recovery-key create --replace --discard-pending".into());
    }
    if confirmed {
        // Status checks the structure and public header id, not whether the wrap opens.
        let key_id = usable::read_db_key_id_read_only(&read);
        match key_id.map(|id| read_wrap_file(data_dir, id)) {
            Some(Ok(WrapRead::Present(file))) if Some(file.header_id()) == key_id => (),
            Some(Err(_)) => lines.push(
                "recovery wrap unreadable for the current master key: check permissions on recovery/".into(),
            ),
            _ => lines.push("recovery wrap missing for the current master key".into()),
        }
    }
    Ok(lines)
}
