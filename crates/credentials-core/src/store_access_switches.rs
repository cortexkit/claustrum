//! The switches that let a person's own phone, desktop app and paired computers use the
//! vault. They are on unless somebody turned one off. A missing row reads as off
//! everywhere, so the daemon writes the missing ones once, when it starts.

use super::store_agent_secrets::phone::{
    self, BASIC_AUTH_SETTING, DESKTOP_CONFIRM_SETTING, LOCAL_PROGRAMS_SETTING, MULTI_HOST_SETTING,
    PHONE_MAPPING_SETTING,
};
use super::*;
use crate::federation::MEMBER_MAPPING_SETTING;

/// Each switch with the audit operation its operator command writes.
pub(super) const ACCESS_SWITCHES: [(&str, AuditOp); 6] = [
    (MEMBER_MAPPING_SETTING, AuditOp::FederationGateSet),
    (PHONE_MAPPING_SETTING, AuditOp::SecretPhoneGateSet),
    (DESKTOP_CONFIRM_SETTING, AuditOp::SecretDesktopConfirmSet),
    (MULTI_HOST_SETTING, AuditOp::SecretMultiHostSet),
    (LOCAL_PROGRAMS_SETTING, AuditOp::SecretLocalProgramsSet),
    (BASIC_AUTH_SETTING, AuditOp::SecretBasicAuthSet),
];

impl EncryptedStore {
    /// Turn on every access switch that has no stored value, and return how many that was.
    ///
    /// A stored value is never touched: `false` is a person's decision, and a damaged value
    /// keeps reading as off until somebody repairs it. All missing switches are written in
    /// one transaction, each with the audit row its operator command would append, but with
    /// the vault as the actor. The mapping gates that admission reads from memory are
    /// published when that transaction commits.
    pub fn turn_on_unset_access_switches(&self) -> Result<usize, StoreOpError> {
        self.write_mapping_gates(crate::admin_approval::ApprovalGuard::EXEMPT, |tx| {
            let mut turned_on = 0;
            for (name, op) in ACCESS_SWITCHES {
                let inserted = tx.execute(
                    "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'true', ?2) \
                     ON CONFLICT(name) DO NOTHING",
                    rusqlite::params![name, now_ms()],
                )?;
                if inserted == 0 {
                    continue;
                }
                if name == MEMBER_MAPPING_SETTING {
                    append_audit_tx(
                        tx,
                        &self.audit_key,
                        &AuditRecord {
                            op,
                            credential_id: None,
                            payload_hash: Some(crate::federation::federation_gate_payload_hash(
                                true,
                            )),
                            actor: "vault".to_owned(),
                            alarm: None,
                        },
                    )?;
                } else {
                    phone::audit(tx, &self.audit_key, op, None, "vault", &[b"true"])?;
                }
                turned_on += 1;
            }
            Ok(turned_on)
        })
    }
}

#[cfg(test)]
#[path = "store_access_switches_tests.rs"]
mod tests;
