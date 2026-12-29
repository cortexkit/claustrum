//! Grant removal calls (the phone's revoke, `admin.secret_revoke_grant`, `permissions.revoke`
//! and `ck auth secret revoke`) share one path. Before this vault's switch to fleet
//! permissions a removal deletes the local row only, as it always has. After the switch a
//! secret grant id that names a fleet grant becomes a signed fleet revoke. A grant of this
//! computer stops serving before the call returns; another computer's grant stops once
//! Connected Devices has delivered the revoke there.
//! Local `once` and `session` grants and connection items keep their local path.

use super::*;
use crate::agent_secret::SecretError;
use crate::fleet_record_guard::{
    remove_flow_install_grants, remove_secret_grant, remove_secret_row, SecretRemoval,
};
use crate::store::fleet_records::{secrets::permission_mode_is_fleet, FleetRecordTransaction};
use serde_json::{json, Value};

impl EncryptedStore {
    /// Whether this vault has switched to fleet permissions. A store without the secret
    /// permission tables has not.
    pub fn secret_permissions_fleet(&self) -> Result<bool, StoreOpError> {
        self.store
            .with_conn(permission_mode_is_fleet)
            .map_err(Into::into)
    }

    /// Remove grant `id` in the caller's transaction. In fleet mode a fleet secret grant id
    /// is resolved first; an id naming grants of two computers is refused `InvalidParams`
    /// with nothing narrowed or queued. Every other id takes the local path. `machine` is
    /// this computer's box id when the caller knows it; otherwise the revoke is built once
    /// the revoke queue learns it.
    pub(super) fn revoke_grant_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        actor: &str,
        now: i64,
        machine: Option<&str>,
        history: Option<crate::store::terminal_history::Press>,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        if permission_mode_is_fleet(tx)? {
            let records = FleetRecordTransaction::for_read(tx, self);
            let now_ms = u64::try_from(now).unwrap_or_default();
            let mut remote_rows = Vec::new();
            match remove_secret_grant(
                &records,
                id,
                machine,
                now_ms,
                history.map(|_| &mut remote_rows),
            )? {
                SecretRemoval::Removed => {
                    self.audit_fleet_grant_revoke(tx, actor, id)?;
                    if let Some(press) = history {
                        press.save_remote_removal(tx, now, remote_rows)?;
                    }
                    return Ok(Ok(json!({"outcome":"revoked"})));
                }
                SecretRemoval::AlreadyStarted => return Ok(Ok(json!({"outcome":"revoked"}))),
                SecretRemoval::Ambiguous => return Ok(Err(SecretError::InvalidParams)),
                SecretRemoval::NotFound => {}
            }
        }
        super::approval::revoke(tx, &self.audit_key, id, actor, now).map(Ok)
    }

    pub(super) fn audit_fleet_grant_revoke(
        &self,
        tx: &rusqlite::Transaction<'_>,
        actor: &str,
        id: &str,
    ) -> rusqlite::Result<()> {
        phone::audit(
            tx,
            &self.audit_key,
            AuditOp::SecretGrantRevoke,
            None,
            actor,
            &[b"fleet", id.as_bytes()],
        )
    }

    /// Remove the fleet secret row `id` (a `fleet:` id that `permissions.list` returned) in
    /// the caller's transaction, by the same signed removal as a grant id. Returns `None`
    /// when no secret grant of this computer carries that row, including on a vault that
    /// has not switched, so the caller can try the bot-grant rows and keep their outcome.
    pub(super) fn revoke_fleet_secret_row_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        id: &str,
        actor: &str,
        now: i64,
        machine: Option<&str>,
    ) -> rusqlite::Result<Option<Result<Value, SecretError>>> {
        if !permission_mode_is_fleet(tx)? {
            return Ok(None);
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        let now_ms = u64::try_from(now).unwrap_or_default();
        match remove_secret_row(&records, id, machine, now_ms)? {
            SecretRemoval::Removed => {
                phone::audit(
                    tx,
                    &self.audit_key,
                    AuditOp::SecretGrantRevoke,
                    None,
                    actor,
                    &[b"fleet", id.as_bytes()],
                )?;
                Ok(Some(Ok(json!({"outcome":"revoked"}))))
            }
            SecretRemoval::Ambiguous => Ok(Some(Err(SecretError::InvalidParams))),
            SecretRemoval::AlreadyStarted | SecretRemoval::NotFound => Ok(None),
        }
    }

    /// In fleet mode, remove this computer's accepted fleet grants for a flow install, of
    /// one version or all, by signed removal. Returns how many grants were removed; zero
    /// before the switch.
    pub(super) fn revoke_fleet_flow_grants_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        install_id: &str,
        version: Option<u64>,
        now: i64,
    ) -> rusqlite::Result<usize> {
        if !permission_mode_is_fleet(tx)? {
            return Ok(0);
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        remove_flow_install_grants(
            &records,
            install_id,
            version,
            None,
            u64::try_from(now).unwrap_or_default(),
        )
    }
}
