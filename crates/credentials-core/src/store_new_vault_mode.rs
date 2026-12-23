//! Which vaults begin with approval cards for GitHub bots.
//!
//! An absent `authorization.mode` means signed bot permissions, because vaults from
//! before the approval cards never stored a mode. Only the migration of a signed policy
//! moves such a vault to cards, and it refuses a vault that has nothing to move. A new
//! computer would therefore need a signing ceremony before its first bot could work.
//! This module stores `grants` once for a vault that never held anything signed.

use rusqlite::{params, Connection};

use super::{
    append_audit_tx,
    gh_manifests::{GH_MANIFEST_ROOT_KEY_ID, POLICY_ROOT_CREDENTIAL_SETTING, POLICY_ROOT_PREFIX},
    now_ms,
    policy_token::AUTHORIZATION_MODE_SETTING,
    EncryptedStore, StoreOpError,
};
use crate::audit::AgentPolicyAudit;

/// What the CortexKit service answered about the policy root of this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServicePolicyRoot {
    Absent,
    Pinned,
    /// The service could not be asked or gave no usable answer. A pinned root may exist,
    /// so this never counts as [`Self::Absent`].
    Unknown,
}

impl EncryptedStore {
    /// Whether this vault may begin with approval cards as far as its own rows can tell.
    /// The caller asks the service about a pinned root only when this is true.
    pub fn may_start_with_approval_cards(&self) -> Result<bool, StoreOpError> {
        self.store
            .with_read(never_held_signed_permissions)
            .map_err(Into::into)
    }

    /// Store the grants mode if this vault never held signed bot permissions and the
    /// service has no policy root for this computer. Returns whether it wrote.
    ///
    /// The rows are read again under the writer, so two starts write once, and a vault
    /// that received a list in the meantime keeps its mode.
    ///
    /// The migration of a signed policy also withdraws pending binding proposals and bot
    /// actions, closes its card and hides the grant it replaces. None of these can exist
    /// here: each needs a signed list or policy first. Everything that follows the mode
    /// row itself (the bot grants view, its generation and the change notice) comes from
    /// the settings trigger and the commit, which are the same for both ways.
    pub fn start_with_approval_cards(&self, root: ServicePolicyRoot) -> Result<bool, StoreOpError> {
        if root != ServicePolicyRoot::Absent {
            return Ok(false);
        }
        self.fenced_write(|tx| {
            if !never_held_signed_permissions(tx)? {
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, 'grants', ?2)",
                params![AUTHORIZATION_MODE_SETTING, now_ms()],
            )?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &AgentPolicyAudit::NewVault.record("vault", None),
            )?;
            Ok(true)
        })
        .map_err(Into::into)
    }
}

/// Every row counts whatever its state: a rejected proposal or a retired root still shows
/// that somebody used signed permissions here. A stored mode counts even if it is damaged.
fn never_held_signed_permissions(conn: &Connection) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT NOT (
             EXISTS (SELECT 1 FROM settings WHERE name IN (?1, ?2))
             OR EXISTS (SELECT 1 FROM gh_manifests)
             OR EXISTS (SELECT 1 FROM agent_policies)
             OR EXISTS (SELECT 1 FROM gh_manifest_proposals)
             OR EXISTS (SELECT 1 FROM agent_policy_migration)
             OR EXISTS (SELECT 1 FROM agent_policy_migration_withdrawals)
             OR EXISTS (SELECT 1 FROM credentials
                        WHERE credential_id = ?3 OR credential_id GLOB ?4 || '*')
             -- A signed list names an App by this id form. Without a recorded Fonso
             -- nobody could approve a card for it, so it may still wait for a list.
             OR EXISTS (SELECT 1 FROM credentials
                        WHERE (github_app_id IS NOT NULL OR credential_id GLOB 'github_app:*')
                          AND github_app_agent IS NULL)
         )",
        params![
            AUTHORIZATION_MODE_SETTING,
            POLICY_ROOT_CREDENTIAL_SETTING,
            GH_MANIFEST_ROOT_KEY_ID,
            POLICY_ROOT_PREFIX,
        ],
        |row| row.get(0),
    )
}

#[cfg(test)]
#[path = "store_new_vault_mode_tests.rs"]
mod tests;
