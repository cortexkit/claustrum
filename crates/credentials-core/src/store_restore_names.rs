//! Read name reservations without materializing, detaching or replacing anything.

use super::{apply, live, SyncItemName, SyncName};
use crate::{
    recovery::restore_summary::RestoreOutcome,
    store::{
        local_programs, module_secrets::ModuleSecretOwner, restore_keys::RestoreKeyCandidate,
        MasterKey,
    },
};
use rusqlite::{params, Connection};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::store) enum RestoreNameReadError {
    Storage,
}

impl From<rusqlite::Error> for RestoreNameReadError {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

pub(in crate::store) struct RestoreNames<'a> {
    conn: &'a Connection,
    retained: BTreeSet<SyncItemName>,
}

impl<'a> RestoreNames<'a> {
    /// Build once on the destination read snapshot, and again in the apply transaction.
    pub(in crate::store) fn read(
        conn: &'a Connection,
        key: &MasterKey,
    ) -> Result<Self, RestoreNameReadError> {
        let retained = apply::load_retained(conn, key)?;
        let suppressed = live::live_suppression(conn, &retained)?;
        // Live references miss items whose headers name them but whose values this build
        // cannot serve. Keep the names, not the values. Deleted versions do not own names.
        let retained = retained
            .iter()
            .filter_map(|peer| peer.list.as_ref())
            .flat_map(|list| list.kept_items())
            .filter(|item| !suppressed(&item.item_id, item.version))
            .filter_map(|item| item.name.clone())
            .collect();
        Ok(Self { conn, retained })
    }

    pub(in crate::store) fn connection(&self) -> &'a Connection {
        self.conn
    }

    /// Decide before preparing the key or calling a mark helper that drops peer items.
    /// Only chat keys need to open and compare a row at a taken name.
    pub(in crate::store) fn key_taken_outcome(
        &self,
        candidate: &RestoreKeyCandidate<'_>,
        key: &MasterKey,
    ) -> Result<Option<RestoreOutcome>, RestoreNameReadError> {
        if !self.credential_taken(candidate.id)? {
            return Ok(None);
        }
        candidate
            .taken_outcome(self.conn, key)
            .map(Some)
            .map_err(|_| RestoreNameReadError::Storage)
    }

    fn credential_taken(&self, id: &str) -> Result<bool, RestoreNameReadError> {
        let taken = self
            .conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1
                           UNION ALL SELECT 1 FROM remote_records WHERE credential_id = ?1)",
            )?
            .query_row([id], |row| row.get::<_, bool>(0))?;
        Ok(taken || self.sync_taken(SyncName::Credential(id))?)
    }

    pub(in crate::store) fn sign_in_taken(&self, id: &str) -> Result<bool, RestoreNameReadError> {
        Ok(self.credential_taken(id)?
            || self.conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM login_moves WHERE credential_id = ?1 AND state = 'leaving')",
            )?.query_row([id], |row| row.get(0))?)
    }

    pub(in crate::store) fn secret_taken(&self, name: &str) -> Result<bool, RestoreNameReadError> {
        let taken = self
            .conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name = ?1)")?
            .query_row([name], |row| row.get::<_, bool>(0))?;
        Ok(taken || self.sync_taken(SyncName::Secret(name))?)
    }

    pub(in crate::store) fn local_program_taken(
        &self,
        name: &str,
        computer: &str,
    ) -> Result<bool, RestoreNameReadError> {
        // A held sync item can reserve the address before it has a local row.
        // Check the address that the insertion would use, as well as the plain name.
        Ok(self.secret_taken(name)?
            || self.sync_taken(SyncName::Secret(&local_programs::address(name, computer)))?)
    }

    pub(in crate::store) fn module_item_taken(
        &self,
        owner: &ModuleSecretOwner,
        name: &str,
    ) -> Result<bool, RestoreNameReadError> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM module_secrets WHERE module_id = ?1 AND name = ?2)",
            )?
            .query_row(params![owner.as_str(), name], |row| row.get(0))?)
    }

    fn sync_taken(&self, name: SyncName<'_>) -> rusqlite::Result<bool> {
        let (domain, name_text) = name.parts();
        // A backing can outlast the readable peer list and all the live references.
        let taken = self
            .conn
            .prepare_cached(
                "SELECT EXISTS(
                SELECT 1 FROM sync_owned_items    WHERE domain = ?1 AND name = ?2
                UNION ALL SELECT 1 FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2
                UNION ALL SELECT 1 FROM sync_held_rows      WHERE domain = ?1 AND name = ?2
                UNION ALL SELECT 1 FROM sync_name_backing   WHERE domain = ?1 AND name = ?2
            )",
            )?
            .query_row(params![domain, name_text], |row| row.get::<_, bool>(0))?;
        Ok(taken || self.retained.contains(&SyncItemName::of(self.conn, name)?))
    }
}

#[cfg(test)]
#[path = "store_restore_names_tests.rs"]
mod tests;
