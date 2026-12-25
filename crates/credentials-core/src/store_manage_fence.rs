//! The expected-incarnation fence that paired-device changes pass to the store
//! writes behind them.
//!
//! A phone reviews one row of `connectors.list` or `secret.list` and names that row's `incarnation`
//! in its change. The write checks the name again inside its own transaction, so a
//! row replaced, removed or turned into a copy while the person was answering the
//! prompt changes nothing. Desktop's calls pass [`IncarnationFence::NONE`], which
//! checks nothing and keeps their behaviour.

use super::*;

#[cfg(test)]
#[path = "store_manage_fence_tests.rs"]
mod tests;

/// The row incarnation a change was reviewed against, or none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IncarnationFence<'a>(Option<&'a str>);

impl<'a> IncarnationFence<'a> {
    /// Check nothing: every caller that predates paired-device changes.
    pub const NONE: Self = Self(None);

    /// Refuse unless the row named by the write is held here with `incarnation`.
    pub fn expect(incarnation: &'a str) -> Self {
        Self(Some(incarnation))
    }

    pub fn expected(self) -> Option<&'a str> {
        self.0
    }

    /// Run inside the write's transaction, before it changes anything. A different
    /// incarnation is `RowChanged`, a login copy is `ManageHomeElsewhere` and an
    /// id held nowhere here is `NotFound`.
    pub(super) fn check(
        self,
        conn: &rusqlite::Connection,
        id: &str,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let Some(expected) = self.0 else {
            return Ok(Ok(()));
        };
        Ok(match manage_target(conn, id)? {
            ManageTarget::Local { incarnation } if incarnation == expected => Ok(()),
            ManageTarget::Local { .. } => Err(StoreOpError::RowChanged),
            ManageTarget::Copy { home_member, .. } => {
                Err(StoreOpError::ManageHomeElsewhere { home_member })
            }
            ManageTarget::Absent => Err(StoreOpError::NotFound),
        })
    }

    /// [`Self::check`] for the agent secret `name`. A secret never has a login copy, so
    /// it is held here or absent.
    pub(super) fn check_secret(
        self,
        conn: &rusqlite::Connection,
        name: &str,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let Some(expected) = self.0 else {
            return Ok(Ok(()));
        };
        Ok(match secret_incarnation(conn, name)? {
            Some(incarnation) if incarnation == expected => Ok(()),
            Some(_) => Err(StoreOpError::RowChanged),
            None => Err(StoreOpError::NotFound),
        })
    }
}

fn secret_incarnation(conn: &rusqlite::Connection, name: &str) -> rusqlite::Result<Option<String>> {
    if read_schema_version(conn)? < AGENT_SECRET_SCHEMA_VERSION {
        return Ok(None);
    }
    conn.query_row(
        "SELECT incarnation FROM agent_secrets WHERE name = ?1",
        [name],
        |row| row.get(0),
    )
    .optional()
}

/// Where a credential id lives from this vault's point of view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ManageTarget {
    /// A row this vault holds and may change.
    Local { incarnation: String },
    /// A login copy whose home is another computer's vault.
    Copy {
        home_member: String,
        incarnation: String,
    },
    /// Neither: the id is unknown here, or held only on another computer.
    Absent,
}

fn manage_target(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<ManageTarget> {
    if let Some(incarnation) = conn
        .query_row(
            "SELECT incarnation FROM credentials WHERE credential_id = ?1",
            [id],
            |row| row.get(0),
        )
        .optional()?
    {
        return Ok(ManageTarget::Local { incarnation });
    }
    if read_schema_version(conn)? < FEDERATION_SCHEMA_VERSION {
        return Ok(ManageTarget::Absent);
    }
    Ok(conn
        .query_row(
            "SELECT home_member, incarnation FROM remote_records WHERE credential_id = ?1",
            [id],
            |row| {
                Ok(ManageTarget::Copy {
                    home_member: row.get(0)?,
                    incarnation: row.get(1)?,
                })
            },
        )
        .optional()?
        .unwrap_or(ManageTarget::Absent))
}

impl EncryptedStore {
    /// Read where `id` lives without opening any envelope. The write still checks
    /// its fence in its own transaction; this read only answers before a prompt.
    pub fn manage_target(&self, id: &str) -> Result<ManageTarget, StoreOpError> {
        Ok(self.store.with_read(|conn| manage_target(conn, id))?)
    }

    /// [`Self::manage_target`] for the agent secret `name`: held here, or absent.
    pub fn manage_secret_target(&self, name: &str) -> Result<ManageTarget, StoreOpError> {
        Ok(self
            .store
            .with_read(|conn| secret_incarnation(conn, name))?
            .map_or(ManageTarget::Absent, |incarnation| ManageTarget::Local {
                incarnation,
            }))
    }

    /// Whether `id` is a synced name, so a change to it must carry the reviewed
    /// `{item_id, version}` set. A login or a this-computer-only row is not.
    pub fn credential_is_synced(&self, id: &str) -> Result<bool, StoreOpError> {
        Ok(self.sync_items_for("credential", id)?.is_some())
    }

    /// Whether `id` is a login that other computers hold as copies following this
    /// row: a refreshable record other than the vault transfer key, the rows the
    /// home watch publishes to paired computers. A copy reads its state and
    /// condition from that watch, and is removed when the row leaves it.
    pub fn credential_is_shared_login(&self, id: &str) -> Result<bool, StoreOpError> {
        if crate::federation::is_vault_transfer_id(id) {
            return Ok(false);
        }
        Ok(self.store.with_read(|conn| {
            let row = conn
                .query_row(
                    "SELECT record_version, envelope FROM credentials WHERE credential_id = ?1",
                    [id],
                    |row| Ok((get_sql_uint::<u64>(row, 0)?, row.get::<_, Vec<u8>>(1)?)),
                )
                .optional()?;
            Ok(row.is_some_and(|(record_version, sealed)| {
                let binding = RecordBinding {
                    credential_id: id,
                    record_version,
                };
                envelope::open(&self.key, &sealed, &binding)
                    .ok()
                    .and_then(|plain| VaultRecord::decode(&plain).ok())
                    .is_some_and(|record| record.is_refreshable())
            }))
        })?)
    }

    /// Which computer each sync box belongs to, for describing who saved a version.
    /// This computer's own box maps to `None`; a peer's box maps to its fingerprint.
    pub fn sync_box_owners(&self) -> Result<BTreeMap<String, Option<String>>, StoreOpError> {
        Ok(self.store.with_read(|conn| {
            let mut owners = BTreeMap::new();
            if !sync::sync_schema_present(conn)? {
                return Ok(owners);
            }
            let mut stmt = conn.prepare("SELECT box, fingerprint FROM sync_peers")?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
            for row in rows {
                let (sync_box, fingerprint): (String, String) = row?;
                owners.insert(sync_box, Some(fingerprint));
            }
            if let Some(own) = sync::live::own_box(conn)? {
                owners.insert(own, None);
            }
            Ok(owners)
        })?)
    }
}
