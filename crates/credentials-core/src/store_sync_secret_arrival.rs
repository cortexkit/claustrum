//! Decide whether a served sync item can keep the permissions pinned to a website row.

use super::{edit_backfill::SECRET_EDIT_CAPABILITY, features, live, secret_members, *};
use crate::agent_secret::SecretScope;
use crate::store::secret_edit::{clear_release_replies, rules};
use crate::store::store_agent_secrets::phone::columns;
use rusqlite::{Connection, Transaction};

#[cfg(test)]
#[path = "store_sync_secret_arrival_tests.rs"]
mod tests;

pub(super) struct Identity {
    pub(super) incarnation: String,
    lineage: Option<String>,
    pub(super) held: Option<(String, u64)>,
    unproven: bool,
}

impl Identity {
    pub(super) fn read(conn: &Connection, name: &str) -> rusqlite::Result<Self> {
        conn.query_row(
            "SELECT incarnation, lineage, held_item, held_version, unproven FROM agent_secrets WHERE name=?1",
            [name],
            |r| {
                Ok(Self {
                    incarnation: r.get(0)?,
                    lineage: r.get(1)?,
                    held: r.get::<_, Option<String>>(2)?.zip(get_sql_optional_uint(r, 3)?),
                    unproven: r.get(4)?,
                })
            },
        )
    }

    fn holds(&self, candidate: &live::Candidate<'_>) -> bool {
        self.held
            .as_ref()
            .is_some_and(|(id, version)| *id == candidate.id && *version == candidate.version)
    }

    pub(super) fn continues(&self, lineage: &str) -> bool {
        self.lineage.as_deref() == Some(lineage)
            || self
                .held
                .as_ref()
                .is_some_and(|(id, version)| lineage == format!("{id}@{version}"))
    }
}

impl EncryptedStore {
    /// `None` calls for a new incarnation; `Some` keeps the row and indicates
    /// whether its rules or content changed. An unreadable row never continues.
    pub(super) fn continue_synced_secret_tx(
        &self,
        tx: &Transaction<'_>,
        row: &str,
        winner: &live::Candidate<'_>,
        current: Option<&live::SyncValue>,
        now: i64,
    ) -> rusqlite::Result<Option<bool>> {
        use live::SyncValue::Secret;
        let (Some(Secret(old_scope, _, _)), Secret(scope, material, members)) =
            (current, &winner.value)
        else {
            return Ok(None);
        };
        let equal = current.is_some_and(|old| old.equal_group(&winner.value));
        if matches!(
            scope,
            SecretScope::LocalProgram { .. } | SecretScope::ProgramsOnly
        ) || !secret_members::schema_ready(tx)?
        {
            // Only website rows have lineage. A local program already has a machine-specific address.
            return Ok(equal.then_some(false));
        }
        let identity = Identity::read(tx, row)?;
        let Some(members) = members else {
            if !equal {
                return Ok(None);
            }
            if identity.holds(winner) {
                return Ok(Some(false));
            }
            // A row waiting for its replacement must treat a different item version
            // with no lineage as a new row, even when the value is equal.
            if super::replacement::Wait::read(tx, row)?.is_some() {
                return Ok(None);
            }
            if let Some(peer) = winner.stream {
                if features::declares(
                    tx,
                    &peer.fingerprint,
                    &peer.stream_key,
                    SECRET_EDIT_CAPABILITY,
                )? {
                    return Ok(None);
                }
            }
            // An equal value from an older vault is not proof that its rules survived.
            tx.execute(
                "UPDATE agent_secrets SET unproven=1 WHERE name=?1 AND unproven=0",
                [row],
            )?;
            return Ok(Some(false));
        };
        if !identity.continues(&members.lineage)
            || old_scope.kind() != scope.kind()
            || columns(old_scope).2 != columns(scope).2
        {
            return Ok(None);
        }
        if equal && identity.unproven && winner.stream.is_none() {
            // An equal item we already own does not prove which reviewed rules
            // survived on other computers. Only a received item can do so here.
            return Ok(Some(false));
        }
        let rules_changed = rules::reconcile(
            self,
            tx,
            &identity.incarnation,
            Some(scope),
            Some(&members.rule_ids),
            now,
        )?;
        let changed = !equal || rules_changed;
        if changed {
            self.write_edited_secret_row(tx, row, &identity.incarnation, scope, material)?;
            clear_release_replies(tx, &identity.incarnation)?;
        }
        super::replacement::record_continuation(tx, &identity, &members.lineage, winner)?;
        secret_members::hold(
            tx,
            &identity.incarnation,
            &winner.id,
            winner.version,
            Some(members),
        )?;
        Ok(Some(changed))
    }
}
