//! Match a fleet agent holder against verified caller facts, not the mapped approval scope alone.

use super::{effect, FleetRecordGuard, FleetSecretUse};
use crate::agent_secret::{AskingScope, SecretSender, SecretUse};
use crate::store::fleet_records::{FleetRecordTransaction, GrantRow, RecordKey};

/// Authority supplied by the trusted local caller boundary. Preserve the verified kind
/// even if the scope used for a local approval belongs to a different kind of stamp.
#[derive(Clone, Copy)]
pub enum VerifiedAgentStamp<'a> {
    Head {
        scope: &'a AskingScope,
        agent_id: Option<&'a str>,
    },
    Worker {
        scope: &'a AskingScope,
        /// Present only when the verified parent's state is `Linked`.
        linked_parent: Option<&'a AskingScope>,
        on_behalf_of_agent: Option<&'a str>,
    },
    Ephemeral,
}

impl<'a> VerifiedAgentStamp<'a> {
    /// Only an identified head can request a new fleet grant. Other mapped stamps
    /// can request only local approval if none of their grants applies.
    pub fn preparation_agent_id(self) -> Option<&'a str> {
        match self {
            Self::Head { agent_id, .. } => agent_id.filter(|id| !id.is_empty()),
            Self::Worker { .. } | Self::Ephemeral => None,
        }
    }

    fn matches(
        self,
        tx: &FleetRecordTransaction<'_, '_>,
        row: &GrantRow,
    ) -> rusqlite::Result<bool> {
        // The guard has already verified and decoded these row bytes.
        let (Some(agent_id), Some(workers)) =
            (effect::agent_holder(row), row.holder["workers"].as_bool())
        else {
            return Ok(false);
        };
        if let Self::Worker {
            scope,
            linked_parent: Some(parent),
            on_behalf_of_agent: Some(on_behalf),
        } = self
        {
            if workers && on_behalf == agent_id && scope.epoch == parent.epoch {
                return tx.secret_head_stamp_matches(parent, agent_id);
            }
        }
        Ok(self.preparation_agent_id() == Some(agent_id))
    }
}

impl FleetRecordGuard {
    /// Resolve an exact accepted agent row for a named call or a target-only call after
    /// its target has resolved to a name. Recheck in the release transaction.
    pub fn fleet_agent_secret_use_state(
        &self,
        tx: &FleetRecordTransaction<'_, '_>,
        key: &RecordKey,
        row_key: &str,
        now: u64,
        stamp: VerifiedAgentStamp<'_>,
        call: &SecretUse,
    ) -> rusqlite::Result<Option<FleetSecretUse>> {
        let Some(state) = self.fleet_secret_use_state(tx, key, row_key, now)? else {
            return Ok(None);
        };
        if state.row.subject["kind"] != "secret"
            || state.binding_name != call.name
            || call.sender == SecretSender::Basal
        {
            return Ok(None);
        }
        if !stamp.matches(tx, &state.row)? {
            return Ok(None);
        }
        let Some((_, scope)) = tx.current_secret_scope(&call.name)? else {
            return Ok(None);
        };
        // The sender is not part of the holder. It is still admitted only for
        // its destination kind, and the call must be within that destination.
        Ok((call.sender.admits(&scope) && call.target.matches(&scope)).then_some(state))
    }
}
