//! Whether this vault may move its secret permissions to `fleet` without anybody asking.
//!
//! The switch retires every old permission and brings it back only through a card that a
//! person answers. So only a vault that has nothing to retire may move by itself. A vault
//! with old permissions keeps them until somebody runs `ck auth secret switch start`.
//!
//! This file reads what the vault's own rows can tell. The remaining readiness checks need
//! other modules or the sync writer; the daemon makes them with the same code as the command.

use rusqlite::{params, Connection, OptionalExtension};

use super::super::{
    computer_was_removed, secret_catch_up::caught_up_in, secrets, FleetRecordTransaction,
};
use crate::store::{
    fleet_store::CURRENT_FLEET_SETTING, get_sql_uint, store_agent_secrets::secret_home_role_conn,
    EncryptedStore, SecretHomeRole, SecretSwitchLocalState, SyncStatus,
};

/// Why a vault still in `forwarded` does not move by itself now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomaticSwitchHold {
    /// It holds old permissions that do not end by themselves. Only the command moves it.
    PermissionsHeld {
        count: u64,
    },
    /// All its `count` old permissions are temporary; the last one ends at `ends_at_ms`.
    PermissionsEnding {
        count: u64,
        ends_at_ms: i64,
    },
    /// A run of the command was prepared and is not committed yet.
    RunInProgress,
    /// Somebody can still answer an open request; the last one ends at `ends_at_ms`.
    RequestOpen {
        ends_at_ms: i64,
    },
    /// The secret-home setting is incomplete or cannot be read.
    SecretHomeUnusable,
    SecretsSyncOff,
    /// Agents and Projects has not named the person's group of computers here yet, or this
    /// computer was removed from the person's account.
    FleetUnnamed,
    /// Connected Devices has not reported that group's records delivered here yet.
    NothingDelivered,
}

impl AutomaticSwitchHold {
    /// Whether the vault gets past this hold without anybody changing a setting or running a
    /// command. What the other modules lack decides then, so it is worth asking them already.
    pub fn ends_by_itself(self) -> bool {
        match self {
            Self::PermissionsEnding { .. }
            | Self::RunInProgress
            | Self::RequestOpen { .. }
            | Self::FleetUnnamed
            | Self::NothingDelivered => true,
            Self::PermissionsHeld { .. } | Self::SecretHomeUnusable | Self::SecretsSyncOff => false,
        }
    }
}

/// What the vault's own rows say about an automatic move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutomaticSwitchState {
    /// The vault has moved already.
    Switched,
    Held(AutomaticSwitchHold),
    /// Nothing in the store is in the way; the checks outside it decide.
    Clear,
}

impl AutomaticSwitchState {
    /// Read the state from one connection, without the master key, so `ck auth status` can
    /// explain it too.
    pub fn read(conn: &Connection, now_ms: i64) -> rusqlite::Result<Self> {
        Self::read_with_catch_up(conn, now_ms, |_| Ok(false))
    }

    fn read_with_catch_up(
        conn: &Connection,
        now_ms: i64,
        eligible: impl FnOnce(&str) -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<Self> {
        if secrets::permission_mode_is_fleet(conn)? {
            return Ok(Self::Switched);
        }
        Ok(hold(conn, now_ms, eligible)?.map_or(Self::Clear, Self::Held))
    }
}

fn hold(
    conn: &Connection,
    now_ms: i64,
    eligible: impl FnOnce(&str) -> rusqlite::Result<bool>,
) -> rusqlite::Result<Option<AutomaticSwitchHold>> {
    if let Some(held) = live_permissions(conn, now_ms)? {
        return Ok(Some(held));
    }
    let run_in_progress: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM secret_switch_runs WHERE committed_at_ms IS NULL)",
        [],
        |row| row.get(0),
    )?;
    if run_in_progress {
        return Ok(Some(AutomaticSwitchHold::RunInProgress));
    }
    // The vault takes an answer until just before the request's end, and never after it.
    let ends_at_ms: Option<i64> = conn.query_row(
        "SELECT MAX(request_expires_at_ms) FROM (
             SELECT request_expires_at_ms, consumed FROM secret_pending_requests
             UNION ALL SELECT request_expires_at_ms, consumed FROM flow_entry_requests)
         WHERE consumed = 0 AND request_expires_at_ms > ?1",
        [now_ms],
        |row| row.get(0),
    )?;
    if let Some(ends_at_ms) = ends_at_ms {
        return Ok(Some(AutomaticSwitchHold::RequestOpen { ends_at_ms }));
    }
    if matches!(
        secret_home_role_conn(conn),
        SecretHomeRole::RemoteSetupIncomplete { .. } | SecretHomeRole::StoreError
    ) {
        return Ok(Some(AutomaticSwitchHold::SecretHomeUnusable));
    }
    if !EncryptedStore::secrets_sync_read_only(conn)? {
        return Ok(Some(AutomaticSwitchHold::SecretsSyncOff));
    }
    let fleet: Option<String> = conn
        .query_row(
            "SELECT value FROM settings WHERE name = ?1 AND value <> ''",
            [CURRENT_FLEET_SETTING],
            |row| row.get(0),
        )
        .optional()?;
    // A computer that was removed from the person's account belongs to no group either.
    let removed = computer_was_removed(conn)?;
    // The command accepts a vault without a named fleet when it has no permission to put on
    // a card. Here that would move every vault at its first start, before anything shows
    // that an approved permission can arrive.
    let Some(fleet) = fleet.filter(|_| !removed) else {
        return Ok(Some(AutomaticSwitchHold::FleetUnnamed));
    };
    if !eligible(&fleet)? {
        return Ok(Some(AutomaticSwitchHold::NothingDelivered));
    }
    Ok(None)
}

/// The old permissions the commit would take away. Connection items stay in use after the
/// switch, and a temporary permission that has ended gives nobody anything, so neither counts.
fn live_permissions(
    conn: &Connection,
    now_ms: i64,
) -> rusqlite::Result<Option<AutomaticSwitchHold>> {
    let (lasting, temporary, ends_at_ms): (u64, u64, Option<i64>) = conn.query_row(
        "SELECT (SELECT COUNT(*) FROM secret_grants WHERE duration = 'permanent')
              + (SELECT COUNT(*) FROM secret_flow_grants)
              + (SELECT COUNT(*) FROM flow_entry_grants WHERE connect_ref IS NULL),
                COUNT(*), MAX(expires_at_ms)
           FROM secret_grants WHERE duration <> 'permanent' AND expires_at_ms > ?1",
        params![now_ms],
        |row| Ok((get_sql_uint(row, 0)?, get_sql_uint(row, 1)?, row.get(2)?)),
    )?;
    Ok(if lasting > 0 {
        Some(AutomaticSwitchHold::PermissionsHeld { count: lasting })
    } else {
        ends_at_ms.map(|ends_at_ms| AutomaticSwitchHold::PermissionsEnding {
            count: temporary,
            ends_at_ms,
        })
    })
}

impl EncryptedStore {
    /// Read readiness with the open store's live gate, in the same snapshot as its rows.
    pub fn automatic_switch_state(
        &self,
        now_ms: i64,
    ) -> Result<AutomaticSwitchState, crate::StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                AutomaticSwitchState::read_with_catch_up(&read, now_ms, |fleet| {
                    caught_up_in(self, &read, fleet)
                })
            })
            .map_err(Into::into)
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn automatic_switch_state(
        &self,
        now_ms: i64,
    ) -> rusqlite::Result<AutomaticSwitchState> {
        AutomaticSwitchState::read_with_catch_up(self.tx, now_ms, |fleet| {
            caught_up_in(self.vault(), self.tx, fleet)
        })
    }

    /// What the readiness checks read from this vault, as this transaction sees it.
    pub(crate) fn switch_readiness_state(
        &self,
    ) -> rusqlite::Result<(SecretSwitchLocalState, SyncStatus)> {
        Ok((
            self.store.secret_switch_local_state_in(self.tx)?,
            self.store.sync_status_in(self.tx)?,
        ))
    }
}
