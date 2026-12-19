//! The grant states paired computers report for the inert copies this vault keeps, and this
//! vault's own answer to `federation.secret_grant_states`.
//!
//! A report says whether the target serves one exact record (id and digest) of a grant
//! that lists only that target. The answering vault speaks only about its own computer,
//! so it discloses nothing the asker's copies don't already hold.

use std::collections::BTreeMap;

use rusqlite::OptionalExtension;
use serde_json::{json, Value};

use super::{EncryptedStore, FleetRecordTransaction, RecordKey, StoreOpError};
use crate::fleet_record_guard::{own_secret_grants, OwnGrantState};

/// THRESHOLD: the most records one `federation.secret_grant_states` request may name.
pub const MAX_GRANT_STATE_RECORDS: usize = 256;

/// A report counts for this long after it arrives. After that the copy lists as
/// `unconfirmed` until a new answer comes in.
pub const GRANT_STATE_FRESH_MS: i64 = 300_000;

/// What the target said about one record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportedGrantState {
    /// The target serves the record.
    Live,
    /// The target holds the record without serving it.
    Held,
    /// The target has no accepted grant with this record id and digest for itself.
    Absent,
}

impl ReportedGrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Held => "held",
            Self::Absent => "absent",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "live" => Some(Self::Live),
            "held" => Some(Self::Held),
            "absent" => Some(Self::Absent),
            _ => None,
        }
    }
}

/// One copy: the computer the grant targets (its machine id, 32 lowercase hex) and the
/// exact record.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CopyKey {
    pub computer: String,
    pub key: RecordKey,
}

/// The last answer a target gave about one copy, with the time it arrived here.
#[derive(Clone, Debug, PartialEq)]
pub struct GrantStateReport {
    pub state: ReportedGrantState,
    /// The target's `sync` member for the grant's secret name, when it is synced there.
    pub sync: Option<Value>,
    /// True when the name is the target's own unsynced secret.
    pub local: bool,
    pub received_at_ms: i64,
}

impl GrantStateReport {
    /// Whether the report arrived within [`GRANT_STATE_FRESH_MS`] before `now_ms`. A report
    /// stamped after `now_ms` (the clock went back) is not fresh.
    pub fn fresh_at(&self, now_ms: i64) -> bool {
        now_ms
            .checked_sub(self.received_at_ms)
            .is_some_and(|age| (0..=GRANT_STATE_FRESH_MS).contains(&age))
    }
}

/// Reports by copy. The daemon keeps them in memory; the Secrets page listing reads them.
pub type GrantStateReports = BTreeMap<CopyKey, GrantStateReport>;

impl EncryptedStore {
    /// Answer `federation.secret_grant_states` for this computer, `machine`: one entry per
    /// requested record, in request order, `{grant_id, record_digest, state, sync?, local?}`.
    /// `state` is `live` or `held` from this computer's own accepted grant with exactly that
    /// id and digest (one listing only this computer), otherwise `absent`. A known grant also
    /// carries this vault's `sync` member for its secret name, or `local: true` when the name
    /// is a secret here that isn't synced. The caller checks the request's shape and bounds.
    pub fn fleet_secret_grant_states(
        &self,
        machine: &str,
        records: &[RecordKey],
        now_ms: i64,
    ) -> Result<Vec<Value>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let tx = FleetRecordTransaction::for_read(&read, self);
                let now = u64::try_from(now_ms).unwrap_or_default();
                let own = own_secret_grants(&tx, machine, now)?;
                let mut inventory = None;
                let mut states = Vec::with_capacity(records.len());
                for record in records {
                    let rows: Vec<_> = own.iter().filter(|grant| grant.key == *record).collect();
                    let mut entry = json!({
                        "grant_id": record.id,
                        "record_digest": record.digest,
                        "state": ReportedGrantState::Absent.as_str(),
                    });
                    if let Some(first) = rows.first() {
                        let state = if rows.iter().any(|row| row.state == OwnGrantState::Live) {
                            ReportedGrantState::Live
                        } else {
                            ReportedGrantState::Held
                        };
                        entry["state"] = json!(state.as_str());
                        let inventory = match &mut inventory {
                            Some(inventory) => inventory,
                            None => inventory.insert(crate::store::sync::inventory_from_snapshot(
                                &read,
                                &self.key,
                                crate::store::sync::ConflictDomain::Secret,
                            )?),
                        };
                        if let Some(sync) = inventory.get(&first.name) {
                            entry["sync"] = json!(sync.live);
                        } else if secret_exists(&read, &first.name)? {
                            entry["local"] = json!(true);
                        }
                    }
                    states.push(entry);
                }
                Ok(states)
            })
            .map_err(Into::into)
    }
}

fn secret_exists(conn: &rusqlite::Connection, name: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM agent_secrets WHERE name = ?1",
            [name],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}
