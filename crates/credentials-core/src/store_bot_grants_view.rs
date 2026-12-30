use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Transaction};
use serde::Serialize;

use super::{
    fleet_records::FleetRecordTransaction, get_sql_uint, grant_revoke_barrier, read_schema_version,
    sha256_hex_of_bytes, EncryptedStore, PolicyTokenError, StoreOpError,
};
use crate::fleet_record_guard::fleet_inventory;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BotGrantBinding {
    pub service: String,
    pub agent: String,
    pub identity: String,
    pub resources: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct BotGrantsSnapshot {
    pub mode: &'static str,
    pub generation: u64,
    pub bindings: Vec<BotGrantBinding>,
    #[serde(skip)]
    pub next_expiry_ms: Option<u64>,
    #[serde(skip)]
    pub shared_paused: bool,
}

struct Recorded {
    generation: u64,
    digest: Option<String>,
    dirty: bool,
}

impl Recorded {
    fn read(tx: &Transaction<'_>) -> rusqlite::Result<Self> {
        tx.prepare_cached(
            "SELECT generation, digest, dirty FROM bot_grants_view WHERE singleton = 1",
        )?
        .query_row([], |row| {
            Ok(Self {
                generation: get_sql_uint(row, 0)?,
                digest: row.get(1)?,
                dirty: row.get(2)?,
            })
        })
    }

    fn record(self, tx: &Transaction<'_>, digest: Option<String>) -> rusqlite::Result<u64> {
        let changed = self.digest != digest;
        if self.dirty || changed {
            tx.query_row(
                "UPDATE bot_grants_view SET generation = generation + ?1, digest = ?2, dirty = 0
                 WHERE singleton = 1 RETURNING generation",
                params![changed, digest],
                |row| get_sql_uint(row, 0),
            )
        } else {
            Ok(self.generation)
        }
    }
}

struct Projection {
    bindings: Vec<BotGrantBinding>,
    next_expiry_ms: Option<u64>,
}

/// What a read finds. Consumers take bindings away when they disappear from this view, so
/// a view that has to leave some out for now must never be served or recorded as whole.
enum Reading {
    Whole(Projection),
    RevocationsPending,
}

impl Projection {
    fn read(
        tx: &Transaction<'_>,
        store: &EncryptedStore,
        now: u64,
        closed_at_snapshot: bool,
    ) -> rusqlite::Result<Reading> {
        let records = FleetRecordTransaction::for_read(tx, store);
        let mut pairs = BTreeMap::<(String, String), BTreeSet<String>>::new();
        let mut next_expiry_ms = None;
        for pair in fleet_inventory(&records, now)? {
            if grant_revoke_barrier::fleet_grant_is_gated_in_snapshot(
                tx,
                closed_at_snapshot || store.grant_revoke_barrier().is_closed(),
                &pair.key,
            )? {
                return Ok(Reading::RevocationsPending);
            }
            // Inventory already checked that this is the unique active App and
            // that its recorded agent is the row's holder.
            let app_id = pair.row.subject["id"]
                .as_str()
                .and_then(|id| id.strip_prefix("github_app:"))
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let agent = pair.row.holder["agent_id"]
                .as_str()
                .ok_or(rusqlite::Error::InvalidQuery)?;
            let resource = pair.row.resource["key"]
                .as_str()
                .and_then(|key| key.strip_prefix("github:"))
                .ok_or(rusqlite::Error::InvalidQuery)?;
            pairs
                .entry((agent.to_owned(), app_id.to_owned()))
                .or_default()
                .insert(resource.to_ascii_lowercase());
            if let Some(expiry) = pair.expires_at_ms {
                next_expiry_ms = Some(next_expiry_ms.map_or(expiry, |next: u64| next.min(expiry)));
            }
        }
        let mut app = tx.prepare_cached(
            "SELECT credential_id FROM credentials WHERE state = 'active' AND github_app_id = ?1",
        )?;
        let mut bindings = pairs
            .into_iter()
            .map(|((agent, app_id), resources)| {
                Ok(BotGrantBinding {
                    service: "github".into(),
                    agent,
                    identity: app.query_row([app_id], |row| row.get(0))?,
                    resources: resources.into_iter().collect(),
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        bindings.sort_unstable_by(|a, b| (&a.agent, &a.identity).cmp(&(&b.agent, &b.identity)));
        Ok(Reading::Whole(Self {
            bindings,
            next_expiry_ms,
        }))
    }

    fn digest(&self) -> rusqlite::Result<Option<String>> {
        serde_json::to_vec(&self.bindings)
            .map(|bytes| Some(sha256_hex_of_bytes(&bytes)))
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))
    }

    fn snapshot(self, generation: u64, shared_paused: bool) -> BotGrantsSnapshot {
        BotGrantsSnapshot {
            mode: "grants",
            generation,
            bindings: self.bindings,
            next_expiry_ms: self.next_expiry_ms,
            shared_paused,
        }
    }
}

impl EncryptedStore {
    pub(super) fn refresh_dirty_bot_grants(
        &self,
        tx: &Transaction<'_>,
        clock: impl FnOnce() -> u64,
    ) -> rusqlite::Result<()> {
        let recorded = match Recorded::read(tx) {
            // Offline writers and migration tests may open an older schema.
            Err(rusqlite::Error::SqliteFailure(_, Some(ref message)))
                if message == "no such table: bot_grants_view" && read_schema_version(tx)? < 70 =>
            {
                return Ok(());
            }
            result => result?,
        };
        if recorded.dirty {
            // While removals are pending the view stays dirty; the first whole read after
            // them records it.
            if let Reading::Whole(view) = Projection::read(tx, self, clock(), false)? {
                recorded.record(tx, view.digest()?)?;
            }
        }
        Ok(())
    }

    /// Return the projection and generation from the same SQLite snapshot. If
    /// expiry changed the view, recompute it in the transaction that records the
    /// new generation so concurrent commits cannot separate the two. A fleet pause
    /// leaves bindings listed: the inventory alone is not permission to act, and
    /// the vault can refuse token release. Refuses while the local revocation queue
    /// would leave bindings out, and then records nothing.
    pub fn bot_grants_snapshot(
        &self,
        clock: impl Fn() -> u64,
    ) -> Result<BotGrantsSnapshot, StoreOpError> {
        let closed_at_snapshot = self.grant_revoke_barrier().is_closed();
        let evaluate = |tx: &Transaction<'_>, write: bool| {
            match super::policy_token::serving_role(tx) {
                Ok(()) => {}
                Err(PolicyTokenError::NotFound) => return Ok(Err(StoreOpError::NotFound)),
                Err(_) => return Err(rusqlite::Error::InvalidQuery),
            }
            let view = match Projection::read(tx, self, clock(), !write && closed_at_snapshot)? {
                Reading::Whole(view) => view,
                Reading::RevocationsPending => {
                    return Ok(Err(StoreOpError::GrantRevocationsPending));
                }
            };
            let recorded = Recorded::read(tx)?;
            let digest = view.digest()?;
            let generation = if write {
                recorded.record(tx, digest)?
            } else if recorded.dirty || recorded.digest != digest {
                return Ok(Ok(None));
            } else {
                recorded.generation
            };
            let records = FleetRecordTransaction::for_read(tx, self);
            let fleet = records.current_fleet()?;
            let shared_paused = !fleet.is_empty() && records.fleet_is_paused(&fleet)?;
            Ok(Ok(Some(view.snapshot(generation, shared_paused))))
        };
        let read = self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            evaluate(&tx, false)
        })??;
        if let Some(view) = read {
            return Ok(view);
        }
        self.fenced_write(|tx| evaluate(tx, true))??.ok_or_else(|| {
            StoreOpError::from(super::StoreError::Backend(
                "missing bot grants snapshot".into(),
            ))
        })
    }
}
