//! Display-only evidence of a shown grant removal. The intent and the checked revoke
//! still own submission and permission state, respectively.

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::{params, Row};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::{
    get_sql_optional_uint, get_sql_uint, sql_i64, EncryptedStore, FleetRecordTransaction,
    RecordKey, ShownGrant, ShownHolder, StoreOpError,
};
use crate::fleet_record_guard::record_duration;

#[derive(Serialize, Deserialize)]
pub(in crate::store) struct ShownDisplay {
    pub name: String,
    holder: ShownHolder,
    duration: String,
    methods: Option<Vec<String>>,
    sign_in: bool,
}

impl ShownDisplay {
    pub(in crate::store) fn from_grant(grant: &ShownGrant) -> Self {
        Self {
            name: grant.name.clone(),
            duration: record_duration(&json!(grant.holder), grant.expires_at_ms).to_owned(),
            holder: grant.holder.clone(),
            methods: grant.methods.clone(),
            sign_in: grant.sign_in,
        }
    }

    pub(in crate::store) fn grant(&self, key: &RecordKey, expires: Option<u64>) -> Value {
        let mut grant = json!({
            "grant_id": key.id, "record_digest": key.digest, "duration": self.duration,
            "holder": self.holder, "state": "live",
        });
        if let Some(expires) = expires {
            grant["expires_at_ms"] = json!(expires);
        }
        if let Some(methods) = &self.methods {
            grant["methods"] = json!(methods);
        }
        if self.sign_in {
            grant["sign_in"] = json!(true);
        }
        grant
    }
}

/// Identity from before a status/roster lookup. A write must still match this row after
/// the lookup, including its pairing and the exact still-pending revoke, if any.
pub struct ShownRevokeProbe {
    fleet: String,
    pub grant_id: String,
    pub target: String,
    pub fingerprint: String,
    pub revoke: Option<RecordKey>,
    pub expires_at_ms: Option<u64>,
    time: u64,
}

impl ShownRevokeProbe {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let confirmed = get_sql_optional_uint(row, 8)?;
        Ok(Self {
            fleet: row.get(0)?,
            grant_id: row.get(1)?,
            target: row.get(2)?,
            fingerprint: row.get(3)?,
            expires_at_ms: get_sql_optional_uint(row, 4)?,
            revoke: if confirmed.is_some() {
                None
            } else {
                Some(RecordKey {
                    id: row.get(6)?,
                    digest: row.get(7)?,
                })
            },
            time: match confirmed {
                Some(time) => time,
                None => get_sql_uint(row, 5)?,
            },
        })
    }
}

const KEPT_COLUMNS: &str = "fleet_id, grant_id, target_computer_id, pairing_fingerprint,
    expires_at_ms, pressed_at_ms, revoke_id, revoke_digest, confirmed_at_ms";

pub(in crate::store) type ShownRow = ((String, String, RecordKey), Value);

#[derive(Default)]
pub(in crate::store) struct KeptShownRows {
    pub rows: Vec<ShownRow>,
    pub covered: BTreeSet<(String, String)>,
    pub incomplete: bool,
}

impl EncryptedStore {
    pub fn fleet_shown_revoke_probes(&self) -> Result<Vec<ShownRevokeProbe>, StoreOpError> {
        self.with_shown_read(|tx| {
            if !tx.permission_mode_is_fleet()? {
                return Ok(Vec::new());
            }
            let mut query = tx.connection().prepare(&format!(
                "SELECT {KEPT_COLUMNS} FROM fleet_pending_shown_revokes WHERE fleet_id = ?1
                 ORDER BY grant_id, target_computer_id"
            ))?;
            let rows = query.query_map([tx.current_fleet()?], ShownRevokeProbe::read)?;
            rows.collect()
        })
    }

    /// Recheck the rows that preceded the network lookup before acting on its evidence.
    pub fn settle_shown_revokes(
        &self,
        probes: &[ShownRevokeProbe],
        roster: Option<&BTreeMap<String, String>>,
        ended_pairings: &BTreeSet<(String, String)>,
        applied: &BTreeSet<(String, RecordKey)>,
        now: u64,
    ) -> Result<(), StoreOpError> {
        if !probes.iter().any(|probe| {
            probe.ended_context(ended_pairings, now) || probe.confirmed_by(roster, applied)
        }) {
            return Ok(());
        }
        self.fenced_write(|tx| {
            let fleet = FleetRecordTransaction::for_read(tx, self).current_fleet()?;
            for probe in probes.iter().filter(|probe| probe.fleet == fleet) {
                let context_ended = probe.ended_context(ended_pairings, now);
                if !context_ended && !probe.confirmed_by(roster, applied) {
                    continue;
                }
                let id = probe.revoke.as_ref().map(|key| &key.id);
                let digest = probe.revoke.as_ref().map(|key| &key.digest);
                let time = sql_i64(probe.time)?;
                let row = params![fleet, probe.grant_id, probe.target, probe.fingerprint,
                    time, id, digest];
                if context_ended {
                    tx.execute(&format!("DELETE FROM fleet_pending_shown_revokes WHERE {SAME_KEPT_ROW}"), row)?;
                } else {
                    // The marker is needed only until the checked signed revoke returns.
                    // If it already returned, the checked suppression takes over at once.
                    let checked = tx.execute(&format!(
                        "DELETE FROM fleet_pending_shown_revokes WHERE {SAME_KEPT_ROW} AND EXISTS (
                           SELECT 1 FROM fleet_secret_off_target_removal_intents
                           WHERE fleet_id = ?1 AND grant_id = ?2 AND target_computer_id = ?3
                             AND record_id = ?6 AND record_digest = ?7 AND completed_at_ms IS NOT NULL
                         )"), row)?;
                    if checked == 0 {
                        tx.execute(&format!(
                            "UPDATE fleet_pending_shown_revokes SET grant_digest = NULL,
                               display_json = NULL, expires_at_ms = NULL, pressed_at_ms = NULL,
                               revoke_id = NULL, revoke_digest = NULL, confirmed_at_ms = ?8
                             WHERE {SAME_KEPT_ROW}"),
                            params![fleet, probe.grant_id, probe.target, probe.fingerprint,
                                time, id, digest, sql_i64(now)?],
                        )?;
                    }
                }
            }
            Ok(())
        }).map_err(Into::into)
    }
}

const SAME_KEPT_ROW: &str = "fleet_id = ?1 AND grant_id = ?2 AND target_computer_id = ?3
    AND pairing_fingerprint = ?4 AND COALESCE(pressed_at_ms, confirmed_at_ms) = ?5
    AND revoke_id IS ?6 AND revoke_digest IS ?7";

impl ShownRevokeProbe {
    fn ended_context(&self, ended_pairings: &BTreeSet<(String, String)>, now: u64) -> bool {
        self.expires_at_ms.is_some_and(|expires| expires <= now)
            || ended_pairings.contains(&(self.target.clone(), self.fingerprint.clone()))
    }

    fn confirmed_by(
        &self,
        roster: Option<&BTreeMap<String, String>>,
        applied: &BTreeSet<(String, RecordKey)>,
    ) -> bool {
        roster.and_then(|roster| roster.get(&self.target)) == Some(&self.fingerprint)
            && self
                .revoke
                .as_ref()
                .is_some_and(|key| applied.contains(&(self.target.clone(), key.clone())))
    }
}

impl FleetRecordTransaction<'_, '_> {
    pub(in crate::store) fn kept_shown_rows(
        &self,
        now: u64,
        kept: &mut KeptShownRows,
    ) -> rusqlite::Result<()> {
        let mut query = self.connection().prepare(&format!(
            "SELECT {KEPT_COLUMNS}, grant_digest, display_json FROM fleet_pending_shown_revokes
             WHERE fleet_id = ?1 AND (expires_at_ms IS NULL OR expires_at_ms > ?2)"
        ))?;
        let mut rows = query.query(params![self.current_fleet()?, sql_i64(now)?])?;
        while let Some(row) = rows.next()? {
            let Ok(probe) = ShownRevokeProbe::read(row) else {
                kept.incomplete = true;
                continue;
            };
            if probe.revoke.is_none() {
                kept.covered.insert((probe.grant_id, probe.target));
                continue;
            }
            let display = row
                .get::<_, String>(10)
                .ok()
                .and_then(|raw| serde_json::from_str::<ShownDisplay>(&raw).ok());
            let (Some(display), Ok(digest)) = (display, row.get::<_, String>(9)) else {
                kept.incomplete = true;
                continue;
            };
            let computer = format!(
                "{}{}",
                crate::federation::MEMBER_ID_PREFIX,
                probe.fingerprint
            );
            let key = RecordKey {
                id: probe.grant_id.clone(),
                digest,
            };
            let mut grant = display.grant(&key, probe.expires_at_ms);
            grant["removing"] = json!(true);
            grant["removing_since_ms"] = json!(probe.time);
            let entry = json!({"computer": computer, "name": display.name,
                "grant": grant, "can_revoke": false});
            kept.rows.push(((computer, display.name, key), entry));
            kept.covered.insert((probe.grant_id, probe.target));
        }
        Ok(())
    }

    pub(in crate::store) fn keep_pending_shown_revoke(
        &self,
        grant: &ShownGrant,
        fingerprint: &str,
        revoke: &RecordKey,
        now: u64,
    ) -> rusqlite::Result<()> {
        let display = serde_json::to_string(&ShownDisplay::from_grant(grant))
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        self.connection().execute(
            "INSERT INTO fleet_pending_shown_revokes
             (fleet_id, grant_id, target_computer_id, pairing_fingerprint, grant_digest,
              display_json, expires_at_ms, pressed_at_ms, revoke_id, revoke_digest)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                grant.fleet,
                grant.key.id,
                grant.target,
                fingerprint,
                grant.key.digest,
                display,
                grant.expires_at_ms.map(sql_i64).transpose()?,
                sql_i64(now)?,
                revoke.id,
                revoke.digest
            ],
        )?;
        Ok(())
    }

    pub(in crate::store) fn has_confirmed_shown_revoke(
        &self,
        grant: &ShownGrant,
    ) -> rusqlite::Result<bool> {
        self.connection().query_row(
            "SELECT EXISTS (SELECT 1 FROM fleet_pending_shown_revokes
             WHERE fleet_id = ?1 AND grant_id = ?2 AND target_computer_id = ?3
               AND confirmed_at_ms IS NOT NULL)",
            params![grant.fleet, grant.key.id, grant.target],
            |row| row.get(0),
        )
    }
}
