//! Read-only sync inventory. Values are used only to count live duplicate groups.

use super::*;
use crate::federation::is_lower_hex_16_bytes;
use crate::sync_seal::SecretsMode;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;

const STATUS_BINDINGS: &str = "sync.status_bindings";
/// The secrets mode each verified peer's signed key entry states, as
/// `[fingerprint, stream_key, mode]` rows. Like the binding view this is a
/// status observation, not authority: nothing may gate on it except the switch
/// preflight, which must treat a missing or stale value as unknown. Rows are
/// dropped when the peer leaves the binding view, when its key entry stops
/// verifying, or when its stream is replaced, so the list never outgrows the
/// bound peers.
const STATUS_SECRETS_MODES: &str = "sync.status_secrets_modes";
pub const SYNC_HANDOVER_UNAVAILABLE: &str = "handover_unavailable";
pub(super) const KEY_MISSING: &str = "key_missing";

#[derive(Debug, Serialize)]
pub struct SyncStatus {
    pub health: &'static str,
    pub abandon_id: Option<String>,
    pub recovery_pending: bool,
    pub owned_items: u64,
    pub outgoing_notes: u64,
    pub duplicates: u64,
    pub peers: Vec<SyncPeerStatus>,
    pub held_rows: Vec<SyncHeldRow>,
}

#[derive(Debug, Default, Serialize)]
pub struct SyncPeerStatus {
    pub fingerprint: String,
    pub stream_key: String,
    pub box_id: Option<String>,
    pub bound: Option<bool>,
    pub last_written: Option<String>,
    pub last_delivered: Option<String>,
    pub last_read: Option<String>,
    pub last_applied: Option<String>,
    pub local_items: Option<u64>,
    pub local_notes: Option<u64>,
    pub retained_items: Option<usize>,
    pub retained_notes: Option<usize>,
    pub duplicates: u64,
    pub first_abandon_generation: Option<String>,
    pub retained_abandon_id: Option<String>,
    /// The feedback floor in this peer's retained list: the highest generation of this
    /// vault's stream that the peer reports having applied. It may stay below
    /// `last_delivered` although the peer has applied that list: a peer doesn't write a
    /// list only to confirm one.
    pub retained_for_you_floor: Option<String>,
    pub refusal_counts: BTreeMap<String, u64>,
    pub conditions: Vec<String>,
    /// What the peer's last verified key entry says about its secret
    /// permissions; `None` (JSON `null`) when it said nothing or is unknown.
    pub secrets_mode: Option<SecretsMode>,
}

impl SyncPeerStatus {
    /// Whether nothing of this peer has ever arrived: no list, and no key that this vault
    /// refused.
    pub fn never_heard_from(&self) -> bool {
        // The store writes generation 0 for a peer that it has only sent to.
        self.last_read.as_deref().unwrap_or("0") == "0"
            && self.last_applied.is_none()
            && self.duplicates == 0
            && self.conditions.iter().all(|reason| reason == KEY_MISSING)
    }
}

#[derive(Debug, Serialize)]
pub struct SyncHeldRow {
    pub selector: String,
    pub fingerprint: String,
    pub stream_key: String,
}

impl SyncStatus {
    /// The mode each paired vault's last verified key entry states, by device
    /// fingerprint, for every fingerprint the binding view lists. A fingerprint
    /// whose bound stream is not exactly one, or whose entry stated no mode, maps
    /// to `None`: unknown, which the secrets switch's readiness check treats as
    /// not switched.
    pub fn peer_secrets_modes(&self) -> BTreeMap<String, Option<SecretsMode>> {
        let mut modes = BTreeMap::new();
        for peer in self.peers.iter().filter(|peer| peer.bound == Some(true)) {
            modes
                .entry(peer.fingerprint.clone())
                .and_modify(|mode| *mode = None)
                .or_insert(peer.secrets_mode);
        }
        modes
    }

    /// Open a consistent snapshot without acquiring the writer lease or seeding sync state.
    pub fn read(path: &Path, key: &MasterKey) -> Result<Self, StoreOpError> {
        let conn = crate::usable::open_store_read_only(path)
            .map_err(|_| StoreOpError::Encode("could not open vault sync status".into()))?;
        let map_err =
            |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        read_status(&tx, key).map_err(map_err)
    }
}

impl EncryptedStore {
    /// The same report as [`SyncStatus::read`], from one snapshot of the open store,
    /// for daemon checks that must not wait for the writer lease.
    pub fn sync_status(&self) -> Result<SyncStatus, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let read = conn.unchecked_transaction()?;
            self.sync_status_in(&read)
        })?)
    }

    /// [`Self::sync_status`] as the caller's transaction sees it.
    pub(in crate::store) fn sync_status_in(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> rusqlite::Result<SyncStatus> {
        read_status(tx, &self.key)
    }

    pub fn sync_degraded(&self) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_conditions WHERE active = 1 AND reason <> ?1)",
                [KEY_MISSING],
                |r| r.get(0),
            )
        })?)
    }

    /// Read the current condition names without opening any saved values.
    pub fn active_sync_conditions(&self) -> Result<BTreeSet<String>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let mut stmt =
                conn.prepare("SELECT DISTINCT reason FROM sync_conditions WHERE active = 1")?;
            let rows = stmt.query_map([], |row| row.get(0))?;
            rows.collect()
        })?)
    }

    /// Save the last complete binding view for the lease-free status reader.
    /// This observation is never used to authorize transport.
    ///
    /// `still_current` runs once the write fence is held and before anything is
    /// written; returning false records nothing. It must not access the store.
    pub fn record_sync_status_bindings(
        &self,
        mut bindings: Vec<(String, String, String)>,
        still_current: impl FnOnce() -> bool,
    ) -> Result<(), StoreOpError> {
        bindings.sort_unstable();
        let encoded = serde_json::to_string(&bindings)
            .map_err(|_| StoreOpError::Encode("could not encode sync status bindings".into()))?;
        Ok(self.fenced_write(|tx| {
            if !still_current() {
                return Ok(());
            }
            if federation_store::read_setting(tx, STATUS_BINDINGS)?.as_deref() != Some(&encoded) {
                federation_store::write_setting_tx(tx, STATUS_BINDINGS, &encoded)?;
            }
            edit_secrets_modes_tx(tx, |modes| {
                modes.retain(|(fingerprint, stream, _)| {
                    bindings
                        .iter()
                        .any(|(fp, st, _)| fp == fingerprint && st == stream)
                });
            })
        })?)
    }

    pub fn clear_sync_condition(
        &self,
        fingerprint: &str,
        reason: &str,
        actor: &str,
    ) -> Result<bool, StoreOpError> {
        if !is_lower_hex_16_bytes(fingerprint) || reason != SYNC_HANDOVER_UNAVAILABLE {
            return Err(StoreOpError::Encode(
                "invalid_params: only handover_unavailable may be cleared".into(),
            ));
        }
        Ok(self.fenced_write(|tx| {
            let cleared = tx.execute(
                "UPDATE sync_conditions SET active = 0 WHERE fingerprint = ?1 AND reason = ?2 AND active = 1",
                params![fingerprint, SYNC_HANDOVER_UNAVAILABLE],
            )? != 0;
            if cleared {
                append_audit_tx(tx, &self.audit_key, &AuditRecord {
                    op: AuditOp::SyncClearCondition,
                    credential_id: Some(fingerprint.into()),
                    actor: actor.into(),
                    payload_hash: None,
                        alarm: Some(AlarmReason::AdminWrite),
                })?;
            }
            Ok(cleared)
        })?)
    }
}

type Binding = (String, String, String);
type Peers = BTreeMap<(String, String), SyncPeerStatus>;
type SecretsModes = Vec<(String, String, SecretsMode)>;

fn read_secrets_modes(conn: &Connection) -> rusqlite::Result<Option<SecretsModes>> {
    federation_store::read_setting(conn, STATUS_SECRETS_MODES)?
        .map(|view| {
            serde_json::from_str(&view)
                .map_err(|_| rusqlite_err("invalid sync status secrets modes"))
        })
        .transpose()
}

/// Change the recorded secrets modes inside the caller's write transaction.
/// An unreadable stored value is replaced rather than reported: it is only a
/// status observation and must never stop a sync write.
pub(super) fn edit_secrets_modes_tx(
    tx: &rusqlite::Transaction<'_>,
    edit: impl FnOnce(&mut SecretsModes),
) -> rusqlite::Result<()> {
    let stored = federation_store::read_setting(tx, STATUS_SECRETS_MODES)?;
    let mut modes: SecretsModes = stored
        .as_deref()
        .and_then(|view| serde_json::from_str(view).ok())
        .unwrap_or_default();
    edit(&mut modes);
    modes.sort_unstable_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let encoded = serde_json::to_string(&modes)
        .map_err(|_| rusqlite_err("could not encode sync status secrets modes"))?;
    // Leave the store untouched while no peer has ever stated a mode.
    if stored.as_deref() != Some(&encoded) && (stored.is_some() || !modes.is_empty()) {
        federation_store::write_setting_tx(tx, STATUS_SECRETS_MODES, &encoded)?;
    }
    Ok(())
}

/// Record what a just-verified key entry says for this stream, and forget the
/// fingerprint's other streams, which the verified target has just replaced.
pub(super) fn record_verified_secrets_mode_tx(
    tx: &rusqlite::Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
    mode: Option<SecretsMode>,
) -> rusqlite::Result<()> {
    edit_secrets_modes_tx(tx, |modes| {
        modes.retain(|(fp, _, _)| fp != fingerprint);
        if let Some(mode) = mode {
            modes.push((fingerprint.into(), stream_key.into(), mode));
        }
    })
}

/// Forget the mode of a stream that has no current, verified key entry.
pub(super) fn forget_secrets_mode_tx(
    tx: &rusqlite::Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
) -> rusqlite::Result<()> {
    edit_secrets_modes_tx(tx, |modes| {
        modes.retain(|(fp, stream, _)| fp != fingerprint || stream != stream_key);
    })
}

fn peer<'a>(peers: &'a mut Peers, fingerprint: &str, stream: &str) -> &'a mut SyncPeerStatus {
    peers
        .entry((fingerprint.into(), stream.into()))
        .or_insert_with(|| SyncPeerStatus {
            fingerprint: fingerprint.into(),
            stream_key: stream.into(),
            ..SyncPeerStatus::default()
        })
}

fn read_status(conn: &Connection, key: &MasterKey) -> rusqlite::Result<SyncStatus> {
    let (own_box, abandon_id, recovery_pending): (Option<String>, _, _) = conn.query_row(
        "SELECT current_box, abandon_id, recovery_id IS NOT NULL FROM sync_state WHERE singleton = 1",
        [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).optional()?.unwrap_or_default();
    let mut peers = Peers::new();
    let binding_view = federation_store::read_setting(conn, STATUS_BINDINGS)?
        .map(|view| {
            serde_json::from_str::<Vec<Binding>>(&view)
                .map_err(|_| rusqlite_err("invalid sync status binding view"))
        })
        .transpose()?;
    if let Some(view) = &binding_view {
        for (fingerprint, stream, box_id) in view {
            let peer = peer(&mut peers, fingerprint, stream);
            peer.bound = Some(true);
            peer.box_id = Some(box_id.clone());
        }
    }
    for (fingerprint, stream, mode) in read_secrets_modes(conn)?.unwrap_or_default() {
        peer(&mut peers, &fingerprint, &stream).secrets_mode = Some(mode);
    }
    let mut stmt = conn.prepare(
        "SELECT fingerprint, stream_key, box, written_generation, delivered_generation,
                read_generation, first_abandon_generation, removed FROM sync_peers",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let p = peer(
            &mut peers,
            &row.get::<_, String>(0)?,
            &row.get::<_, String>(1)?,
        );
        if p.box_id.is_none() {
            p.box_id = row.get(2)?;
        }
        p.last_written = row.get(3)?;
        p.last_delivered = row.get(4)?;
        p.last_read = row.get(5)?;
        p.first_abandon_generation = row.get(6)?;
        if row.get::<_, bool>(7)? && p.bound.is_none() {
            p.bound = Some(false);
        }
    }
    let retained = apply::load_retained(conn, key)?;
    let mut stmt = conn.prepare("SELECT fingerprint, stream_key, reason, count, active FROM sync_conditions ORDER BY reason")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let p = peer(
            &mut peers,
            &row.get::<_, String>(0)?,
            &row.get::<_, String>(1)?,
        );
        let reason: String = row.get(2)?;
        if row.get(4)? {
            p.conditions.push(reason.clone());
        }
        if reason != KEY_MISSING {
            p.refusal_counts.insert(reason, get_sql_uint(row, 3)?);
        }
    }
    for writer in &retained {
        let p = peer(&mut peers, &writer.fingerprint, &writer.stream_key);
        p.last_applied = Some(writer.floor.to_string());
        if let Some(list) = &writer.list {
            p.retained_items = Some(list.items.len());
            p.retained_notes = Some(list.notes.len());
            p.retained_abandon_id.clone_from(&list.abandon_id);
            p.retained_for_you_floor = Some(list.for_you.floor.clone());
        } else if !p
            .conditions
            .iter()
            .any(|reason| reason == "retained_unreadable")
        {
            p.conditions.push("retained_unreadable".into());
        }
    }
    let live = live::read_live(conn, key, own_box.as_deref().unwrap_or_default(), &retained)?;
    let mut duplicates = 0;
    for candidates in live.by_name.values() {
        if live::groups(candidates)
            .filter(|(candidate, winner)| candidate.id == winner.id)
            .take(2)
            .count()
            < 2
        {
            continue;
        }
        duplicates += 1;
        for (fingerprint, stream) in candidates
            .iter()
            .filter_map(|c| c.stream)
            .map(|p| (p.fingerprint.as_str(), p.stream_key.as_str()))
            .collect::<BTreeSet<_>>()
        {
            peer(&mut peers, fingerprint, stream).duplicates += 1;
        }
    }
    let mut stmt = conn.prepare("SELECT domain || ':' || name, fingerprint, stream_key FROM sync_held_rows ORDER BY domain, name, fingerprint, stream_key")?;
    let held_rows = stmt
        .query_map([], |r| {
            Ok(SyncHeldRow {
                selector: r.get(0)?,
                fingerprint: r.get(1)?,
                stream_key: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let owned_items = conn.query_row("SELECT count(*) FROM sync_owned_items", [], |r| {
        get_sql_uint(r, 0)
    })?;
    let outgoing_notes = conn.query_row("SELECT count(*) FROM sync_replace_notes", [], |r| {
        get_sql_uint(r, 0)
    })?;
    let peers: Vec<_> = peers
        .into_values()
        .map(|mut p| {
            if binding_view.is_some() && p.bound.is_none() && !p.fingerprint.is_empty() {
                p.bound = Some(false);
            }
            if p.bound == Some(true) {
                p.local_items = Some(owned_items);
                p.local_notes = Some(outgoing_notes);
            }
            p
        })
        .collect();
    let health = if peers
        .iter()
        .any(|p| p.conditions.iter().any(|reason| reason != KEY_MISSING))
    {
        "sync_degraded"
    } else {
        "ok"
    };
    Ok(SyncStatus {
        health,
        abandon_id,
        recovery_pending,
        owned_items,
        outgoing_notes,
        duplicates,
        peers,
        held_rows,
    })
}
