//! Retire the restored vault's old item ids without interrupting serving rows awaiting hand-over.

use super::{apply, identity, live, *};
use crate::federation::is_lower_hex_16_bytes;
use rusqlite::{params, Transaction};

/// Earlier versions stopped the exchange for good with this condition when a backup from
/// before the first exchange was restored. Such a backup is now cleaned up like any
/// other, so the condition is never set, only cleared.
const PRESYNC_RESTORE: &str = "presync_restore";
const UNREADABLE: &str = "abandon_blocked_unreadable";

/// A current bound, listed, key-verified stream. An absent latest entry (or one
/// that does not verify) contributes no feedback. Use the current signing key's stream.
pub struct SyncAbandonPeer<'a> {
    pub fingerprint: &'a str,
    pub stream_key: &'a str,
    pub writer_box: &'a str,
    pub observed_own_generation: Option<u64>,
    /// The hub still holds a list from this vault's address that this vault's own
    /// signing key did not sign.
    pub earlier_own_entry: bool,
    pub feedback: Option<&'a SyncRestoreFeedback>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SyncAbandonOutcome {
    Abandoned { abandon_id: String },
    BlockedUnreadable,
    SupersededRecovery,
}

#[derive(Debug, Eq, PartialEq)]
pub enum SyncRestoreOutcome {
    Current,
    Retry,
    Paused,
    Restore(SyncAbandonOutcome),
}

#[derive(Default)]
struct Report<'a> {
    version: u64,
    /// Fingerprint, stream key and version of each vault that still has the item.
    held_by: Vec<(&'a str, &'a str, u64)>,
    /// The highest version a vault reports as deleted.
    deleted: Option<u64>,
}

impl Report<'_> {
    /// Whether a peer holds a version of its own that replaces the one here.
    fn held_above(&self, version: u64) -> bool {
        self.held_by.iter().any(|(_, _, held)| *held > version)
    }

    fn deleted_at(&self, version: u64) -> bool {
        self.deleted.is_some_and(|deleted| deleted >= version)
    }
}

struct Observations<'a> {
    generations: Vec<u64>,
    reports: BTreeMap<&'a str, Report<'a>>,
}

fn generation(text: &str) -> rusqlite::Result<u64> {
    apply::generation(text).ok_or_else(|| rusqlite_err("invalid stored sync generation"))
}

impl EncryptedStore {
    /// Capture the check's token before reading hub entries. A reset begins a
    /// new check even if recovery mode was already active.
    pub fn sync_recovery_token(&self, reset: bool) -> Result<Option<String>, StoreOpError> {
        if reset {
            return Ok(Some(self.fenced_write(begin_sync_recovery_tx)?));
        }
        Ok(self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT recovery_id FROM sync_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
        })?)
    }

    /// Compare fresh verified hub observations and commit the restore decision
    /// under the same store lock as local writes and the sharing settings.
    /// `still_current` runs once the write fence is held; returning false
    /// decides nothing and asks for a retry. It must not access the store.
    pub fn check_sync_restore(
        &self,
        own_box: &str,
        recovery_id: Option<&str>,
        peers: &[SyncAbandonPeer<'_>],
        still_current: impl FnOnce() -> bool,
    ) -> Result<SyncRestoreOutcome, StoreOpError> {
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| {
                if !still_current() {
                    return Ok((SyncRestoreOutcome::Retry, Vec::new()));
                }
                if !super::transport::can_exchange(tx)? {
                    return Ok((SyncRestoreOutcome::Paused, Vec::new()));
                }
                if recovery_id_tx(tx)?.as_deref() != recovery_id {
                    return Ok((SyncRestoreOutcome::Retry, Vec::new()));
                }
                tx.execute(
                    "UPDATE sync_conditions SET active = 0 WHERE active = 1 AND reason = ?1",
                    [PRESYNC_RESTORE],
                )?;
                let retained = apply::load_retained(tx, &self.key)?;
                let Some(restored) = restore_signal(tx, peers, &retained)? else {
                    return Ok((SyncRestoreOutcome::Retry, Vec::new()));
                };
                if restored {
                    let (result, credentials) =
                        self.abandon_sync_tx(tx, own_box, recovery_id, peers)?;
                    return Ok((SyncRestoreOutcome::Restore(result), credentials));
                }
                if peers.iter().any(|peer| peer.earlier_own_entry) {
                    // Another vault published from this address before this one existed.
                    // An abandonment id makes a peer hand its items over, even a peer
                    // that would otherwise read this vault's first list as deletions.
                    tx.execute(
                        "UPDATE sync_state SET abandon_id = ?1
                         WHERE singleton = 1 AND ever_published = 0 AND abandon_id IS NULL",
                        [mint_sync_id()?],
                    )?;
                }
                if let Some(token) = recovery_id {
                    if !end_sync_recovery_tx(tx, token)? {
                        return Ok((SyncRestoreOutcome::Retry, Vec::new()));
                    }
                }
                tx.execute(
                    "UPDATE sync_state SET previous_box = current_box, current_box = ?1
                     WHERE singleton = 1 AND current_box IS NOT ?1",
                    [own_box],
                )?;
                Ok((SyncRestoreOutcome::Current, Vec::new()))
            },
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(outcome)
    }

    /// Apply abandonment after a restore signal. The caller serializes stream and
    /// hub changes, supplying every current peer and only latest verified observations.
    /// Pass the startup check's recovery id, or `None` for a late signal. A check
    /// superseded by another start or reset must not change the new recovery state.
    ///
    /// `written_generation` is the highest generation reserved or written. An
    /// abandonment reserves the first empty list's generation, and
    /// `delivered_generation` advances only after hub success.
    pub fn abandon_sync(
        &self,
        own_box: &str,
        recovery_id: Option<&str>,
        peers: &[SyncAbandonPeer<'_>],
    ) -> Result<SyncAbandonOutcome, StoreOpError> {
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| self.abandon_sync_tx(tx, own_box, recovery_id, peers),
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(outcome)
    }

    /// A blocked restore is durable; the publisher must not write lists after it,
    /// including after a worker restarts.
    pub fn sync_abandonment_blocks_lists(&self) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_conditions WHERE active = 1 AND reason = ?1)",
                [UNREADABLE],
                |r| r.get(0),
            )
        })?)
    }

    fn abandon_sync_tx(
        &self,
        tx: &Transaction<'_>,
        own_box: &str,
        recovery_id: Option<&str>,
        peers: &[SyncAbandonPeer<'_>],
    ) -> rusqlite::Result<(SyncAbandonOutcome, Vec<String>)> {
        if recovery_id_tx(tx)?.as_deref() != recovery_id {
            return Ok((SyncAbandonOutcome::SupersededRecovery, Vec::new()));
        }

        let mut fingerprints = BTreeSet::new();
        if peers.is_empty()
            || !is_lower_hex_16_bytes(own_box)
            || peers.iter().any(|peer| {
                !fingerprints.insert(peer.fingerprint)
                    || peer.writer_box == own_box
                    || !is_lower_hex_16_bytes(peer.writer_box)
                    || peer.feedback.is_some_and(|facts| {
                        facts.own_box != own_box
                            || facts.fingerprint != peer.fingerprint
                            || facts.stream_key != peer.stream_key
                            || facts.writer_box != peer.writer_box
                    })
            })
        {
            return Err(rusqlite_err("invalid sync abandonment streams"));
        }
        let retained = apply::load_retained(tx, &self.key)?;
        let Observations {
            generations,
            reports,
        } = abandon_observations(tx, peers, &retained)?;
        let suppressed = live::live_suppression(tx, &retained)?;
        let mut abandoned = Vec::new();
        for item in live::live_owned_items(tx, &suppressed)? {
            if recovery_id.is_some() && item.recovery_id.as_deref() == recovery_id {
                continue;
            }
            let report = reports.get(item.id.as_str());
            // A report covers only the version it names. A newer value here, and one
            // the peers have at this very version, is kept under a new id; equal
            // copies merge again.
            let covered =
                report.is_some_and(|r| r.held_above(item.version) || r.deleted_at(item.version));
            let kept_value = if covered {
                None
            } else if let Some((bytes, _)) = item.open(&self.key) {
                Some(bytes)
            } else if report.is_some_and(|r| !r.held_by.is_empty()) {
                // Unreadable here, but a peer has it and hands it over.
                None
            } else {
                {
                    // Preflight all kept-only copies before changing any items or generations.
                    for peer in peers {
                        set_active_once(tx, peer.fingerprint, peer.stream_key, UNREADABLE)?;
                    }
                    return Ok((SyncAbandonOutcome::BlockedUnreadable, Vec::new()));
                }
            };
            abandoned.push((item, report, kept_value));
        }

        let now = now_ms();
        let mut updated_credentials = Vec::new();
        for (item, report, kept_value) in &abandoned {
            if let Some(report) = report.filter(|_| kept_value.is_none()) {
                if report.held_above(item.version) || !report.deleted_at(item.version) {
                    for (fingerprint, stream_key, _) in &report.held_by {
                        hold_backed_row_tx(tx, item, fingerprint, stream_key)?;
                    }
                } else if self.sync_remove_abandoned_backing_tx(tx, item, own_box, now)?
                    && item.name.domain == apply::Domain::Credential
                {
                    updated_credentials.push(item.name.id.clone());
                }
            }
            retire_owned_item_tx(tx, &item.id)?;
        }
        retire_reported_ids_tx(tx, &reports, recovery_id)?;
        for (item, _, kept_value) in abandoned {
            if let Some(bytes) = kept_value {
                let id = insert_owned_item_tx(
                    tx,
                    &self.key,
                    item.name.as_name(),
                    item.created_at_ms,
                    None,
                    &bytes,
                )?;
                tx.execute(
                    "UPDATE sync_owned_items SET from_owner = ?2, from_item_id = ?3, from_version = ?4 WHERE item_id = ?1",
                    params![id, own_box, item.id, sql_i64(item.version)?],
                )?;
            }
        }

        let abandon_id = mint_sync_id()?;
        let ended = {
            let mut stmt = tx.prepare("DELETE FROM sync_replace_notes RETURNING item_id")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        super::memory::record_orphaned_notes_tx(tx, ended)?;
        reserve_abandon_generation_tx(tx, peers, &generations)?;
        tx.execute(
            "UPDATE sync_state SET abandon_id = ?1, recovery_id = NULL,
                 previous_box = CASE WHEN current_box IS NOT ?2 THEN current_box ELSE previous_box END,
                 current_box = ?2 WHERE singleton = 1",
            params![abandon_id, own_box],
        )?;
        tx.execute(
            "UPDATE sync_conditions SET active = 0 WHERE active = 1 AND reason = ?1",
            [UNREADABLE],
        )?;
        updated_credentials.extend(self.sync_materialize_tx(tx, &retained, own_box, None, now)?);
        Ok((
            SyncAbandonOutcome::Abandoned { abandon_id },
            updated_credentials,
        ))
    }
}

fn restore_signal(
    tx: &Transaction<'_>,
    peers: &[SyncAbandonPeer<'_>],
    retained: &[apply::Retained],
) -> rusqlite::Result<Option<bool>> {
    let mut found = false;
    let mut written = tx.prepare(
        "SELECT written_generation, prior_stream_at_address FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2",
    )?;
    let suppressed = live::live_suppression(tx, retained)?;
    let mut item_state = tx.prepare(
        "SELECT COALESCE((SELECT version FROM sync_owned_items WHERE item_id = ?1), 0),
                EXISTS(SELECT 1 FROM sync_retired_items WHERE item_id = ?1)",
    )?;
    for peer in peers {
        let current = written
            .query_row(params![peer.fingerprint, peer.stream_key], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?))
            })
            .optional()?;
        let (local, previous_stream) = match current {
            Some((s, previous)) => (generation(&s)?, previous),
            None => (0, false),
        };
        found |= !previous_stream
            && peer
                .observed_own_generation
                .is_some_and(|seen| seen > local);
        let Some(facts) = peer.feedback else { continue };
        if feedback_is_stale(peer, facts, retained) {
            return Ok(None);
        }
        found |= facts.floor() > local;
        for (id, version) in facts.held() {
            let (own, retired) = item_state.query_row([id], |r| {
                Ok((get_sql_uint::<u64>(r, 0)?, r.get::<_, bool>(1)?))
            })?;
            found |= !retired && version > own;
        }
        for (id, _) in facts.regressed() {
            let (own, retired) = item_state.query_row([id], |r| {
                Ok((get_sql_uint::<u64>(r, 0)?, r.get::<_, bool>(1)?))
            })?;
            found |= !retired && own != 0 && !suppressed(id, own);
        }
    }
    Ok(Some(found))
}

fn feedback_is_stale(
    peer: &SyncAbandonPeer<'_>,
    facts: &SyncRestoreFeedback,
    retained: &[apply::Retained],
) -> bool {
    retained.iter().any(|r| {
        r.fingerprint == peer.fingerprint
            && r.stream_key == peer.stream_key
            && r.floor > facts.generation
    })
}

fn abandon_observations<'a>(
    tx: &Transaction<'_>,
    peers: &[SyncAbandonPeer<'a>],
    retained: &[apply::Retained],
) -> rusqlite::Result<Observations<'a>> {
    let mut generations = Vec::with_capacity(peers.len());
    let mut reports = BTreeMap::<_, Report<'_>>::new();
    let mut stored = tx.prepare(
        "SELECT written_generation, delivered_generation, prior_stream_at_address
         FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2",
    )?;
    for peer in peers {
        let mut greatest_seen = 0;
        let mut previous_stream = false;
        if let Some((written, delivered, replaced)) = stored
            .query_row(params![peer.fingerprint, peer.stream_key], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            })
            .optional()?
        {
            greatest_seen = greatest_seen
                .max(generation(&written)?)
                .max(generation(&delivered)?);
            previous_stream = replaced;
        }
        if !previous_stream {
            greatest_seen = greatest_seen.max(peer.observed_own_generation.unwrap_or(0));
        }
        if let Some(facts) = peer.feedback {
            if feedback_is_stale(peer, facts, retained) {
                return Err(rusqlite_err("stale sync abandonment feedback"));
            }
            greatest_seen = greatest_seen.max(facts.floor());
            for (id, version) in facts.held() {
                let report = reports.entry(id).or_default();
                report
                    .held_by
                    .push((peer.fingerprint, peer.stream_key, version));
                report.version = report.version.max(version);
            }
            for (id, version) in facts.deleted() {
                let report = reports.entry(id).or_default();
                report.deleted = report.deleted.max(Some(version));
                report.version = report.version.max(version);
            }
            for (id, version) in facts.regressed() {
                let report = reports.entry(id).or_default();
                report.version = report.version.max(version);
            }
        }
        generations.push(greatest_seen);
    }
    Ok(Observations {
        generations,
        reports,
    })
}

fn hold_backed_row_tx(
    tx: &Transaction<'_>,
    item: &live::LiveOwnedItem,
    fingerprint: &str,
    stream_key: &str,
) -> rusqlite::Result<()> {
    let sync_name = item.name.as_name();
    let (domain, name) = sync_name.parts();
    tx.execute(
        "INSERT INTO sync_held_rows (domain, name, fingerprint, stream_key)
         SELECT domain, name, ?4, ?5 FROM sync_name_backing WHERE domain = ?1 AND name = ?2 AND item_id = ?3
         ON CONFLICT DO NOTHING",
        params![domain, name, item.id, fingerprint, stream_key],
    )?;
    Ok(())
}

fn retire_reported_ids_tx(
    tx: &Transaction<'_>,
    reports: &BTreeMap<&str, Report<'_>>,
    recovery_id: Option<&str>,
) -> rusqlite::Result<()> {
    let mut insert = tx.prepare(
        "INSERT INTO sync_retired_items (item_id, version)
         SELECT ?1, COALESCE((SELECT version FROM sync_owned_items WHERE item_id = ?1), ?2)
         WHERE NOT EXISTS (SELECT 1 FROM sync_item_writers WHERE item_id = ?1)
           AND NOT EXISTS (SELECT 1 FROM sync_owned_items WHERE item_id = ?1 AND recovery_id = ?3)
         ON CONFLICT DO NOTHING",
    )?;
    let mut remove = tx.prepare(
        "DELETE FROM sync_owned_items WHERE item_id = ?1 AND EXISTS (SELECT 1 FROM sync_retired_items WHERE item_id = ?1)",
    )?;
    for (id, report) in reports {
        if insert.execute(params![id, sql_i64(report.version)?, recovery_id])? != 0 {
            remove.execute([id])?;
        }
    }
    Ok(())
}

fn reserve_abandon_generation_tx(
    tx: &Transaction<'_>,
    peers: &[SyncAbandonPeer<'_>],
    observed_generations: &[u64],
) -> rusqlite::Result<()> {
    // A peer absent from this check still needs an empty list when it returns.
    tx.execute(
        "UPDATE sync_peers SET first_abandon_generation = NULL WHERE removed = 0",
        [],
    )?;
    // A stream at the wire maximum cannot advance. Exclude it from the
    // shared reservation so all other recipients can still receive a list.
    let maximum = i64::MAX as u64;
    let first = observed_generations
        .iter()
        .copied()
        .filter(|&g| g < maximum)
        .max()
        .unwrap_or(0)
        + 1;
    let first = first.to_string();
    let exhausted = maximum.to_string();
    // written_generation includes reservations; delivered_generation advances only after hub success.
    let mut reserve = tx.prepare(
        "INSERT INTO sync_peers (fingerprint, stream_key, box, written_generation, first_abandon_generation)
         VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(fingerprint, stream_key) DO UPDATE SET
         box = excluded.box, written_generation = excluded.written_generation,
         first_abandon_generation = excluded.first_abandon_generation, last_written_digest = NULL, removed = 0",
    )?;
    for (peer, &seen) in peers.iter().zip(observed_generations) {
        let (written, empty) = if seen >= maximum {
            set_active_once(
                tx,
                peer.fingerprint,
                peer.stream_key,
                "generation_exhausted",
            )?;
            (&exhausted, None)
        } else {
            (&first, Some(&first))
        };
        reserve.execute(params![
            peer.fingerprint,
            peer.stream_key,
            peer.writer_box,
            written,
            empty,
        ])?;
    }
    Ok(())
}

/// A row remains held until every reporting stream acknowledges delivery of
/// its first empty list, or its list no longer shows the item: a peer writes no
/// list only to acknowledge one. Call only during application of a fully
/// verified list, with that list already in `retained`.
pub(super) fn release_sync_holds_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    ctx: &SyncReadContext<'_>,
    feedback: &SyncFeedback,
    retained: &[apply::Retained],
) -> rusqlite::Result<()> {
    let held = {
        let mut stmt = tx.prepare(
            "SELECT h.domain, h.name, b.item_id FROM sync_held_rows h
             LEFT JOIN sync_name_backing b USING (domain, name)
             WHERE h.fingerprint = ?1 AND h.stream_key = ?2",
        )?;
        let rows = stmt.query_map(params![ctx.fingerprint, ctx.stream_key], |r| {
            Ok((held_name(r)?, r.get::<_, Option<String>>(2)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if held.is_empty() {
        return Ok(());
    }
    let first = tx
        .query_row(
            "SELECT first_abandon_generation, delivered_generation FROM sync_peers
         WHERE fingerprint = ?1 AND stream_key = ?2 AND first_abandon_generation IS NOT NULL",
            params![ctx.fingerprint, ctx.stream_key],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let acknowledged = match first {
        Some((first, delivered)) => {
            let first = generation(&first)?;
            generation(&delivered)? >= first && generation(&feedback.floor)? >= first
        }
        None => false,
    };
    let mut release = tx.prepare(
        "DELETE FROM sync_held_rows WHERE domain = ?1 AND name = ?2 AND fingerprint = ?3 AND stream_key = ?4",
    )?;
    let mut released = BTreeSet::new();
    for (name, item_id) in held {
        if acknowledged || item_id.is_some_and(|id| !feedback.shows(&id)) {
            let sync_name = name.as_name();
            let (domain, id) = sync_name.parts();
            release.execute(params![domain, id, ctx.fingerprint, ctx.stream_key])?;
            released.insert(name);
        }
    }
    identity::settle_released_rows_tx(tx, key, released, retained)
}

fn held_name(row: &rusqlite::Row<'_>) -> rusqlite::Result<apply::ItemName> {
    Ok(apply::ItemName {
        domain: apply::Domain::from_db(&row.get::<_, String>(0)?)?,
        id: row.get(1)?,
    })
}

/// A computer that promised to hand values back was removed, or its vault replaced:
/// its earlier streams (all but `present`) will never answer.
pub(super) fn release_closed_stream_holds_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    fingerprint: &str,
    present: Option<&str>,
    retained: &[apply::Retained],
) -> rusqlite::Result<()> {
    let mut release = tx.prepare(
        "DELETE FROM sync_held_rows WHERE fingerprint = ?1 AND stream_key IS NOT ?2
         RETURNING domain, name",
    )?;
    let released = release
        .query_map(params![fingerprint, present], held_name)?
        .collect::<rusqlite::Result<_>>()?;
    identity::settle_released_rows_tx(tx, key, released, retained)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{
        sync_local::tests::{count, item_meta, item_value, stop_audit},
        taxonomy_tests::rig,
    };
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::{json, Value};

    const OWN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccc";
    const UNKNOWN: &str = "dddddddddddddddddddddddddddddddd";
    const HELD: &str = "apikey:held";
    const DELETED: &str = "apikey:deleted";
    const KEPT: &str = "apikey:kept";

    fn ctx(peer: &str, generation: u64) -> SyncReadContext<'_> {
        SyncReadContext {
            fingerprint: peer,
            stream_key: "pair",
            writer_box: peer,
            own_box: OWN,
            generation,
        }
    }

    fn peer<'a>(box_id: &'a str, feedback: Option<&'a SyncRestoreFeedback>) -> SyncAbandonPeer<'a> {
        SyncAbandonPeer {
            fingerprint: box_id,
            stream_key: "pair",
            writer_box: box_id,
            observed_own_generation: None,
            earlier_own_entry: false,
            feedback,
        }
    }

    fn list(generation: u64, floor: u64) -> Value {
        json!({"kind":"list","generation":generation.to_string(),"items":[],"notes":[],
               "for_you":{"floor":floor.to_string(),"held":[],"deleted":[],"notes_done":[],"regressed":[]}})
    }

    fn facts(store: &EncryptedStore, peer: &str, rev: u64, list: &Value) -> SyncRestoreFeedback {
        store
            .sync_restore_feedback_from_verified_list(
                &ctx(peer, rev),
                &serde_json::to_vec(list).unwrap(),
            )
            .unwrap()
            .unwrap()
    }

    fn receive(
        store: &EncryptedStore,
        peer: &str,
        rev: u64,
        list: &Value,
    ) -> Result<SyncApplyOutcome, StoreOpError> {
        store.apply_verified_sync_list(&ctx(peer, rev), &serde_json::to_vec(list).unwrap())
    }

    fn record(value: &[u8]) -> VaultRecord {
        VaultRecord::new_static(CredentialKind::ApiKey, "fixture", value.to_vec(), None)
    }

    fn add(store: &EncryptedStore, name: &str) -> String {
        store.create(name, &record(b"before")).unwrap();
        backing(store, name).0
    }

    fn backing(store: &EncryptedStore, name: &str) -> (String, i64) {
        item_meta(store, SyncName::Credential(name)).unwrap()
    }

    fn payload_is(store: &EncryptedStore, name: &str, value: &[u8]) {
        assert!(store.get(name).unwrap().payload.expose() == value);
    }

    fn begin(store: &EncryptedStore, published: bool) -> String {
        store
            .fenced_write(|tx| {
                tx.execute("UPDATE sync_state SET ever_published = ?1", [published])?;
                begin_sync_recovery_tx(tx)
            })
            .unwrap()
    }

    fn enable(store: &EncryptedStore) {
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )
            })
            .unwrap();
    }

    #[test]
    fn generation_boundary_abandonment_exhausts_only_the_peer_already_at_maximum() {
        use crate::hub_counters::HubGeneration;

        let (_root, store) = rig("sync-abandon-generation-boundary", 73);
        enable(&store);
        let token = begin(&store, true);
        let public = store.ensure_sync_key().unwrap();
        let target = |fp| SyncWriteTarget {
            fingerprint: fp,
            stream_key: "pair",
            box_id: fp,
            key: &public,
        };
        for fp in [B, C] {
            store
                .record_verified_sync_target(&target(fp), None, || true)
                .unwrap();
        }
        let maximum = i64::MAX as u64;
        let observations = [
            SyncAbandonPeer {
                observed_own_generation: Some(maximum),
                ..peer(B, None)
            },
            SyncAbandonPeer {
                observed_own_generation: Some(maximum - 1),
                ..peer(C, None)
            },
        ];
        assert!(matches!(
            store
                .check_sync_restore(OWN, Some(&token), &observations, || true)
                .unwrap(),
            SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. })
        ));
        let exhausted = store.store.with_conn(|conn| conn.query_row(
            "SELECT fingerprint FROM sync_conditions WHERE active = 1 AND reason = 'generation_exhausted'",
            [], |r| r.get::<_, String>(0),
        ).optional()).unwrap();
        assert_eq!(exhausted.as_deref(), Some(B));
        assert!(store
            .prepare_sync_write(&target(B), OWN, &public.key_id(), true, false)
            .unwrap()
            .is_none());
        let last = store
            .prepare_sync_write(&target(C), OWN, &public.key_id(), true, false)
            .unwrap()
            .unwrap();
        assert!(last.is_empty_abandon());
        assert_eq!(last.generation(), HubGeneration::new(i64::MAX).unwrap());
        assert!(store
            .reserve_sync_write(&target(C), OWN, &last)
            .unwrap()
            .is_some());
        store.record_sync_delivery(&target(C), OWN, &last).unwrap();
        assert!(store
            .prepare_sync_write(&target(C), OWN, &public.key_id(), true, false)
            .unwrap()
            .is_none());
    }

    #[test]
    fn restore_check_detects_each_signal_and_ignores_retired_feedback_after_restart() {
        for case in [
            "own-entry",
            "floor",
            "higher-held",
            "unknown-held",
            "regressed",
        ] {
            let (_root, store) = rig(&format!("restore-signal-{case}"), 73);
            enable(&store);
            let own = add(&store, HELD);
            let token = begin(&store, true);
            let mut list = list(1, if case == "floor" { 5 } else { 0 });
            match case {
                "higher-held" => list["for_you"]["held"] = json!([{"item_id":own, "version":2}]),
                "unknown-held" => {
                    list["for_you"]["held"] = json!([{"item_id":UNKNOWN, "version":1}])
                }
                "regressed" => {
                    list["for_you"]["regressed"] =
                        json!([{"item_id":own, "version":1, "kind":"held"}])
                }
                _ => {}
            }
            let feedback = facts(&store, B, 1, &list);
            let observation = SyncAbandonPeer {
                observed_own_generation: (case == "own-entry").then_some(5),
                ..peer(B, Some(&feedback))
            };
            assert!(
                matches!(
                    store
                        .check_sync_restore(OWN, Some(&token), &[observation], || true)
                        .unwrap(),
                    SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. })
                ),
                "{case}"
            );
            assert!(retired(&store, &own).is_some());
            if case == "unknown-held" {
                assert_eq!(retired(&store, UNKNOWN), Some(1));
            }
            let next = store.sync_recovery_token(true).unwrap().unwrap();
            assert_eq!(
                store
                    .check_sync_restore(OWN, Some(&next), &[peer(B, Some(&feedback))], || true)
                    .unwrap(),
                SyncRestoreOutcome::Current,
                "{case}"
            );
            assert_eq!(store.sync_recovery_token(false).unwrap(), None);
        }
    }

    #[test]
    fn superseded_check_and_stale_feedback_do_not_end_recovery() {
        let (_root, store) = rig("restore-check-superseded", 73);
        enable(&store);
        let stale_token = begin(&store, true);
        let stale_feedback = facts(&store, B, 1, &list(1, 5));
        assert_eq!(
            receive(&store, B, 2, &list(2, 0)).unwrap(),
            SyncApplyOutcome::Applied
        );
        let current = store.sync_recovery_token(true).unwrap().unwrap();
        assert_eq!(
            store
                .check_sync_restore(OWN, Some(&stale_token), &[], || true)
                .unwrap(),
            SyncRestoreOutcome::Retry
        );
        assert_eq!(
            store
                .check_sync_restore(
                    OWN,
                    Some(&current),
                    &[peer(B, Some(&stale_feedback))],
                    || true
                )
                .unwrap(),
            SyncRestoreOutcome::Retry
        );
        assert_eq!(
            store.sync_recovery_token(false).unwrap().as_deref(),
            Some(current.as_str())
        );
    }

    fn retired(store: &EncryptedStore, item: &str) -> Option<i64> {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT version FROM sync_retired_items WHERE item_id = ?1",
                    [item],
                    |r| r.get(0),
                )
                .optional()
            })
            .unwrap()
    }

    fn stream(store: &EncryptedStore, fingerprint: &str) -> (String, String, Option<String>) {
        store.with_raw_conn(|conn| conn.query_row(
            "SELECT written_generation, delivered_generation, first_abandon_generation FROM sync_peers WHERE fingerprint = ?1 AND stream_key = 'pair'",
            [fingerprint], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )).unwrap()
    }

    fn seed_stream(store: &EncryptedStore) {
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO sync_peers (fingerprint, stream_key, box, written_generation, delivered_generation, last_written_digest)
             VALUES (?1, 'pair', ?1, '20', '19', X'01')", [B],
        )).unwrap();
    }

    fn add_note(store: &EncryptedStore) {
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO sync_replace_notes (item_id, version, owner) VALUES ('11111111111111111111111111111111', 1, ?1)", [B],
        )).unwrap();
    }

    #[test]
    fn abandon_keeps_only_unreported_live_items_and_preserves_recovery_writes() {
        let (_root, store) = rig("sync-abandon", 61);
        add(&store, KEPT);
        let held = add(&store, HELD);
        let deleted = add(&store, DELETED);
        let removed = add(&store, "apikey:removed");
        let replaced = add(&store, "apikey:edited");
        let regressed = add(&store, "apikey:regressed");
        let suppressed = add(&store, "apikey:suppressed");
        store
            .overwrite_unconditional_audited(
                KEPT,
                &record(b"latest"),
                AuditCtx::admin(AuditOp::Import),
            )
            .unwrap();
        let (kept, old_version) = backing(&store, KEPT);
        let original = item_value(&store, SyncName::Credential(KEPT));
        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_owned_items SET created_at_ms = 772 WHERE item_id = ?1",
                    [&kept],
                )?;
                tx.execute(
                    "INSERT INTO sync_deletion_memory VALUES (?1, 1, 'note', ?2)",
                    params![suppressed, now_ms()],
                )
            })
            .unwrap();
        let recovery = begin(&store, true);
        seed_stream(&store);
        add_note(&store);
        let new_id = add(&store, "apikey:new");
        store
            .remove_audited("apikey:removed", AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        store
            .overwrite_unconditional_audited(
                "apikey:edited",
                &record(b"recovery edit"),
                AuditCtx::admin(AuditOp::Import),
            )
            .unwrap();
        let edit = backing(&store, "apikey:edited");

        let mut b_list = list(12, 72);
        b_list["for_you"]["held"] = json!([{"item_id":held,"version":5}]);
        b_list["for_you"]["deleted"] =
            json!([{"item_id":deleted,"version":2},{"item_id":removed,"version":1}]);
        b_list["for_you"]["regressed"] = json!([{"item_id":UNKNOWN,"version":4,"kind":"held"},{"item_id":regressed,"version":2,"kind":"deleted"}]);
        let b_facts = facts(&store, B, 12, &b_list);
        let mut c = peer(C, None);
        c.observed_own_generation = Some(99);
        assert_eq!(
            store
                .abandon_sync(OWN, Some("previous-check"), &[peer(B, Some(&b_facts))])
                .unwrap(),
            SyncAbandonOutcome::SupersededRecovery
        );
        let SyncAbandonOutcome::Abandoned { abandon_id } = store
            .abandon_sync(OWN, Some(&recovery), &[peer(B, Some(&b_facts)), c])
            .unwrap()
        else {
            panic!("expected abandonment");
        };

        let (new_kept, version) = backing(&store, KEPT);
        assert_ne!(new_kept, kept);
        assert_eq!(version, 1);
        assert!(item_value(&store, SyncName::Credential(KEPT)) == original);
        store.with_raw_conn(|conn| {
            assert_eq!(conn.query_row(
                "SELECT created_at_ms, from_owner, from_item_id, from_version FROM sync_owned_items WHERE item_id = ?1",
                [&new_kept], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?)),
            )?, (772, OWN.to_owned(), kept.clone(), old_version));
            assert_eq!(conn.query_row("SELECT abandon_id, recovery_id FROM sync_state", [], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)))?, (abandon_id.clone(), None));
            assert!(conn.query_row("SELECT last_written_digest IS NULL FROM sync_peers WHERE fingerprint = ?1", [B], |r| r.get::<_, bool>(0))?);
            assert!(conn.query_row("SELECT EXISTS(SELECT 1 FROM sync_owned_items WHERE item_id = ?1)", [&suppressed], |r| r.get::<_, bool>(0))?);
            Ok(())
        }).unwrap();
        assert!(is_lower_hex_16_bytes(&abandon_id));
        assert_eq!(old_version, 2);
        assert_eq!(retired(&store, &kept), Some(2));
        for id in [&held, &deleted, &regressed, &removed, &replaced] {
            assert_eq!(retired(&store, id), Some(1));
        }
        assert_eq!(retired(&store, UNKNOWN), Some(4));
        assert_eq!(retired(&store, &suppressed), None);
        assert_ne!(backing(&store, "apikey:regressed").0, regressed);
        assert_eq!(backing(&store, "apikey:new").0, new_id);
        assert_eq!(backing(&store, "apikey:edited"), edit);
        assert!(matches!(store.get(DELETED), Err(StoreOpError::NotFound)));
        assert!(matches!(
            store.get("apikey:removed"),
            Err(StoreOpError::NotFound)
        ));
        payload_is(&store, HELD, b"before");
        assert_eq!(count(&store, "sync_held_rows"), 1);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(
            stream(&store, B),
            ("100".into(), "19".into(), Some("100".into()))
        );
        assert_eq!(
            stream(&store, C),
            ("100".into(), "0".into(), Some("100".into()))
        );
    }

    fn wait_for_b_and_c(store: &EncryptedStore) {
        let held = add(store, HELD);
        let recovery = begin(store, true);
        let mut entry = list(1, 10);
        entry["for_you"]["held"] = json!([{"item_id":held,"version":2}]);
        let b = facts(store, B, 1, &entry);
        let c = facts(store, C, 1, &entry);
        assert!(matches!(
            store
                .abandon_sync(
                    OWN,
                    Some(&recovery),
                    &[peer(B, Some(&b)), peer(C, Some(&c))]
                )
                .unwrap(),
            SyncAbandonOutcome::Abandoned { .. }
        ));
        assert_eq!(count(store, "sync_held_rows"), 2);
    }

    fn deliver_reserved_lists(store: &EncryptedStore) {
        store.fenced_write(|tx| tx.execute(
            "UPDATE sync_peers SET delivered_generation = written_generation WHERE first_abandon_generation IS NOT NULL", [],
        )).unwrap();
    }

    #[test]
    fn taking_back_a_key_after_peer_streams_close_preserves_its_history_on_the_next_edit() {
        let (_root, store) = rig("sync-abandon-closed-streams", 62);
        enable(&store);
        wait_for_b_and_c(&store);
        let original: String = store
            .with_raw_conn(|conn| {
                conn.query_row("SELECT item_id FROM sync_retired_items", [], |r| r.get(0))
            })
            .unwrap();
        let public = store.ensure_sync_key().unwrap();
        for fingerprint in [B, C] {
            store
                .record_verified_sync_target(
                    &SyncWriteTarget {
                        fingerprint,
                        stream_key: "new-pair",
                        box_id: fingerprint,
                        key: &public,
                    },
                    None,
                    || true,
                )
                .unwrap();
        }
        assert_eq!(count(&store, "sync_held_rows"), 0);
        assert_ne!(backing(&store, HELD).0, original);
        let name = SyncName::Credential(HELD);
        assert_eq!(item_value(&store, name)["lineage"], original);

        store
            .overwrite_unconditional_audited(
                HELD,
                &record(b"replacement"),
                AuditCtx::admin(AuditOp::Overwrite),
            )
            .unwrap();
        assert_eq!(
            item_value(&store, name)["lineage"],
            original,
            "peers must recognize the next edit as a replacement of the key they already know"
        );
    }

    fn applied_floor(store: &EncryptedStore, peer: &str) -> Value {
        serde_json::to_value(store.sync_feedback_for(peer, "pair").unwrap()).unwrap()["floor"]
            .clone()
    }

    #[test]
    fn abandon_holds_release_atomically_with_each_verified_floor() {
        let (_root, store) = rig("sync-abandon-holds", 62);
        wait_for_b_and_c(&store);
        // A hand-over names the item it took the value from.
        let held: String = store
            .with_raw_conn(|conn| {
                conn.query_row("SELECT item_id FROM sync_retired_items", [], |r| r.get(0))
            })
            .unwrap();
        let still_held = |generation, floor| {
            let mut list = list(generation, floor);
            list["for_you"]["held"] = json!([{"item_id":held,"version":2}]);
            list
        };
        assert_eq!(
            receive(&store, B, 1, &still_held(1, 11)).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            count(&store, "sync_held_rows"),
            2,
            "the empty list has not been delivered"
        );
        deliver_reserved_lists(&store);
        assert_eq!(
            receive(&store, B, 2, &still_held(2, 10)).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(
            count(&store, "sync_held_rows"),
            2,
            "the peer floor is below the reserved generation"
        );

        let mut b = list(3, 11);
        b["items"] = json!([{"item_id":UNKNOWN,"owner":B,"name":{"domain":"credential","id":HELD},
                             "from":{"owner":OWN,"item_id":held,"version":2},
                             "version":1,"created_at_ms":10,"value":{"kind":"api_key","payload":STANDARD.encode(b"hand-over"),"provider_ids":[]}}]);
        assert_eq!(
            receive(&store, B, 3, &b).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "sync_held_rows"), 1);
        payload_is(&store, HELD, b"before");

        stop_audit(&store, true);
        assert!(
            receive(&store, C, 1, &list(1, 11)).is_err(),
            "materialization must attempt an audit"
        );
        assert_eq!(count(&store, "sync_held_rows"), 1);
        assert_eq!(applied_floor(&store, C), "0");
        payload_is(&store, HELD, b"before");
        stop_audit(&store, false);

        assert_eq!(
            receive(&store, C, 1, &list(1, 11)).unwrap(),
            SyncApplyOutcome::Applied
        );
        assert_eq!(count(&store, "sync_held_rows"), 0);
        assert_eq!(applied_floor(&store, C), "1");
        payload_is(&store, HELD, b"hand-over");
    }

    #[test]
    fn abandon_rejected_list_cannot_release_a_hold() {
        let (_root, store) = rig("sync-abandon-rejected-ack", 63);
        wait_for_b_and_c(&store);
        deliver_reserved_lists(&store);
        let mut invalid = list(1, 11);
        invalid["items"] = json!([{"item_id":UNKNOWN,"owner":C,"name":{"domain":"credential","id":HELD},
                                   "version":1,"created_at_ms":10,"value":{"kind":"api_key","payload":STANDARD.encode(b"wrong owner"),"provider_ids":[]}}]);
        assert!(store
            .sync_restore_feedback_from_verified_list(
                &ctx(B, 1),
                &serde_json::to_vec(&invalid).unwrap()
            )
            .unwrap()
            .is_none());
        assert_eq!(
            receive(&store, B, 1, &invalid).unwrap(),
            SyncApplyOutcome::Rejected(SyncRejection::InvalidList)
        );
        assert_eq!(count(&store, "sync_held_rows"), 2);
        assert_eq!(applied_floor(&store, B), "0");
        payload_is(&store, HELD, b"before");
    }

    fn condition_is_active(store: &EncryptedStore, peer: &str, reason: &str) -> bool {
        store.with_raw_conn(|conn| conn.query_row(
            "SELECT active FROM sync_conditions WHERE fingerprint = ?1 AND stream_key = 'pair' AND reason = ?2",
            params![peer, reason], |r| r.get(0),
        )).unwrap()
    }

    #[test]
    fn a_restore_from_before_the_first_exchange_gets_new_ids_and_ends_the_old_blockage() {
        let (_root, store) = rig("sync-abandon-presync", 64);
        enable(&store);
        let id = add(&store, KEPT);
        let recovery = begin(&store, false);
        // An earlier version stopped here and left this condition behind.
        store
            .fenced_write(|tx| set_active_once(tx, B, "pair", PRESYNC_RESTORE))
            .unwrap();
        let mut b = peer(B, None);
        b.observed_own_generation = Some(99);
        assert!(matches!(
            store
                .check_sync_restore(OWN, Some(&recovery), &[b], || true)
                .unwrap(),
            SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. })
        ));
        assert!(!condition_is_active(&store, B, PRESYNC_RESTORE));
        assert!(store.sync_transport_ready(OWN).unwrap());
        assert_eq!(retired(&store, &id), Some(1));
        assert_ne!(backing(&store, KEPT).0, id);
        assert_eq!(stream(&store, B).0, "100");
        payload_is(&store, KEPT, b"before");
    }

    #[test]
    fn a_report_about_an_older_version_does_not_delete_the_newer_value() {
        for (reported, kept) in [(1, true), (2, false)] {
            let (_root, store) = rig(&format!("sync-abandon-deleted-{reported}"), 74);
            enable(&store);
            let id = add(&store, DELETED);
            store
                .overwrite_unconditional_audited(
                    DELETED,
                    &record(b"renewed"),
                    AuditCtx::admin(AuditOp::Put),
                )
                .unwrap();
            assert_eq!(backing(&store, DELETED), (id.clone(), 2));
            let token = begin(&store, true);
            let mut list = list(1, 5);
            list["for_you"]["deleted"] = json!([{"item_id":id, "version":reported}]);
            let feedback = facts(&store, B, 1, &list);
            assert!(matches!(
                store
                    .check_sync_restore(OWN, Some(&token), &[peer(B, Some(&feedback))], || true)
                    .unwrap(),
                SyncRestoreOutcome::Restore(SyncAbandonOutcome::Abandoned { .. })
            ));
            if kept {
                payload_is(&store, DELETED, b"renewed");
                assert_ne!(backing(&store, DELETED).0, id);
            } else {
                assert!(matches!(store.get(DELETED), Err(StoreOpError::NotFound)));
            }
        }
    }

    #[test]
    fn abandon_unreadable_kept_only_value_reports_blockage_without_partial_changes() {
        let (_root, store) = rig("sync-abandon-unreadable", 65);
        let kept = add(&store, KEPT);
        let deleted = add(&store, DELETED);
        let recovery = begin(&store, true);
        seed_stream(&store);
        add_note(&store);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_owned_items SET envelope = X'00' WHERE item_id = ?1",
                    [&kept],
                )
            })
            .unwrap();
        let mut b = list(1, 72);
        b["for_you"]["deleted"] = json!([{"item_id":deleted,"version":1}]);
        let b = facts(&store, B, 1, &b);
        assert_eq!(
            store
                .abandon_sync(OWN, Some(&recovery), &[peer(B, Some(&b))])
                .unwrap(),
            SyncAbandonOutcome::BlockedUnreadable
        );
        assert!(store.sync_abandonment_blocks_lists().unwrap());
        assert!(condition_is_active(&store, B, UNREADABLE));
        assert_eq!(backing(&store, KEPT), (kept, 1));
        assert_eq!(backing(&store, DELETED), (deleted, 1));
        assert_eq!(count(&store, "sync_retired_items"), 0);
        assert_eq!(count(&store, "sync_held_rows"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 1);
        assert_eq!(stream(&store, B), ("20".into(), "19".into(), None));
        payload_is(&store, DELETED, b"before");
        store
            .with_raw_conn(|conn| {
                assert!(conn.query_row(
                    "SELECT abandon_id IS NULL AND recovery_id = ?1 FROM sync_state",
                    [&recovery],
                    |r| r.get::<_, bool>(0)
                )?);
                Ok(())
            })
            .unwrap();
    }
}
