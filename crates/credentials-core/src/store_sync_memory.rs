//! Keep the remembered deletions, and their share of an outgoing list, bounded.

use super::{apply, *};
use apply::{List, Retained};
use rusqlite::{params, Connection, Transaction};

/// A remembered deletion is kept this long after it was last seen.
const MAX_DELETION_AGE_MS: i64 = 400 * 24 * 60 * 60 * 1000;

/// The largest list plaintext this vault builds while it can still leave remembered
/// deletions out. Sealed, encoded and signed, it stays within the hub's value limit.
pub(super) const MAX_SYNC_PLAINTEXT_BYTES: usize = 194_000;

/// What the peers' latest lists still say about item ids.
#[derive(Default)]
struct Named<'a> {
    /// The lowest version at which a list still shows the item.
    held: BTreeMap<&'a str, u64>,
    /// Ids a note or a copy's `from` names. Forgetting their deletion could lose an
    /// acknowledgement or bring back a stale copy.
    referenced: BTreeSet<&'a str>,
    /// Writers whose list can't be read, so nobody knows what it holds.
    unreadable: BTreeSet<&'a str>,
}

impl<'a> Named<'a> {
    fn new(retained: impl IntoIterator<Item = &'a Retained>) -> Self {
        let mut named = Self::default();
        for peer in retained {
            let Some(list) = &peer.list else {
                named.unreadable.insert(&peer.fingerprint);
                continue;
            };
            for item in list.kept_items() {
                named
                    .held
                    .entry(&item.item_id)
                    .and_modify(|version| *version = item.version.min(*version))
                    .or_insert(item.version);
                if let Some(source) = &item.from {
                    named.referenced.insert(&source.item_id);
                }
            }
            for (id, _) in list.notes_versions() {
                named.referenced.insert(id);
            }
        }
        named
    }

    fn needs(&self, id: &str, version: u64) -> bool {
        self.referenced.contains(id) || self.held.get(id).is_some_and(|held| *held <= version)
    }
}

/// Drop deletions last seen more than 400 days ago, unless something here or in a
/// peer's latest list still depends on them.
pub(super) fn forget_old_deletions_tx(
    tx: &Transaction<'_>,
    retained: &[Retained],
    now: i64,
) -> rusqlite::Result<bool> {
    let old = {
        let mut stmt = tx.prepare(
            "SELECT d.item_id, d.version, d.cause, w.fingerprint
             FROM sync_deletion_memory d LEFT JOIN sync_item_writers w USING (item_id)
             WHERE d.seen_at_ms < ?1
               AND NOT EXISTS (SELECT 1 FROM sync_replace_notes n WHERE n.item_id = d.item_id)
               AND NOT EXISTS (SELECT 1 FROM sync_owned_items o
                               WHERE o.item_id = d.item_id OR o.from_item_id = d.item_id)",
        )?;
        let rows = stmt.query_map([now.saturating_sub(MAX_DELETION_AGE_MS)], |r| {
            Ok((
                r.get::<_, String>(0)?,
                get_sql_uint::<u64>(r, 1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    if old.is_empty() {
        return Ok(false);
    }
    let named = Named::new(retained);
    let mut forget = tx.prepare(
        "DELETE FROM sync_deletion_memory WHERE item_id = ?1 AND version = ?2 AND cause = ?3",
    )?;
    let mut changed = false;
    for (id, version, cause, writer) in old {
        if named.needs(&id, version)
            || writer.is_some_and(|writer| named.unreadable.contains(writer.as_str()))
        {
            continue;
        }
        changed |= forget.execute(params![id, sql_i64(version)?, cause])? != 0;
    }
    Ok(changed)
}

/// Ids of items that a replace note asked their owner to drop, where the note's author
/// is gone. The note can no longer reach the owner.
const ORPHANED_NOTES: &str = "sync.orphaned_notes";

fn orphaned(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    Ok(federation_store::read_setting(conn, ORPHANED_NOTES)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

fn store_orphaned_tx(tx: &Transaction<'_>, ids: &BTreeSet<String>) -> rusqlite::Result<()> {
    let stored = serde_json::to_string(ids)
        .map_err(|_| rusqlite_err("could not encode orphaned sync notes"))?;
    federation_store::write_setting_tx(tx, ORPHANED_NOTES, &stored)
}

/// Remember notes that end together with their author's stream.
pub(super) fn record_orphaned_notes_tx(
    tx: &Transaction<'_>,
    ids: BTreeSet<String>,
) -> rusqlite::Result<()> {
    let mut all = orphaned(tx)?;
    let before = all.len();
    all.extend(ids);
    if all.len() != before {
        store_orphaned_tx(tx, &all)?;
    }
    Ok(())
}

/// Let items count again whose owner still shows them although the only one who asked
/// it to drop them is gone. The owner may hold the only copy. Without this it would
/// serve the value for ever while this computer ignored it.
///
/// A note that is merely missing proves nothing: its author also drops it once the owner
/// has answered, and that answer can reach this computer later.
///
/// `is_current` says whether a list is the latest its writer has on the hub.
pub(super) fn revive_unanswered_tx(
    tx: &Transaction<'_>,
    retained: &[Retained],
    is_current: impl Fn(&Retained, &str) -> bool,
) -> rusqlite::Result<bool> {
    let mut orphans = orphaned(tx)?;
    if orphans.is_empty() {
        return Ok(false);
    }
    let noted: BTreeSet<&str> = retained
        .iter()
        .filter_map(|peer| peer.list.as_ref())
        .flat_map(List::notes_versions)
        .map(|(id, _)| id)
        .collect();
    let mut forget = tx.prepare(
        "DELETE FROM sync_deletion_memory WHERE item_id = ?1
         AND EXISTS (SELECT 1 FROM sync_deletion_memory WHERE item_id = ?1 AND version >= ?2)
         AND NOT EXISTS (SELECT 1 FROM sync_replace_notes n WHERE n.item_id = ?1)",
    )?;
    let mut changed = false;
    for peer in retained {
        for item in peer.list.iter().flat_map(|list| &list.items) {
            if orphans.contains(&item.item_id)
                && !noted.contains(item.item_id.as_str())
                && is_current(peer, &item.owner)
            {
                changed |= forget.execute(params![item.item_id, sql_i64(item.version)?])? != 0;
            }
        }
    }
    let before = orphans.len();
    let mut remembered =
        tx.prepare("SELECT EXISTS(SELECT 1 FROM sync_deletion_memory WHERE item_id = ?1)")?;
    let mut done = Vec::new();
    for id in &orphans {
        if !remembered.query_row([id], |r| r.get::<_, bool>(0))? {
            done.push(id.clone());
        }
    }
    for id in done {
        orphans.remove(&id);
    }
    if orphans.len() != before {
        store_orphaned_tx(tx, &orphans)?;
    }
    Ok(changed)
}

/// Leave the oldest remembered deletions out of a list that is too large to send, as
/// long as every current computer has already confirmed them. Changes and new
/// deletions keep flowing. The deletions stay remembered here; their owner only no
/// longer hears about them if it restores a backup from before them.
/// Returns whether anything was left out.
pub(super) fn fit_deletions(
    conn: &Connection,
    key: &MasterKey,
    recipient: &str,
    list: &mut List,
) -> rusqlite::Result<bool> {
    let size = |list: &List| {
        serde_json::to_vec(list)
            .map(Zeroizing::new)
            .map(|bytes| bytes.len())
            .map_err(|_| rusqlite_err("cannot encode sync content"))
    };
    let mut excess = size(list)?.saturating_sub(MAX_SYNC_PLAINTEXT_BYTES);
    if excess == 0 || list.for_you.deleted.is_empty() {
        return Ok(false);
    }
    let retained = apply::load_retained(conn, key)?;
    let current = {
        let mut stmt = conn.prepare(
            "SELECT fingerprint, stream_key FROM sync_peers WHERE removed = 0 ORDER BY fingerprint",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.collect::<rusqlite::Result<BTreeSet<_>>>()?
    };
    // A computer whose latest list is unknown can't have confirmed anything.
    let mut lists = Vec::new();
    for (fingerprint, stream_key) in &current {
        let Some(peer) = retained.iter().find(|peer| {
            &peer.fingerprint == fingerprint
                && &peer.stream_key == stream_key
                && peer.list.is_some()
        }) else {
            return Ok(false);
        };
        lists.push(peer);
    }
    let named = Named::new(lists);
    let mut oldest = {
        // A replacement note that still travels has not been acknowledged by everyone.
        let mut stmt = conn.prepare(
            "SELECT d.item_id, max(d.seen_at_ms) FROM sync_deletion_memory d
             JOIN sync_item_writers w USING (item_id)
             WHERE (w.fingerprint = ?1 OR w.fingerprint LIKE ?1 || '/%')
               AND NOT EXISTS (SELECT 1 FROM sync_replace_notes n WHERE n.item_id = d.item_id)
             GROUP BY d.item_id",
        )?;
        let rows = stmt.query_map([recipient], |r| {
            Ok((r.get::<_, i64>(1)?, r.get::<_, String>(0)?))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    oldest.sort_unstable();
    let sizes: BTreeMap<_, _> = list
        .for_you
        .deleted
        .iter()
        .map(|entry| (entry.item_id.clone(), entry.version))
        .collect();
    let mut left_out = BTreeSet::new();
    for (_, id) in oldest {
        if excess == 0 {
            break;
        }
        let Some(&version) = sizes.get(&id) else {
            continue;
        };
        if named.needs(&id, version) {
            continue;
        }
        let entry = format!(r#"{{"item_id":"{id}","version":{version}}},"#);
        excess = excess.saturating_sub(entry.len());
        left_out.insert(id);
    }
    list.for_you
        .deleted
        .retain(|entry| !left_out.contains(&entry.item_id));
    Ok(!left_out.is_empty())
}

/// Count a shortened list in sync status. It is not a condition that needs attention.
pub(super) fn record_left_out_tx(
    tx: &Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active, last_at_ms)
         VALUES (?1, ?2, 'old_deletions_left_out', 1, 0, ?3) ON CONFLICT DO UPDATE SET
         count = count + 1, last_at_ms = excluded.last_at_ms",
        params![fingerprint, stream_key, now_ms()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{sync_local::tests::count, taxonomy_tests::rig};
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde_json::{json, Value};

    const OWN: &str = "cccccccccccccccccccccccccccccccc";
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DAY_MS: i64 = 24 * 60 * 60 * 1000;

    fn id(n: usize) -> String {
        format!("{n:032x}")
    }

    fn receive(store: &EncryptedStore, generation: u64, items: &[(usize, u64)], notes: &[Value]) {
        let items: Vec<_> = items
            .iter()
            .map(|(n, version)| {
                json!({"item_id":id(*n),"owner":A,"name":{"domain":"credential","id":format!("opaque:item-{n}")},
                    "version":version,"created_at_ms":1,"value":{"kind":"opaque",
                        "payload":STANDARD.encode(format!("value {n} {version}")),"provider_ids":[]}})
            })
            .collect();
        let list = json!({"kind":"list","generation":generation.to_string(),"items":items,"notes":notes,
            "for_you":{"floor":"0","held":[],"deleted":[],"notes_done":[],"regressed":[]}});
        let outcome = store
            .apply_verified_sync_list(
                &SyncReadContext {
                    fingerprint: A,
                    stream_key: "pair",
                    writer_box: A,
                    own_box: OWN,
                    generation,
                },
                &serde_json::to_vec(&list).unwrap(),
            )
            .unwrap();
        assert_eq!(outcome, SyncApplyOutcome::Applied);
    }

    fn age(store: &EncryptedStore, item: usize, days: i64) {
        // A few seconds of slack keep the test independent of its own running time.
        let slack = if days > 400 { 0 } else { 60_000 };
        store
            .fenced_write(|tx| {
                assert_ne!(
                    tx.execute(
                        "UPDATE sync_deletion_memory SET seen_at_ms = ?2 WHERE item_id = ?1",
                        params![id(item), now_ms() - days * DAY_MS + slack],
                    )?,
                    0
                );
                Ok(())
            })
            .unwrap();
    }

    fn prepare(store: &EncryptedStore, a_is_current: bool) {
        store
            .prepare_sync_publish(&[(A, "pair", A)], |_, _, _| a_is_current, || true)
            .unwrap();
    }

    fn deleted(store: &EncryptedStore) -> Vec<String> {
        let feedback = store.sync_feedback_for(A, "pair").unwrap();
        feedback.deleted.into_iter().map(|x| x.item_id).collect()
    }

    #[test]
    fn a_remembered_deletion_lasts_400_days_or_as_long_as_a_list_shows_the_item() {
        let (_root, store) = rig("sync-memory-age", 81);
        receive(&store, 1, &[(1, 1), (2, 1), (3, 1), (4, 1)], &[]);
        // A stops publishing 1 and 2. This computer deleted 3, which A's last known list
        // still shows, and A's note about 4 waits for this computer's acknowledgement.
        store
            .remove_audited("opaque:item-3", AuditCtx::vault(AuditOp::Remove))
            .unwrap();
        let note = json!({"owner":OWN,"item_id":id(4),"version":1});
        receive(&store, 2, &[(3, 1)], &[note]);
        store
            .fenced_write(|tx| tx.execute("DELETE FROM sync_replace_notes", []))
            .unwrap();
        age(&store, 1, 400);
        for item in [2, 3, 4] {
            age(&store, item, 401);
        }
        prepare(&store, false);
        assert_eq!(deleted(&store), [id(1), id(3), id(4)]);
        assert!(matches!(
            store.get("opaque:item-3"),
            Err(StoreOpError::NotFound)
        ));

        // A missing note alone doesn't bring the item back. A's answer can be on its way.
        prepare(&store, true);
        assert_eq!(deleted(&store), [id(1), id(3), id(4)]);

        // The note's author is gone, and A is here and still shows the item: it counts.
        store
            .fenced_write(|tx| record_orphaned_notes_tx(tx, [id(3)].into()))
            .unwrap();
        prepare(&store, false);
        assert_eq!(deleted(&store), [id(1), id(3), id(4)]);
        prepare(&store, true);
        assert_eq!(deleted(&store), [id(1), id(4)]);
        assert!(store.get("opaque:item-3").is_ok());

        // Once A's list no longer names them, the same entries go.
        receive(&store, 3, &[], &[]);
        for item in [3, 4] {
            age(&store, item, 401);
        }
        prepare(&store, true);
        assert_eq!(deleted(&store), [id(1)]);
    }

    /// Give the store `entries` remembered deletions of A's items, oldest first.
    fn remember(store: &EncryptedStore, entries: std::ops::Range<usize>) {
        store
            .fenced_write(|tx| {
                for n in entries {
                    tx.execute(
                        "INSERT INTO sync_item_writers (item_id, fingerprint, last_version, omitted) VALUES (?1, ?2, 1, 1)",
                        params![id(n), A],
                    )?;
                    tx.execute(
                        "INSERT INTO sync_deletion_memory VALUES (?1, 1, 'omission', ?2)",
                        params![id(n), now_ms() - 1_000_000 + n as i64],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn sync_plaintext_at_194000_bytes_keeps_every_deletion_and_one_byte_more_drops_the_oldest() {
        let (_root, store) = rig("sync-memory-size", 82);
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )?;
                let token = recovery_id_tx(tx)?.unwrap();
                end_sync_recovery_tx(tx, &token)?;
                Ok(())
            })
            .unwrap();
        receive(&store, 1, &[(1, 1)], &[]);
        remember(&store, 100..3000);
        let list = |padding: usize| {
            List {
                generation: "0".into(),
                // The padding only sets the size; this list is never sent.
                abandon_id: Some("x".repeat(padding)),
                items: Vec::new(),
                notes: Vec::new(),
                continued: Vec::new(),
                waiting_notes: Vec::new(),
                set_aside: Vec::new(),
                for_you: store.sync_feedback_for(A, "pair").unwrap(),
            }
        };
        let size = |list: &List| serde_json::to_vec(list).unwrap().len();
        let room = MAX_SYNC_PLAINTEXT_BYTES - size(&list(0));
        let fit = |list: &mut List| {
            store
                .store
                .with_conn(|conn| fit_deletions(conn, &store.key, A, list))
                .unwrap()
        };

        let mut exact = list(room);
        assert_eq!(size(&exact), MAX_SYNC_PLAINTEXT_BYTES);
        assert!(!fit(&mut exact));
        assert_eq!(exact.for_you.deleted.len(), 2900);
        let mut over = list(room + 1);
        assert!(fit(&mut over));
        assert!(size(&over) <= MAX_SYNC_PLAINTEXT_BYTES);
        assert_eq!(over.for_you.deleted.len(), 2899);
        assert_eq!(over.for_you.deleted[0].item_id, id(101), "the oldest goes");
        assert_eq!(
            count(&store, "sync_deletion_memory"),
            2900,
            "it stays remembered here"
        );

        // The oldest of all is one that A still shows: it hasn't confirmed that deletion.
        store
            .remove_audited("opaque:item-1", AuditCtx::vault(AuditOp::Remove))
            .unwrap();
        store
            .fenced_write(|tx| tx.execute("DELETE FROM sync_replace_notes", []))
            .unwrap();
        age(&store, 1, 500);
        let room = MAX_SYNC_PLAINTEXT_BYTES - size(&list(0));
        let mut shown = list(room + 1);
        assert_eq!(shown.for_you.deleted.len(), 2901);
        assert!(fit(&mut shown));
        assert_eq!(shown.for_you.deleted.len(), 2900);
        assert_eq!(shown.for_you.deleted[0].item_id, id(1), "A still shows it");
        assert_eq!(shown.for_you.deleted[1].item_id, id(101), "the next goes");

        // Not confirmed: another current computer's latest list is unknown.
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO sync_peers (fingerprint, stream_key, box) VALUES (?1, 'pair', ?1)",
                    ["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
                )
            })
            .unwrap();
        let mut unconfirmed = list(room + 1);
        assert!(!fit(&mut unconfirmed));
        assert_eq!(unconfirmed.for_you.deleted.len(), 2901);
    }
}
