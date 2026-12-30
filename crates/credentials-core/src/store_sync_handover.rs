//! Transfer retained items to local ownership and mask copies of superseded versions.

use super::{apply, live, *};
use crate::{hub_counters::HubGeneration, sync_seal::PublicKey};
use apply::{ItemName, ItemSource, Retained};
use rusqlite::{params, Transaction};

/// A former peer address and the public key last verified for it. The daemon
/// must independently confirm absence and that the address is not claimed.
#[derive(Clone)]
pub struct SyncRemovalTarget {
    pub fingerprint: String,
    pub stream_key: String,
    pub box_id: String,
    pub public: Option<PublicKey>,
}

impl EncryptedStore {
    pub fn sync_removal_targets(&self) -> Result<Vec<SyncRemovalTarget>, StoreOpError> {
        Ok(self.store.with_conn(|conn| {
            let mut select = conn.prepare(
                "SELECT fingerprint, stream_key, box, verified_target FROM sync_peers WHERE removal_ended = 0",
            )?;
            let rows = select.query_map([], |r| {
                let raw: Option<Vec<u8>> = r.get(3)?;
                let public = raw.and_then(|raw| {
                    let (kem, x25519) = raw.split_at_checked(crate::sync_seal::ML_KEM_PUBLIC_LEN)?;
                    Some(PublicKey { ml_kem_768: kem.try_into().ok()?, x25519: x25519.try_into().ok()? })
                });
                Ok(SyncRemovalTarget {
                    fingerprint: r.get(0)?, stream_key: r.get(1)?, box_id: r.get(2)?, public,
                })
            })?;
            rows.collect()
        })?)
    }

    /// `still_current` runs once the write fence is held and before anything is
    /// written; returning false confirms nothing. It must not access the store.
    pub fn confirm_sync_removal(
        &self,
        own_box: &str,
        target: &SyncRemovalTarget,
        still_current: impl FnOnce() -> bool,
    ) -> Result<bool, StoreOpError> {
        let (confirmed, _) = self.fenced_write_after_commit(
            |tx| {
                if !still_current() || !super::transport::ready_for_items(tx, own_box)? {
                    return Ok((false, Vec::new()));
                }
                if tx.execute(
                    // An ended marker can advance delivery past a reservation
                    // without delivering its empty list. A recipient that
                    // returns still needs its first list to be empty.
                    "UPDATE sync_peers SET removed = 1, first_abandon_generation = CASE
                         WHEN CAST(delivered_generation AS INTEGER) < CAST(first_abandon_generation AS INTEGER)
                         THEN NULL ELSE first_abandon_generation END
                     WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3 AND removed = 0",
                    removal_params(target),
                )? != 0 {
                    let retained = apply::load_retained(tx, &self.key)?;
                    let prior = retained.iter().find(|r| r.fingerprint == target.fingerprint);
                    copy_live(tx, &self.key, &retained, prior, &BTreeSet::new())?;
                    // Its notes are settled now. Kept in the list they would go on
                    // suppressing items that nobody else deleted.
                    apply::close_retained_list_tx(tx, &self.key, &target.fingerprint)?;
                    let retained = apply::load_retained(tx, &self.key)?;
                    super::abandon::release_closed_stream_holds_tx(
                        tx, &self.key, &target.fingerprint, None, &retained,
                    )?;
                    let updated = self.sync_materialize_tx(tx, &retained, own_box, None, now_ms())?;
                    return Ok((true, updated));
                }
                Ok((true, Vec::new()))
            },
            |(_, credentials)| {
                for id in credentials { self.prune_token_key_runtime(id); }
            },
        )?;
        Ok(confirmed)
    }

    /// Reserve an end marker for an already confirmed removal, not a list.
    /// `still_current` runs once the write fence is held; returning false
    /// reserves nothing. It must not access the store.
    pub fn reserve_sync_removal_end(
        &self,
        own_box: &str,
        target: &SyncRemovalTarget,
        observed: Option<HubGeneration>,
        still_current: impl FnOnce() -> bool,
    ) -> Result<Option<HubGeneration>, StoreOpError> {
        Ok(self.fenced_write(|tx| {
            if !still_current() || !super::transport::ready_for_items(tx, own_box)? { return Ok(None); }
            let Some(written) = tx.query_row(
                "SELECT written_generation FROM sync_peers
                 WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3 AND removed = 1 AND removal_ended = 0",
                removal_params(target), |r| r.get::<_, String>(0),
            ).optional()? else { return Ok(None) };
            let written = apply::generation(&written).ok_or_else(|| rusqlite_err("invalid stored sync generation"))?;
            let next = written.max(observed.map_or(0, |g| g.get() as u64)).checked_add(1)
                .and_then(|g| i64::try_from(g).ok()).and_then(HubGeneration::new);
            let Some(next) = next else {
                set_active_once(tx, &target.fingerprint, &target.stream_key, "generation_exhausted")?;
                return Ok(None);
            };
            tx.execute(
                "UPDATE sync_peers SET written_generation = ?4 WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3",
                params![target.fingerprint, target.stream_key, target.box_id, next.get().to_string()],
            )?;
            Ok(Some(next))
        })?)
    }

    pub fn finish_sync_removal_end(
        &self,
        target: &SyncRemovalTarget,
        delivered: Option<HubGeneration>,
    ) -> Result<(), StoreOpError> {
        Ok(self.fenced_write(|tx| {
            if delivered.is_none() {
                set_active_once(tx, &target.fingerprint, &target.stream_key, "removal_target_unavailable")?;
            }
            tx.execute(
                "UPDATE sync_peers SET removal_ended = 1,
                   delivered_generation = COALESCE(?4, delivered_generation), last_written_digest = NULL
                 WHERE fingerprint = ?1 AND stream_key = ?2 AND box = ?3 AND removed = 1",
                params![target.fingerprint, target.stream_key, target.box_id, delivered.map(|g| g.get().to_string())],
            )?;
            Ok(())
        })?)
    }
}

fn removal_params(target: &SyncRemovalTarget) -> [&str; 3] {
    [&target.fingerprint, &target.stream_key, &target.box_id]
}

/// The writer replaced items whose owners, as far as this computer knows, have not seen
/// that yet. They never will hear it from the writer again, so this vault, which takes
/// the replacing value over, passes the note on.
///
/// A note without a value of that name in the writer's list is not passed on. The writer
/// deleted the item, or kept it for itself with the "this computer only" mark, and the
/// owner may hold the only copy by now: if it still shows the item, the item counts again.
/// The same goes for a replacing value that this vault can't take over yet.
fn settle_unseen_notes_tx(
    tx: &Transaction<'_>,
    retained: &[Retained],
    prior: &Retained,
    list: &apply::List,
) -> rusqlite::Result<()> {
    let mut orphaned = BTreeSet::new();
    for noted in &list.notes {
        let shown = retained
            .iter()
            .filter(|peer| peer.fingerprint != prior.fingerprint)
            .filter_map(|peer| peer.list.as_ref())
            .flat_map(|list| &list.items)
            .find(|item| item.item_id == noted.item_id && item.version <= noted.version);
        if shown.is_some_and(|shown| {
            let mut taken = list.items.iter().filter_map(apply::Item::passable_name);
            taken.any(|name| Some(name) == shown.name.as_ref())
        }) {
            tx.execute(
                "INSERT INTO sync_replace_notes (item_id, version, owner, handover) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(item_id, version) DO NOTHING",
                params![noted.item_id, sql_i64(noted.version)?, noted.owner, noted.handover],
            )?;
        } else {
            orphaned.insert(noted.item_id.clone());
        }
    }
    super::memory::record_orphaned_notes_tx(tx, orphaned)
}

/// Take over a writer's live items. `continued` names the ones it still publishes. Items
/// that this vault can't pass on stay with their writer's list: the caller sets them aside.
pub(super) fn copy_live(
    tx: &Transaction<'_>,
    key: &MasterKey,
    retained: &[Retained],
    prior: Option<&Retained>,
    continued: &BTreeSet<String>,
) -> rusqlite::Result<()> {
    let Some(prior) = prior else { return Ok(()) };
    let Some(list) = &prior.list else {
        for reason in ["retained_unreadable", "handover_unavailable"] {
            set_active_once(tx, &prior.fingerprint, &prior.stream_key, reason)?;
        }
        return Ok(());
    };

    settle_unseen_notes_tx(tx, retained, prior, list)?;
    let items = list
        .items
        .iter()
        .filter(|item| !continued.contains(&item.item_id));
    take_over_tx(tx, key, retained, items, now_ms())
}

/// Take over the items that an earlier build had to set aside and this one can pass on.
pub(super) fn take_over_set_aside_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    retained: &[Retained],
    now: i64,
) -> rusqlite::Result<()> {
    let items = retained
        .iter()
        .filter_map(|peer| peer.list.as_ref())
        .flat_map(|list| &list.set_aside);
    take_over_tx(tx, key, retained, items, now)?;
    for peer in apply::load_retained(tx, key)? {
        let Some(mut list) = peer.list else { continue };
        let before = list.set_aside.len();
        list.set_aside.retain(|item| item.passable_name().is_none());
        if list.set_aside.len() != before {
            apply::reseal_retained_tx(tx, key, &peer.fingerprint, &list)?;
        }
    }
    Ok(())
}

fn take_over_tx<'a>(
    tx: &Transaction<'_>,
    key: &MasterKey,
    retained: &[Retained],
    items: impl Iterator<Item = &'a apply::Item>,
    now: i64,
) -> rusqlite::Result<()> {
    let suppressed = live::live_suppression(tx, retained)?;
    let mut owned = BTreeMap::<ItemName, Vec<_>>::new();
    for own in live::live_owned_items(tx, &suppressed)? {
        if let Some((_, value)) = own.open(key) {
            owned.entry(own.name).or_default().push(value);
        }
    }
    for item in items {
        let Some(name) = item
            .passable_name()
            .filter(|_| !suppressed(&item.item_id, item.version))
        else {
            continue;
        };
        let value = item.decode();
        if !owned
            .get(name)
            .is_some_and(|equal| equal.iter().any(|local| local.equal_group(&value)))
        {
            let renewed = super::secret_members::SecretMembers::renew_for_ownership(
                tx, name, &value,
            )?
            .map(|members| {
                let mut value = item.value.clone();
                members.insert_into(&mut value);
                value
            });
            let bytes = Zeroizing::new(
                serde_json::to_vec(renewed.as_ref().unwrap_or(&item.value))
                    .map_err(|_| rusqlite_err("sync hand-over value encoding failed"))?,
            );
            let id =
                insert_owned_item_tx(tx, key, name.as_name(), item.created_at_ms, None, &bytes)?;
            tx.execute(
                "UPDATE sync_owned_items SET from_owner = ?2, from_item_id = ?3, from_version = ?4 WHERE item_id = ?1",
                params![id, item.owner, item.item_id, sql_i64(item.version)?],
            )?;
        }
        note(tx, &item.owner, &item.item_id, item.version, true, now)?;
    }
    Ok(())
}

#[derive(Default)]
struct SourceHistory {
    held: u64,
    copied: u64,
    deleted: u64,
    ordinary_deletion: u64,
}

struct Copy<'a> {
    owner: &'a str,
    id: &'a str,
    name: &'a ItemName,
    version: u64,
    source: &'a ItemSource,
}

impl EncryptedStore {
    pub(super) fn note_stale_sync_copies_tx(
        &self,
        tx: &Transaction<'_>,
        retained: &[Retained],
        own_box: &str,
        now: i64,
    ) -> rusqlite::Result<()> {
        let suppressed = live::live_suppression(tx, retained)?;
        let owned = live::live_owned_items(tx, &suppressed)?;
        let mut history = BTreeMap::<&str, SourceHistory>::new();
        let mut copies = Vec::new();
        for item in &owned {
            history.entry(&item.id).or_default().held = item.version;
            if let Some(source) = item.from.as_ref().filter(|_| {
                item.open(&self.key)
                    .is_some_and(|(_, value)| !value.is_waiting())
            }) {
                copies.push(Copy {
                    owner: own_box,
                    id: &item.id,
                    name: &item.name,
                    version: item.version,
                    source,
                });
            }
        }
        // An item that this build can't read deletes nothing, so it makes no copy stale. A
        // vault that reads it says so.
        for (name, item) in retained
            .iter()
            .filter_map(|r| r.list.as_ref())
            .flat_map(|l| &l.items)
            .filter(|item| !item.decode().is_waiting())
            .filter_map(|item| Some((item.name.as_ref()?, item)))
        {
            let source = history.entry(&item.item_id).or_default();
            source.held = source.held.max(item.version);
            if let Some(source) = item
                .from
                .as_ref()
                .filter(|_| !suppressed(&item.item_id, item.version))
            {
                copies.push(Copy {
                    owner: &item.owner,
                    id: &item.item_id,
                    name,
                    version: item.version,
                    source,
                });
            }
        }
        for copy in &copies {
            let source = history.entry(&copy.source.item_id).or_default();
            source.copied = source.copied.max(copy.source.version);
        }
        let mut stmt = tx.prepare(
            "SELECT COALESCE(MAX(version), 0), COALESCE(MAX(CASE WHEN cause <> 'handover' THEN version END), 0)
             FROM sync_deletion_memory WHERE item_id = ?1",
        )?;
        for (id, source) in &mut history {
            if source.copied == 0 {
                continue;
            }
            (source.deleted, source.ordinary_deletion) =
                stmt.query_row([id], |r| Ok((get_sql_uint(r, 0)?, get_sql_uint(r, 1)?)))?;
        }
        for copy in copies {
            let source = &history[copy.source.item_id.as_str()];
            let version = copy.source.version;
            if (source.held > version
                || source.copied > version
                || source.deleted > version
                || source.ordinary_deletion >= version)
                && note(tx, copy.owner, copy.id, copy.version, false, now)?
            {
                self.sync_row_audit(
                    tx,
                    copy.name.as_name(),
                    copy.owner,
                    AuditOp::SyncHandoverStale,
                )?;
            }
        }
        Ok(())
    }
}

pub(super) fn note(
    tx: &Transaction<'_>,
    owner: &str,
    id: &str,
    version: u64,
    handover: bool,
    now: i64,
) -> rusqlite::Result<bool> {
    let inserted = tx.execute(
        "INSERT INTO sync_replace_notes (item_id, version, owner, handover) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(item_id, version) DO NOTHING",
        params![id, sql_i64(version)?, owner, handover],
    )?;
    apply::remember_deletion(
        tx,
        id,
        version,
        if handover { "handover" } else { "note" },
        now,
    )?;
    Ok(inserted != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::taxonomy_tests::rig;

    #[test]
    fn removal_end_does_not_count_as_the_first_empty_abandon_list_when_the_peer_returns() {
        const OWN: &str = "11111111111111111111111111111111";
        const PEER: &str = "22222222222222222222222222222222";
        const ABANDON: &str = "33333333333333333333333333333333";
        let (_root, store) = rig("sync-removal-undelivered-empty", 73);
        store
            .fenced_write(|tx| {
                federation_store::write_setting_tx(
                    tx,
                    crate::federation::MEMBER_MAPPING_SETTING,
                    "true",
                )?;
                tx.execute(
                    "UPDATE sync_state SET recovery_id = NULL, abandon_id = ?1",
                    [ABANDON],
                )?;
                Ok(())
            })
            .unwrap();
        let public = store.ensure_sync_key().unwrap();
        let target = SyncWriteTarget {
            fingerprint: PEER,
            stream_key: "pair",
            box_id: PEER,
            key: &public,
        };
        store
            .record_verified_sync_target(&target, None, || true)
            .unwrap();
        let snapshot = || {
            store
                .prepare_sync_write(&target, OWN, &public.key_id(), true, false)
                .unwrap()
                .unwrap()
        };
        let reserved = snapshot();
        assert!(reserved.is_empty_abandon());
        assert!(store
            .reserve_sync_write(&target, OWN, &reserved)
            .unwrap()
            .is_some());

        let former = store.sync_removal_targets().unwrap().pop().unwrap();
        assert!(store.confirm_sync_removal(OWN, &former, || true).unwrap());
        let end = store
            .reserve_sync_removal_end(OWN, &former, None, || true)
            .unwrap()
            .unwrap();
        store.finish_sync_removal_end(&former, Some(end)).unwrap();
        store
            .record_verified_sync_target(&target, None, || true)
            .unwrap();
        let first = snapshot();
        assert!(first.is_empty_abandon());
        assert_eq!(Some(first.generation()), end.checked_next());
    }
}
