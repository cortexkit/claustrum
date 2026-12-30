//! Start as a new participant when the store runs on another computer, and keep rows
//! whose sync item is gone although nobody deleted the value.

use super::{apply, handover, live, *};
use crate::federation::{is_lower_hex_16_bytes, SELF_MEMBER_SETTING};
use apply::{Domain, ItemName, Retained};
use rusqlite::{params, Connection, Transaction};

/// Where an adopted value came from, so that newer copies of the source still win.
pub(super) struct Source<'a> {
    pub(super) owner: &'a str,
    pub(super) item_id: &'a str,
    pub(super) version: u64,
}

#[derive(Clone, Copy)]
enum Adoption {
    HandOver,
    Recovery,
}

/// Publish a readable row as a new item of this vault. Returns false if the row can't
/// be read or doesn't take part in sync; it is then left alone.
fn adopt_row_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: &ItemName,
    source: &Source<'_>,
    adoption: Adoption,
) -> rusqlite::Result<bool> {
    let sync_local::RowValue::Eligible {
        bytes,
        created_at_ms,
    } = sync_local::row_value(tx, key, name.as_name())?
    else {
        return Ok(false);
    };
    adopt_item_tx(tx, key, name, source, adoption, bytes, created_at_ms)?;
    Ok(true)
}

fn adopt_item_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: &ItemName,
    source: &Source<'_>,
    adoption: Adoption,
    bytes: Zeroizing<Vec<u8>>,
    created_at_ms: i64,
) -> rusqlite::Result<()> {
    let credential_lineage = match name.as_name() {
        SyncName::Credential(id) => credential_backing(tx, id)?.map(|(_, lineage)| lineage),
        SyncName::Secret(_) => None,
    };
    let unproven = secret_members::unproven(tx, name)?;
    let bytes = if let Some(lineage) = credential_lineage.as_deref() {
        let value = serde_json::from_slice(&bytes)
            .map_err(|_| rusqlite_err("could not read adopted credential value"))?;
        with_credential_lineage(value, Some(lineage))?
    } else if unproven {
        let mut value: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|_| rusqlite_err("could not read adopted secret value"))?;
        match adoption {
            Adoption::HandOver => {
                let decoded = live::decode_value(name, &value);
                let members =
                    secret_members::SecretMembers::renew_for_ownership(tx, name, &decoded)?
                        .ok_or_else(|| rusqlite_err("could not renew adopted secret identity"))?;
                members.insert_into(&mut value);
            }
            Adoption::Recovery => {
                let fields = value
                    .as_object_mut()
                    .ok_or_else(|| rusqlite_err("invalid adopted secret value"))?;
                fields.remove("lineage");
                fields.remove("rule_ids");
            }
        }
        Zeroizing::new(
            serde_json::to_vec(&value)
                .map_err(|_| rusqlite_err("could not encode adopted secret value"))?,
        )
    } else {
        bytes
    };
    let id = insert_owned_item_tx(tx, key, name.as_name(), created_at_ms, None, &bytes)?;
    set_source_tx(tx, &id, source)?;
    associate_backing_tx(tx, name.as_name(), &id)?;
    if let SyncName::Credential(id) = name.as_name() {
        remember_credential_lineage(tx, id, credential_lineage.as_deref())?;
    }
    if unproven && matches!(adoption, Adoption::Recovery) {
        tx.execute(
            "UPDATE agent_secret_rules SET sync_id=NULL WHERE incarnation=(
                     SELECT incarnation FROM agent_secrets WHERE name=?1)",
            [&name.id],
        )?;
        tx.execute(
            "UPDATE agent_secrets SET lineage=NULL, held_item=?2, held_version=1 WHERE name=?1",
            params![name.id, id],
        )?;
    }
    Ok(())
}

fn set_source_tx(tx: &Transaction<'_>, id: &str, source: &Source<'_>) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE sync_owned_items SET from_owner = ?2, from_item_id = ?3, from_version = ?4 WHERE item_id = ?1",
        params![id, source.owner, source.item_id, sql_i64(source.version)?],
    )?;
    Ok(())
}

/// Rows of `domain, name, item_id, version` for names that serve a synced item.
fn backed_names(
    tx: &Transaction<'_>,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<Vec<(ItemName, String, u64)>> {
    let mut stmt = tx.prepare(sql)?;
    let rows = stmt.query_map(params, |r| {
        Ok((
            ItemName {
                domain: Domain::from_db(&r.get::<_, String>(0)?)?,
                id: r.get(1)?,
            },
            r.get(2)?,
            get_sql_uint(r, 3)?,
        ))
    })?;
    rows.collect()
}

/// The writer starts over, but its last list can't be read, so its items can't be
/// handed over. The rows they serve here still hold the values: keep those as own items.
pub(super) fn adopt_unreadable_rows_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    prior: &Retained,
    continued: &BTreeSet<String>,
    now: i64,
) -> rusqlite::Result<()> {
    let owner = tx
        .query_row(
            "SELECT box FROM sync_peers WHERE fingerprint = ?1 AND stream_key = ?2",
            [&prior.fingerprint, &prior.stream_key],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    let Some(owner) = owner else { return Ok(()) };
    let rows = backed_names(
        tx,
        "SELECT b.domain, b.name, b.item_id, w.last_version
         FROM sync_name_backing b JOIN sync_item_writers w USING (item_id)
         WHERE w.fingerprint = ?1 AND w.omitted = 0",
        [&prior.fingerprint],
    )?;
    for (name, item_id, version) in rows {
        let source = Source {
            owner: &owner,
            item_id: &item_id,
            version,
        };
        if !continued.contains(&item_id)
            && adopt_row_tx(tx, key, &name, &source, Adoption::HandOver)?
        {
            handover::note(tx, &owner, &item_id, version, true, now)?;
        }
    }
    Ok(())
}

/// These rows waited for another vault to hand their values back. If no list shows
/// that it did, or that the value was deleted or replaced since, keep the value.
pub(super) fn settle_released_rows_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    released: BTreeSet<ItemName>,
    retained: &[Retained],
) -> rusqlite::Result<()> {
    for name in released {
        let sync_name = name.as_name();
        let (domain, id) = sync_name.parts();
        let rows = backed_names(
            tx,
            "SELECT b.domain, b.name, b.item_id, r.version
             FROM sync_name_backing b JOIN sync_retired_items r USING (item_id)
             WHERE b.domain = ?1 AND b.name = ?2
               AND NOT EXISTS (SELECT 1 FROM sync_held_rows h WHERE h.domain = b.domain AND h.name = b.name)
               AND NOT EXISTS (SELECT 1 FROM sync_deletion_memory d WHERE d.item_id = b.item_id AND d.version >= r.version)",
            [domain, id],
        )?;
        for (name, item_id, version) in rows {
            let answered = retained
                .iter()
                .filter_map(|peer| peer.list.as_ref())
                .any(|list| {
                    let answers = |id: &str, at: u64| id == item_id && at >= version;
                    list.for_you
                        .deleted
                        .iter()
                        .any(|x| answers(&x.item_id, x.version))
                        || list
                            .items
                            .iter()
                            .filter_map(|x| x.from.as_ref())
                            .any(|from| answers(&from.item_id, from.version))
                });
            let Some(owner) = own_box(tx)?.filter(|_| !answered) else {
                continue;
            };
            let source = Source {
                owner: &owner,
                item_id: &item_id,
                version,
            };
            adopt_row_tx(tx, key, &name, &source, Adoption::Recovery)?;
        }
    }
    Ok(())
}

/// Recovery may run on a computer other than the one the backup came from. Keep the
/// identity the backup was made under, so the first exchange can compare it, and let
/// the vault learn its own member id again.
pub(in crate::store) fn forget_computer_for_recovery_tx(
    tx: &Transaction<'_>,
) -> rusqlite::Result<()> {
    if sync_schema_present(tx)? {
        if let Some(fingerprint) = recorded_member(tx)? {
            tx.execute(
                "UPDATE sync_state SET fingerprint = ?1 WHERE singleton = 1 AND fingerprint IS NULL",
                [fingerprint],
            )?;
        }
    }
    tx.execute(
        "DELETE FROM settings WHERE name = ?1",
        [SELF_MEMBER_SETTING],
    )?;
    Ok(())
}

fn recorded_member(conn: &Connection) -> rusqlite::Result<Option<String>> {
    Ok(federation_store::read_setting(conn, SELF_MEMBER_SETTING)?
        .as_deref()
        .and_then(|member| member.strip_prefix("fed-computer:"))
        .filter(|fingerprint| is_lower_hex_16_bytes(fingerprint))
        .map(str::to_owned))
}

impl EncryptedStore {
    /// Compare this computer's own fingerprint with the one the store last exchanged
    /// items under. A store that came from another computer starts as a new
    /// participant; the caller must then run its round again. Returns whether it did.
    ///
    /// `still_current` runs once the write fence is held; returning false changes
    /// nothing. It must not access the store.
    pub fn settle_sync_identity(
        &self,
        own_box: &str,
        own_fingerprint: &str,
        still_current: impl FnOnce() -> bool,
    ) -> Result<bool, StoreOpError> {
        let (moved, _) = self.fenced_write_after_commit(
            |tx| {
                if !still_current() || !super::transport::can_exchange(tx)? {
                    return Ok((false, Vec::new()));
                }
                let recorded: Option<String> = tx.query_row(
                    "SELECT fingerprint FROM sync_state WHERE singleton = 1",
                    [],
                    |r| r.get(0),
                )?;
                if recorded.as_deref() == Some(own_fingerprint) {
                    return Ok((false, Vec::new()));
                }
                // A store from before the fingerprint was recorded still names the
                // computer it belonged to in its member id.
                let earlier = match recorded {
                    Some(fingerprint) => Some(fingerprint),
                    None => recorded_member(tx)?,
                };
                if earlier.is_none_or(|earlier| earlier == own_fingerprint) {
                    tx.execute(
                        "UPDATE sync_state SET fingerprint = ?1 WHERE singleton = 1",
                        [own_fingerprint],
                    )?;
                    return Ok((false, Vec::new()));
                }
                let updated = self.join_as_new_computer_tx(tx, own_box, own_fingerprint)?;
                Ok((true, updated))
            },
            |(_, credentials)| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(moved)
    }

    /// The other computers know this store's item ids and counters as another
    /// computer's. Give every own item a new id and count every stream from the start.
    /// The peers' last lists stay: they may hold the only copy of a value.
    fn join_as_new_computer_tx(
        &self,
        tx: &Transaction<'_>,
        own_box: &str,
        own_fingerprint: &str,
    ) -> rusqlite::Result<Vec<String>> {
        let retained = apply::load_retained(tx, &self.key)?;
        let suppressed = live::live_suppression(tx, &retained)?;
        let old_box = super::own_box(tx)?.unwrap_or_else(|| own_box.to_owned());
        let items = live::live_owned_items(tx, &suppressed)?;
        // Items that aren't live were already replaced or deleted by another computer.
        // No id is retired here: the computer the ids belong to may still use them.
        tx.execute("DELETE FROM sync_owned_items", [])?;
        for item in items {
            let source = Source {
                owner: &old_box,
                item_id: &item.id,
                version: item.version,
            };
            let name = item.name.as_name();
            let (domain, id) = name.parts();
            let backs = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_name_backing WHERE domain = ?1 AND name = ?2 AND item_id = ?3)",
                params![domain, id, item.id],
                |r| r.get::<_, bool>(0),
            )?;
            if let Some((bytes, _)) = item.open(&self.key) {
                if backs {
                    adopt_item_tx(
                        tx,
                        &self.key,
                        &item.name,
                        &source,
                        Adoption::Recovery,
                        bytes,
                        item.created_at_ms,
                    )?;
                } else {
                    let new = insert_owned_item_tx(
                        tx,
                        &self.key,
                        name,
                        item.created_at_ms,
                        None,
                        &bytes,
                    )?;
                    set_source_tx(tx, &new, &source)?;
                }
            } else if backs
                && !adopt_row_tx(tx, &self.key, &item.name, &source, Adoption::Recovery)?
            {
                // Neither copy can be read. Without a backing item sync leaves the row.
                tx.execute(
                    "DELETE FROM sync_name_backing WHERE domain = ?1 AND name = ?2",
                    params![domain, id],
                )?;
            }
        }
        let held = backed_names(
            tx,
            "SELECT DISTINCT b.domain, b.name, b.item_id, r.version
             FROM sync_held_rows h JOIN sync_name_backing b USING (domain, name)
             JOIN sync_retired_items r USING (item_id)",
            [],
        )?;
        for (name, item_id, version) in held {
            let source = Source {
                owner: &old_box,
                item_id: &item_id,
                version,
            };
            adopt_row_tx(tx, &self.key, &name, &source, Adoption::Recovery)?;
        }
        tx.execute_batch(
            "DELETE FROM sync_held_rows;
             UPDATE sync_retained_lists SET floor = '0';
             UPDATE sync_peers SET prior_stream_at_address =
                     (prior_stream_at_address = 1 OR written_generation <> '0'),
                 written_generation = '0', delivered_generation = '0', read_generation = '0',
                 first_abandon_generation = NULL, last_written_digest = NULL, regressions = NULL;
             UPDATE sync_conditions SET active = 0 WHERE active = 1;",
        )?;
        tx.execute(
            "UPDATE sync_state SET fingerprint = ?1, previous_box = current_box, current_box = ?2,
                 abandon_id = ?3, recovery_id = NULL, ever_published = 0 WHERE singleton = 1",
            params![own_fingerprint, own_box, mint_sync_id()?],
        )?;
        let retained = apply::load_retained(tx, &self.key)?;
        self.sync_materialize_tx(tx, &retained, own_box, None, now_ms())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::taxonomy_tests::rig;

    #[test]
    fn recovery_forgets_the_member_id_but_keeps_the_identity_the_backup_was_made_under() {
        const LOST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const NEW: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const BOX: &str = "cccccccccccccccccccccccccccccccc";
        let (_root, store) = rig("sync-recovery-identity", 83);
        store
            .set_federation_self_member_audited(
                &format!("fed-computer:{LOST}"),
                AuditCtx::admin(AuditOp::FederationSelfSet),
            )
            .unwrap();
        store
            .set_federation_member_mapping_audited(
                true,
                AuditCtx::admin(AuditOp::FederationGateSet),
            )
            .unwrap();
        let recorded = || {
            store
                .with_raw_conn(|conn| {
                    conn.query_row("SELECT fingerprint FROM sync_state", [], |r| {
                        r.get::<_, Option<String>>(0)
                    })
                })
                .unwrap()
        };
        assert_eq!(recorded(), None);
        store
            .with_recovery_transaction(|tx| tx.reset_fleet_records(1))
            .unwrap();
        assert_eq!(store.federation_self_member().unwrap(), None);
        assert_eq!(recorded().as_deref(), Some(LOST));
        assert!(matches!(
            store
                .learn_federation_self_member_if_unset(&format!("fed-computer:{NEW}"))
                .unwrap(),
            LearnSelfMemberOutcome::Learned
        ));
        assert!(!store.settle_sync_identity(BOX, NEW, || false).unwrap());
        assert_eq!(recorded().as_deref(), Some(LOST));
        assert!(store.settle_sync_identity(BOX, NEW, || true).unwrap());
        assert_eq!(recorded().as_deref(), Some(NEW));
        assert!(!store.settle_sync_identity(BOX, NEW, || true).unwrap());
    }
}
