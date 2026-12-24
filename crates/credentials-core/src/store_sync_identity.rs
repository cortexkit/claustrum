//! Keep rows whose sync item is gone although nobody deleted the value.

use super::{apply, handover, *};
use apply::{Domain, ItemName, Retained};
use rusqlite::{params, Transaction};

/// Where an adopted value came from, so that newer copies of the source still win.
pub(super) struct Source<'a> {
    pub(super) owner: &'a str,
    pub(super) item_id: &'a str,
    pub(super) version: u64,
}

/// Publish a readable row as a new item of this vault. Returns false if the row can't
/// be read or doesn't take part in sync; it is then left alone.
pub(super) fn adopt_row_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: SyncName<'_>,
    source: &Source<'_>,
) -> rusqlite::Result<bool> {
    let sync_local::RowValue::Eligible {
        bytes,
        created_at_ms,
    } = sync_local::row_value(tx, key, name)?
    else {
        return Ok(false);
    };
    let id = insert_owned_item_tx(tx, key, name, created_at_ms, None, &bytes)?;
    set_source_tx(tx, &id, source)?;
    associate_backing_tx(tx, name, &id)?;
    Ok(true)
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
        if !continued.contains(&item_id) && adopt_row_tx(tx, key, name.as_name(), &source)? {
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
            adopt_row_tx(tx, key, name.as_name(), &source)?;
        }
    }
    Ok(())
}
