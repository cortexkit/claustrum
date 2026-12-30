//! Keep a received website row while its former owner and its direct successor publish.

use super::{apply, live, secret_arrival::Identity, secret_members, *};
use crate::federation::is_lower_hex_16_bytes;
use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub(super) struct Continued {
    pub(super) item_id: String,
    pub(super) lineage: String,
    pub(super) by: Successor,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Successor {
    pub(super) owner: String,
    pub(super) item_id: String,
}

pub(super) fn ready(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= SECRET_SYNC_REPLACEMENT_SCHEMA_VERSION)
}

pub(super) fn well_formed(list: &apply::List) -> bool {
    let listed: BTreeSet<_> = list
        .items
        .iter()
        .map(|item| item.item_id.as_str())
        .collect();
    let mut ids = BTreeSet::new();
    list.continued.iter().all(|entry| {
        is_lower_hex_16_bytes(&entry.item_id)
            && secret_members::valid_lineage(&entry.lineage)
            && is_lower_hex_16_bytes(&entry.by.owner)
            && is_lower_hex_16_bytes(&entry.by.item_id)
            && entry.item_id != entry.by.item_id
            && !listed.contains(entry.item_id.as_str())
            && ids.insert(entry.item_id.as_str())
    })
}

pub(super) fn outgoing(conn: &Connection) -> rusqlite::Result<Vec<Continued>> {
    if !ready(conn)? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT c.item_id, c.lineage, c.by_owner, c.by_item
         FROM sync_secret_continuations c JOIN agent_secrets a USING (incarnation)
         JOIN sync_retired_items r ON r.item_id=c.item_id
         WHERE a.lineage=c.lineage AND a.state='active' ORDER BY c.item_id",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(Continued {
            item_id: r.get(0)?,
            lineage: r.get(1)?,
            by: Successor {
                owner: r.get(2)?,
                item_id: r.get(3)?,
            },
        })
    })?;
    rows.collect()
}

pub(super) fn record_continuation(
    tx: &Transaction<'_>,
    identity: &Identity,
    lineage: &str,
    winner: &live::Candidate<'_>,
) -> rusqlite::Result<()> {
    let (Some((held, version)), Some(list)) = (
        &identity.held,
        winner.stream.and_then(|peer| peer.list.as_ref()),
    ) else {
        return Ok(());
    };
    // If an equal candidate from another computer wins, it did not send the
    // replacement note. Leave the old item out so other computers end its
    // permissions and ask again rather than wait for the wrong successor.
    if !list
        .notes
        .iter()
        .any(|note| !note.handover && note.item_id == *held && note.version >= *version)
        || !ready(tx)?
    {
        return Ok(());
    }
    // The replacement note suppresses the old own item immediately, but the normal
    // publisher still retires it. Do not send both an item and its continuation.
    tx.execute(
        "INSERT INTO sync_secret_continuations (item_id, incarnation, lineage, by_owner, by_item)
         SELECT item_id, ?3, ?4, ?5, ?6 FROM sync_owned_items WHERE item_id=?1 AND version=?2
         ON CONFLICT(item_id) DO NOTHING",
        params![
            held,
            sql_i64(*version)?,
            identity.incarnation,
            lineage,
            winner.owner,
            winner.id
        ],
    )?;
    Ok(())
}

pub(super) struct Wait {
    held_item: String,
    held_version: u64,
    former_fingerprint: String,
    former_stream: String,
    former_floor: u64,
    former_started_over: bool,
    by_item: String,
    by_fingerprint: Option<String>,
    by_started_over: bool,
}

impl Wait {
    pub(super) fn read(conn: &Connection, name: &str) -> rusqlite::Result<Option<Self>> {
        if !ready(conn)? {
            return Ok(None);
        }
        conn.query_row(
            "SELECT w.held_item, w.held_version, former_fingerprint, former_stream, former_floor,
                    former_started_over, by_item, by_fingerprint, by_started_over
             FROM sync_secret_replacement_waits w JOIN agent_secrets USING (incarnation) WHERE name=?1",
            [name],
            |r| {
                Ok(Self {
                    held_item: r.get(0)?,
                    held_version: get_sql_uint(r, 1)?,
                    former_fingerprint: r.get(2)?,
                    former_stream: r.get(3)?,
                    former_floor: get_sql_uint(r, 4)?,
                    former_started_over: r.get(5)?,
                    by_item: r.get(6)?,
                    by_fingerprint: r.get(7)?,
                    by_started_over: r.get(8)?,
                })
            },
        )
        .optional()
    }

    pub(super) fn start(
        tx: &Transaction<'_>,
        retained: &[apply::Retained],
        name: &str,
    ) -> rusqlite::Result<Option<Self>> {
        if !ready(tx)? {
            return Ok(None);
        }
        // A local-program sync address can resolve to a row without being its name.
        // Only a website row with a held version can wait for a replacement.
        let Some(identity) = Identity::read(tx, name).optional()? else {
            return Ok(None);
        };
        let Some((held, version)) = &identity.held else {
            return Ok(None);
        };
        let writer: Option<String> = tx
            .query_row(
                "SELECT fingerprint FROM sync_item_writers WHERE item_id=?1",
                [held],
                |r| r.get(0),
            )
            .optional()?;
        let Some((former, entry)) =
            retained.iter().find_map(|peer| {
                if !writer
                    .as_deref()
                    .is_some_and(|writer| apply::same_writer(writer, &peer.fingerprint))
                {
                    return None;
                }
                let entry =
                    peer.list.as_ref()?.continued.iter().find(|entry| {
                        entry.item_id == *held && identity.continues(&entry.lineage)
                    })?;
                Some((peer, entry))
            })
        else {
            return Ok(None);
        };

        let (by_fingerprint, by_stream) = successor_baseline(tx, &entry.by.owner)?;
        tx.execute(
            "INSERT INTO sync_secret_replacement_waits
                (incarnation, held_item, held_version, former_fingerprint, former_stream, former_floor,
                 by_owner, by_item, by_fingerprint, by_stream)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![identity.incarnation, held, sql_i64(*version)?, former.fingerprint,
                former.stream_key, sql_i64(former.floor)?, entry.by.owner, entry.by.item_id,
                by_fingerprint, by_stream],
        )?;
        Self::read(tx, name)
    }

    pub(super) fn deletion(
        &self,
        conn: &Connection,
        retained: &[apply::Retained],
        source: Option<&SyncReadContext<'_>>,
        name: &apply::ItemName,
    ) -> rusqlite::Result<bool> {
        if retained.iter().filter_map(|peer| peer.list.as_ref()).any(|list| list.replaces(&self.by_item))
            || conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_deletion_memory WHERE item_id=?1 AND cause='note')",
                [&self.by_item],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(true);
        }
        if !self.by_started_over
            && retained.iter().any(|peer| {
                self.by_fingerprint.as_deref() == Some(&peer.fingerprint)
                    && peer.list.as_ref().is_some_and(|list| {
                        list.notes.iter().any(|note| {
                            !note.handover
                                && note.item_id == self.held_item
                                && note.version >= self.held_version
                        }) && !list.items.iter().any(|item| item.item_id == self.by_item)
                    })
            })
        {
            return Ok(true);
        }
        // Only a later applied list supplies this evidence. Closing or removing a
        // peer also changes its retained list, but is not a withdrawal by its writer.
        Ok(!self.former_started_over
            && source.is_some_and(|source| {
                source.fingerprint == self.former_fingerprint
                    && source.stream_key == self.former_stream
                    && source.generation > self.former_floor
                    && retained.iter().any(|peer| {
                        peer.fingerprint == source.fingerprint
                            && peer.list.as_ref().is_some_and(|list| {
                                !list
                                    .continued
                                    .iter()
                                    .any(|entry| entry.item_id == self.held_item)
                                    && !list
                                        .items
                                        .iter()
                                        .any(|item| item.is_named(name.domain, &name.id))
                            })
                    })
            }))
    }
}

fn successor_baseline(
    conn: &Connection,
    owner: &str,
) -> rusqlite::Result<(Option<String>, Option<String>)> {
    let peer = conn
        .query_row(
            "SELECT p.fingerprint, r.stream_key FROM sync_peers p
         LEFT JOIN sync_retained_lists r ON r.fingerprint=p.fingerprint
         WHERE p.box=?1 ORDER BY p.removed, (r.stream_key IS NULL), p.fingerprint LIMIT 1",
            [owner],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(peer.unwrap_or_default())
}

/// The caller checks whether this writer's `abandon_id` is new before recording it.
/// If the successor had no list at the start of the wait, its first applied list
/// sets the stream to compare later lists with.
pub(super) fn observe(
    tx: &Transaction<'_>,
    source: &SyncReadContext<'_>,
    new_abandon: bool,
) -> rusqlite::Result<()> {
    if !ready(tx)? {
        return Ok(());
    }
    tx.execute(
        "UPDATE sync_secret_replacement_waits SET former_started_over=1
         WHERE former_fingerprint=?1 AND (former_stream<>?2 OR ?3) AND former_started_over=0",
        params![source.fingerprint, source.stream_key, new_abandon],
    )?;
    tx.execute(
        "UPDATE sync_secret_replacement_waits SET
           by_started_over=by_started_over OR (by_stream IS NOT NULL AND (by_stream<>?2 OR ?3)),
           by_fingerprint=COALESCE(by_fingerprint, ?1), by_stream=COALESCE(by_stream, ?2)
         WHERE by_fingerprint=?1 OR (by_fingerprint IS NULL AND by_owner=?4)",
        params![
            source.fingerprint,
            source.stream_key,
            new_abandon,
            source.writer_box
        ],
    )?;
    Ok(())
}

pub(super) fn finish(tx: &Transaction<'_>, name: &str) -> rusqlite::Result<()> {
    if ready(tx)? {
        tx.execute(
            "DELETE FROM sync_secret_replacement_waits WHERE incarnation=(
                SELECT incarnation FROM agent_secrets WHERE name=?1)",
            [name],
        )?;
    }
    Ok(())
}

pub(in crate::store) fn refusal(
    conn: &Connection,
    name: &str,
) -> rusqlite::Result<Option<StoreOpError>> {
    waiting_owner(conn, name)?
        .map(|owner| {
            let computer = local_programs::member_id(conn, &owner)?;
            let name = shared_copies::computer_names_conn(conn)?.remove(&computer);
            Ok(StoreOpError::SyncReplacementPending { computer, name })
        })
        .transpose()
}

pub(super) fn waiting_owner(conn: &Connection, name: &str) -> rusqlite::Result<Option<String>> {
    if !ready(conn)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT by_owner FROM sync_secret_replacement_waits
         JOIN agent_secrets USING (incarnation) WHERE name=?1",
        [name],
        |r| r.get(0),
    )
    .optional()
}
