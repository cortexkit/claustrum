//! Durable state shared by local sync writes and the list reader and publisher.

use super::*;

#[path = "store_sync_abandon.rs"]
mod abandon;
#[path = "store_sync_account_id.rs"]
pub(super) mod account_id;
#[path = "store_sync_apply.rs"]
mod apply;
#[path = "store_sync_copies.rs"]
mod copies;
#[path = "store_sync_edit_backfill.rs"]
pub(super) mod edit_backfill;
pub use copies::{CopiesEvidence, CopiesItem, CopiesListAccess, CopiesListCaller};
#[path = "store_sync_features.rs"]
mod features;
#[path = "store_sync_handover.rs"]
mod handover;
#[path = "store_sync_identity.rs"]
mod identity;
#[path = "store_sync_live.rs"]
pub(super) mod live;
#[path = "store_sync_memory.rs"]
mod memory;
#[path = "store_sync_replacement.rs"]
pub(super) mod replacement;
#[path = "store_sync_reread.rs"]
mod reread;
#[path = "store_sync_resolve.rs"]
mod resolve;
#[path = "store_restore_names.rs"]
pub(super) mod restore_names;
#[path = "store_sync_secret_arrival.rs"]
mod secret_arrival;
#[path = "store_sync_secret_members.rs"]
pub(super) mod secret_members;
pub use resolve::{present_sync_items, valid_sync_items, SyncResolve, SyncResolveCandidate};
#[path = "store_sync_status.rs"]
mod status;
pub use status::{SyncHeldRow, SyncPeerStatus, SyncStatus, SYNC_HANDOVER_UNAVAILABLE};
#[path = "store_sync_local_programs.rs"]
mod local_program_items;
pub use local_program_items::OtherComputerSecret;
pub(super) use local_program_items::{elsewhere_from_snapshot, elsewhere_named};
#[path = "store_sync_rotation.rs"]
mod rotation;
#[path = "store_sync_transport.rs"]
mod transport;

pub use abandon::{SyncAbandonOutcome, SyncAbandonPeer, SyncRestoreOutcome};
pub(super) use apply::discard_peer_name_tx;
pub(super) use apply::{Domain as ConflictDomain, ItemName as SyncItemName};
pub use apply::{
    SyncApplyOutcome, SyncFeedback, SyncReadContext, SyncRejection, SyncRestoreFeedback,
};
pub(super) use features::{attach_edit_sync_status, waiting_computers};
pub use handover::SyncRemovalTarget;
pub(super) use identity::forget_computer_for_recovery_tx;
pub(super) use live::{
    forget_switched_off_tx, inventory_from_snapshot, own_box, rebuild_live_peer_refs,
};
pub use live::{
    KeepHereReach, SyncCandidate, SyncConflict, SyncInventory, SyncItem, SyncRowInventory,
};
pub(super) use reread::request_reread_tx;
pub(super) use rotation::rotate_sync_values_tx;
pub use transport::{
    ReservedSyncWrite, SyncOff, SyncTransportCondition, SyncWrite, SyncWriteTarget,
};

pub(super) const MAX_ITEM_VERSION: u64 = (1 << 53) - 1;

fn mint_sync_id() -> rusqlite::Result<String> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| rusqlite_err("sync id generation failed"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

#[derive(Clone, Copy)]
pub(super) enum SyncName<'a> {
    Credential(&'a str),
    Secret(&'a str),
}

#[derive(Clone, Copy)]
pub(crate) enum SyncChangeReview<'a> {
    Internal,
    Person(Option<&'a [SyncResolveCandidate]>),
    /// The replacement first detaches this name from sync without editing any peer item.
    MarkThisComputerOnly,
    /// The replacement sets the this-computer-only mark and keeps this computer's row,
    /// while every other computer deletes its copy. It reviews the same set as a
    /// person's delete of the name, but is allowed while the live values differ: the
    /// others then keep theirs.
    KeepOnlyHere(Option<&'a [SyncResolveCandidate]>),
}

impl SyncChangeReview<'_> {
    pub(super) fn check(
        self,
        store: &EncryptedStore,
        conn: &rusqlite::Connection,
        name: SyncName<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        match self {
            Self::Internal => Ok(Ok(())),
            Self::MarkThisComputerOnly => store.check_mark_here_tx(conn, name),
            Self::Person(expected) => store.check_person_sync_change_tx(conn, name, expected),
            Self::KeepOnlyHere(expected) => {
                store.check_keep_here_sync_change_tx(conn, name, expected)
            }
        }
    }

    pub(super) fn prepare(
        self,
        store: &EncryptedStore,
        tx: &rusqlite::Transaction<'_>,
        name: SyncName<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        match self {
            Self::Internal => Ok(Ok(())),
            Self::MarkThisComputerOnly => store.check_mark_here_tx(tx, name),
            Self::Person(expected) => store.prepare_person_sync_change_tx(tx, name, expected),
            Self::KeepOnlyHere(expected) => {
                store.prepare_keep_here_sync_change_tx(tx, name, expected)
            }
        }
    }
}

impl SyncName<'_> {
    pub(super) fn parts(&self) -> (&'static str, &str) {
        match self {
            Self::Credential(id) => ("credential", id),
            Self::Secret(name) => ("secret", name),
        }
    }
}

pub(super) fn sync_schema_present(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    Ok(read_schema_version(conn)? >= SYNC_SCHEMA_VERSION)
}

/// Backings that still describe a credential served by sync. The peer refs are
/// written when sync applies its validated live lists; reading them avoids opening
/// every retained list just to identify the item already in use.
pub(super) fn scoped_credential_backings(
    conn: &rusqlite::Connection,
    schema_version: u32,
) -> rusqlite::Result<BTreeMap<String, String>> {
    use crate::federation::is_lower_hex_16_bytes;
    if schema_version < SYNC_SCHEMA_VERSION
        || !own_box(conn)?.is_some_and(|id| is_lower_hex_16_bytes(&id))
    {
        return Ok(BTreeMap::new());
    }
    let local_only = this_computer_only::ids(conn)?;
    let mut stmt = conn.prepare(
        "WITH unique_backing AS (
           SELECT item_id FROM sync_name_backing GROUP BY item_id HAVING COUNT(*) = 1
         )
         SELECT b.name, b.item_id FROM sync_name_backing b JOIN unique_backing USING (item_id)
         LEFT JOIN sync_owned_items o ON o.item_id = b.item_id
         LEFT JOIN sync_live_peer_refs p ON p.item_id = b.item_id
         LEFT JOIN sync_item_writers w ON w.item_id = p.item_id
         WHERE b.domain = 'credential'
           AND ((p.item_id IS NULL AND o.domain = b.domain AND o.name = b.name AND o.corrupt = 0)
             OR (o.item_id IS NULL AND p.domain = b.domain AND p.name = b.name
                 AND w.omitted = 0 AND w.last_version = p.version
                 AND EXISTS (SELECT 1 FROM sync_retained_lists l
                             WHERE l.fingerprint = w.fingerprint AND l.corrupt = 0)))
           AND NOT EXISTS (SELECT 1 FROM sync_retired_items r WHERE r.item_id = b.item_id)
           AND NOT EXISTS (SELECT 1 FROM sync_held_rows h WHERE h.domain = b.domain AND h.name = b.name)
           AND NOT EXISTS (SELECT 1 FROM sync_deletion_memory d WHERE d.item_id = b.item_id
                           AND d.version >= COALESCE(o.version, p.version))
           AND NOT EXISTS (SELECT 1 FROM sync_replace_notes n WHERE n.item_id = b.item_id
                           AND n.version = COALESCE(o.version, p.version))",
    )?;
    let mut backings = BTreeMap::new();
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        if let (Ok(name), Ok(item_id)) = (row.get::<_, String>(0), row.get::<_, String>(1)) {
            if !local_only.contains(&name) && is_lower_hex_16_bytes(&item_id) {
                backings.insert(name, item_id);
            }
        }
    }
    Ok(backings)
}

impl EncryptedStore {
    /// Check for sync activity without opening any envelopes or taking the writer lease.
    pub fn has_sync_activity_read_only(path: &std::path::Path) -> Result<bool, StoreOpError> {
        let map_err =
            |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(map_err)?;
        let tx = conn.unchecked_transaction().map_err(map_err)?;
        if !sync_schema_present(&tx).map_err(map_err)? {
            return Ok(false);
        }
        // Opening a vault seeds local items even before it syncs. Look for peers,
        // received items, or evidence that this vault published instead.
        tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_peers)
                 OR EXISTS(SELECT 1 FROM sync_live_peer_refs)
                 OR EXISTS(SELECT 1 FROM sync_state WHERE ever_published = 1)",
            [],
            |row| row.get(0),
        )
        .map_err(map_err)
    }
}

pub(super) fn recovery_id_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<Option<String>> {
    tx.query_row(
        "SELECT recovery_id FROM sync_state WHERE singleton = 1",
        [],
        |row| row.get(0),
    )
}

/// A start or bucket reset begins a fresh check. An item in the store at that
/// point predates the new check, even if an earlier check was still pending.
pub(super) fn begin_sync_recovery_tx(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<String> {
    let id = mint_hex_32_sqlite()?;
    tx.execute(
        "UPDATE sync_state SET recovery_id = ?1 WHERE singleton = 1",
        [&id],
    )?;
    Ok(id)
}

/// A completion from an earlier check must not end the current recovery mode.
pub(super) fn end_sync_recovery_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<bool> {
    Ok(tx.execute(
        "UPDATE sync_state SET recovery_id = NULL WHERE singleton = 1 AND recovery_id = ?1",
        [id],
    )? == 1)
}

/// An update of this computer may read what the earlier build had to leave waiting. That
/// must not depend on another list: its writer may be off, or gone.
pub(super) fn settle_after_start_tx(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
) -> rusqlite::Result<()> {
    if let Some(own_box) = own_box(tx)? {
        let retained = apply::load_retained(tx, &store.key)?;
        store.settle_readable_tx(tx, &own_box, &retained)?;
    }
    Ok(())
}

pub(super) fn owned_binding_id(item_id: &str, domain: &str, name: &str) -> String {
    format!("sync-owned\0{item_id}\0{domain}\0{name}")
}

pub(super) fn retained_binding_id(fingerprint: &str) -> String {
    // Keep the last list readable when the peer changes its hub address or signing key.
    format!("sync-retained\0{fingerprint}")
}

pub(super) fn seal_owned_value(
    key: &MasterKey,
    name: SyncName<'_>,
    item_id: &str,
    version: u64,
    value: &[u8],
) -> rusqlite::Result<Vec<u8>> {
    let (domain, name) = name.parts();
    envelope::seal(
        key,
        value,
        &RecordBinding {
            credential_id: &owned_binding_id(item_id, domain, name),
            record_version: version,
        },
    )
    .map_err(|_| rusqlite_err("sync item seal failed"))
}

pub(super) fn insert_owned_item_tx(
    tx: &rusqlite::Transaction<'_>,
    key: &MasterKey,
    name: SyncName<'_>,
    created_at_ms: i64,
    recovery_id: Option<&str>,
    value: &[u8],
) -> rusqlite::Result<String> {
    let (domain, id) = name.parts();
    loop {
        let item_id = mint_sync_id()?;
        let blob = seal_owned_value(key, name, &item_id, 1, value)?;
        let inserted = tx.execute(
            "INSERT INTO sync_owned_items (item_id, domain, name, version, created_at_ms, recovery_id, envelope)
             SELECT ?1, ?2, ?3, 1, ?4, ?5, ?6
             WHERE NOT EXISTS (SELECT 1 FROM sync_retired_items WHERE item_id = ?1)
               AND NOT EXISTS (SELECT 1 FROM sync_item_writers WHERE item_id = ?1)
             ON CONFLICT(item_id) DO NOTHING",
            rusqlite::params![item_id, domain, id, created_at_ms, recovery_id, blob],
        )?;
        if inserted == 1 {
            return Ok(item_id);
        }
    }
}

pub(super) fn associate_backing_tx(
    tx: &rusqlite::Transaction<'_>,
    name: SyncName<'_>,
    item_id: &str,
) -> rusqlite::Result<()> {
    let (domain, id) = name.parts();
    tx.execute(
        "INSERT INTO sync_name_backing (domain, name, item_id) VALUES (?1, ?2, ?3)
         ON CONFLICT(domain, name) DO UPDATE SET item_id = excluded.item_id",
        rusqlite::params![domain, id, item_id],
    )?;
    Ok(())
}

/// A credential with no recorded lineage began at its backing item. A sync
/// note saying the old item is gone does not say whether the key was deleted or replaced.
pub(super) fn credential_backing(
    conn: &rusqlite::Connection,
    id: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    let lineage = if read_schema_version(conn)? >= CREDENTIAL_LINEAGE_SCHEMA_VERSION {
        "COALESCE(credential_lineage, item_id)"
    } else {
        "item_id"
    };
    conn.query_row(
        &format!("SELECT item_id, {lineage} FROM sync_name_backing WHERE domain='credential' AND name=?1"),
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

pub(super) fn remember_credential_lineage(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
    lineage: Option<&str>,
) -> rusqlite::Result<()> {
    if read_schema_version(tx)? >= CREDENTIAL_LINEAGE_SCHEMA_VERSION {
        tx.execute(
            "UPDATE sync_name_backing SET credential_lineage=?2 WHERE domain='credential' AND name=?1",
            rusqlite::params![id, lineage],
        )?;
    }
    Ok(())
}

/// Copies keep the identity of the source even when taking ownership gives them a new item id.
pub(super) fn with_credential_lineage(
    mut value: serde_json::Value,
    lineage: Option<&str>,
) -> rusqlite::Result<zeroize::Zeroizing<Vec<u8>>> {
    let fields = value
        .as_object_mut()
        .ok_or_else(|| rusqlite_err("invalid synced credential value"))?;
    if let Some(lineage) = lineage {
        fields.insert("lineage".into(), lineage.into());
    } else {
        fields.remove("lineage");
    }
    serde_json::to_vec(&value)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| rusqlite_err("could not encode synced credential value"))
}

pub(super) fn retire_owned_item_tx(
    tx: &rusqlite::Transaction<'_>,
    item_id: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_retired_items (item_id, version)
         SELECT item_id, version FROM sync_owned_items WHERE item_id = ?1",
        [item_id],
    )?;
    tx.execute("DELETE FROM sync_owned_items WHERE item_id = ?1", [item_id])?;
    Ok(())
}

fn set_active_once(
    tx: &rusqlite::Transaction<'_>,
    fingerprint: &str,
    stream_key: &str,
    reason: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_conditions (fingerprint, stream_key, reason, count, active) VALUES (?1, ?2, ?3, 1, 1)
         ON CONFLICT DO UPDATE SET count = count + 1, active = 1 WHERE active = 0",
        rusqlite::params![fingerprint, stream_key, reason],
    )?;
    Ok(())
}

#[cfg(test)]
#[path = "store_sync_waiting_tests.rs"]
mod waiting_tests;

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::store::sync_local::tests::{item_meta, item_value};
    use crate::store::taxonomy_tests::{api_record, rig, sqlite};

    pub(in crate::store) const SYNC_TABLES: &[(&str, &[&str])] = &[
        (
            "sync_state",
            &[
                "singleton",
                "seeded",
                "recovery_id",
                "abandon_id",
                "current_box",
                "previous_box",
                "fingerprint",
                "ever_published",
            ],
        ),
        (
            "sync_owned_items",
            &[
                "item_id",
                "domain",
                "name",
                "version",
                "created_at_ms",
                "from_owner",
                "from_item_id",
                "from_version",
                "recovery_id",
                "envelope",
                "corrupt",
            ],
        ),
        ("sync_retired_items", &["item_id", "version"]),
        (
            "sync_replace_notes",
            &["item_id", "version", "owner", "handover"],
        ),
        (
            "sync_peers",
            &[
                "fingerprint",
                "stream_key",
                "box",
                "verified_target",
                // Highest generation reserved or written. Delivery advances only after hub success.
                "written_generation",
                "delivered_generation",
                "read_generation",
                "first_abandon_generation",
                "last_written_digest",
                "regressions",
                "removed",
                "removal_ended",
                "prior_stream_at_address",
            ],
        ),
        (
            "sync_retained_lists",
            &["fingerprint", "stream_key", "floor", "envelope", "corrupt"],
        ),
        (
            "sync_peer_abandons",
            &["fingerprint", "stream_key", "abandon_id"],
        ),
        (
            "sync_item_writers",
            &["item_id", "fingerprint", "last_version", "omitted"],
        ),
        (
            "sync_deletion_memory",
            &["item_id", "version", "cause", "seen_at_ms"],
        ),
        ("sync_name_backing", &["domain", "name", "item_id"]),
        ("sync_credential_labels", &["credential_id", "label"]),
        (
            "sync_live_peer_refs",
            &["domain", "name", "item_id", "version", "owner"],
        ),
        (
            "sync_held_rows",
            &["domain", "name", "fingerprint", "stream_key"],
        ),
        (
            "sync_conditions",
            &[
                "fingerprint",
                "stream_key",
                "reason",
                "count",
                "active",
                "last_at_ms",
            ],
        ),
    ];

    #[test]
    fn sync_migration_only_adds_empty_tables_and_preserves_legacy_ddl() {
        let (_root, store) = sqlite("sync-ddl", 41);
        migrate_through_for_test(&store, 73).unwrap();
        let schema =
            |conn: &rusqlite::Connection| -> rusqlite::Result<BTreeMap<(String, String), String>> {
                let mut stmt = conn
                    .prepare("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL")?;
                let rows = stmt.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?;
                rows.collect()
            };
        let before = store.with_conn(schema).unwrap();
        migrate_through_for_test(&store, SYNC_SCHEMA_VERSION).unwrap();
        let mut after = store.with_conn(schema).unwrap();
        store
            .with_conn(|conn| {
                assert_eq!(read_schema_version(conn)?, 74);
                let mut columns =
                    conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
                for &(table, names) in SYNC_TABLES {
                    assert!(after
                        .remove(&("table".to_owned(), table.to_owned()))
                        .is_some());
                    let columns = columns
                        .query_map([table], |r| r.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    assert_eq!(columns, names, "{table}");
                    assert_eq!(
                        conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                            .get::<_, i64>(0))?,
                        0
                    );
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(after, before);
    }

    #[test]
    fn credential_lineage_migration_leaves_existing_backings_intact() {
        let (_root, store) = sqlite("sync-credential-lineage-ddl", 41);
        migrate_through_for_test(&store, SECRET_SYNC_REPLACEMENT_SCHEMA_VERSION).unwrap();
        store.with_conn(|conn| conn.execute(
            "INSERT INTO sync_name_backing (domain, name, item_id) VALUES ('credential', 'apikey:openai', '00000000000000000000000000000001')",
            [],
        )).unwrap();
        migrate_through_for_test(&store, CREDENTIAL_LINEAGE_SCHEMA_VERSION).unwrap();
        store
            .with_conn(|conn| {
                let columns = conn
                    .prepare(
                        "SELECT name FROM pragma_table_info('sync_name_backing') ORDER BY cid",
                    )?
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(columns, ["domain", "name", "item_id", "credential_lineage"]);
                let lineage: Option<String> = conn.query_row(
                    "SELECT credential_lineage FROM sync_name_backing",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(lineage, None);
                let item = "00000000000000000000000000000001".to_owned();
                assert_eq!(
                    credential_backing(conn, "apikey:openai")?,
                    Some((item.clone(), item))
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn rotation_reseals_sync_state_without_changing_versions_and_marks_unreadable_values() {
        let (_root, mut store) = rig("sync-rotate", 42);
        let good = SyncName::Credential("apikey:openai");
        let bad = SyncName::Credential("apikey:corrupt-sync-item");
        for name in [good, bad] {
            store.create(name.parts().1, &api_record()).unwrap();
        }
        let backing = item_meta(&store, good).unwrap();
        let value = item_value(&store, good);
        let retained_body = b"fixture sealed retained list";
        let retained_id = retained_binding_id("good-writer");
        let binding = RecordBinding {
            credential_id: &retained_id,
            record_version: 1,
        };
        let blob = envelope::seal(&store.key, retained_body, &binding).unwrap();
        store.fenced_write(|tx| {
            tx.execute("INSERT INTO sync_retained_lists (fingerprint, stream_key, floor, envelope)
                        VALUES ('good-writer', 'pair', '9', ?1), ('bad-writer', 'pair', '11', X'00')", [blob])?;
            tx.execute_batch("UPDATE sync_owned_items SET envelope = X'00' WHERE name = 'apikey:corrupt-sync-item';
                INSERT INTO sync_item_writers VALUES ('bad-item', 'bad-writer', 1, 0);
                INSERT INTO sync_live_peer_refs VALUES ('credential', 'apikey:held-row', 'bad-item', 1, 'bad-box');
                 INSERT INTO sync_name_backing (domain, name, item_id) VALUES ('credential', 'apikey:held-row', 'bad-item');")
        }).unwrap();
        store
            .rotate_master_key(MasterKey::from_bytes([43; 32]))
            .unwrap();
        assert_eq!(item_meta(&store, good), Some(backing));
        assert!(item_value(&store, good) == value);
        store.with_raw_conn(|conn| {
            let (floor, sealed): (String, Vec<u8>) = conn.query_row("SELECT floor, envelope FROM sync_retained_lists WHERE fingerprint = 'good-writer' AND corrupt = 0", [], |r| Ok((r.get(0)?, r.get(1)?)))?;
            assert_eq!(floor, "9");
            let plaintext = envelope::open(&store.key, &sealed, &binding).unwrap();
            assert!(plaintext.as_slice() == retained_body);
            assert!(envelope::open(&MasterKey::from_bytes([42; 32]), &sealed, &binding).is_err());
            assert_eq!(conn.query_row("SELECT version FROM sync_owned_items WHERE corrupt = 1", [], |r| r.get::<_, i64>(0))?, 1);
            assert_eq!(conn.query_row("SELECT floor FROM sync_retained_lists WHERE corrupt = 1", [], |r| r.get::<_, String>(0))?, "11");
            assert_eq!(conn.query_row("SELECT count(*) FROM sync_live_peer_refs", [], |r| r.get::<_, i64>(0))?, 0);
            assert_eq!(conn.query_row("SELECT item_id FROM sync_name_backing WHERE name = 'apikey:held-row'", [], |r| r.get::<_, String>(0))?, "bad-item");
            Ok(())
        }).unwrap();
    }
}
