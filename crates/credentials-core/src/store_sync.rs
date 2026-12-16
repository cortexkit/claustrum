//! Durable state shared by local sync writes and the list reader and publisher.

use super::*;

#[path = "store_sync_apply.rs"]
mod apply;
#[path = "store_sync_live.rs"]
pub(super) mod live;

pub use apply::{SyncApplyOutcome, SyncFeedback, SyncReadContext, SyncRejection};
pub use live::{SyncCandidate, SyncConflict};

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
#[allow(dead_code)] // Called when transport finishes the startup check.
pub(super) fn end_sync_recovery_tx(
    tx: &rusqlite::Transaction<'_>,
    id: &str,
) -> rusqlite::Result<bool> {
    Ok(tx.execute(
        "UPDATE sync_state SET recovery_id = NULL WHERE singleton = 1 AND recovery_id = ?1",
        [id],
    )? == 1)
}

pub(super) fn owned_binding_id(item_id: &str, domain: &str, name: &str) -> String {
    format!("sync-owned\0{item_id}\0{domain}\0{name}")
}

pub(super) fn retained_binding_id(fingerprint: &str) -> String {
    // Keep the last list readable when the peer changes its hub address or pairing.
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

pub(super) fn rotate_sync_values_tx(
    tx: &rusqlite::Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> rusqlite::Result<()> {
    if !sync_schema_present(tx)? {
        return Ok(());
    }
    let owned = {
        let mut stmt = tx.prepare("SELECT item_id, domain, name, version, envelope FROM sync_owned_items WHERE corrupt = 0")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                get_sql_uint::<u64>(row, 3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (item_id, domain, name, version, blob) in owned {
        let binding = RecordBinding {
            credential_id: &owned_binding_id(&item_id, &domain, &name),
            record_version: version,
        };
        let rotated = reseal_sync_value(old_key, new_key, &binding, &blob)?;
        tx.execute(
            "UPDATE sync_owned_items SET envelope = COALESCE(?2, envelope), corrupt = (?2 IS NULL) WHERE item_id = ?1",
            rusqlite::params![item_id, rotated],
        )?;
    }
    let retained = {
        let mut stmt = tx.prepare(
            "SELECT fingerprint, pairing_id, envelope FROM sync_retained_lists WHERE corrupt = 0",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (fingerprint, pairing_id, blob) in retained {
        let binding = RecordBinding {
            credential_id: &retained_binding_id(&fingerprint),
            record_version: 1,
        };
        let rotated = reseal_sync_value(old_key, new_key, &binding, &blob)?;
        tx.execute(
            "UPDATE sync_retained_lists SET envelope = COALESCE(?3, envelope), corrupt = (?3 IS NULL)
             WHERE fingerprint = ?1 AND pairing_id = ?2",
            rusqlite::params![fingerprint, pairing_id, rotated],
        )?;
        if rotated.is_none() {
            // These items no longer supply live candidates. Keep the row's backing
            // reference so applying a different writer can repair the name later.
            tx.execute(
                "DELETE FROM sync_live_peer_refs WHERE item_id IN (
                    SELECT item_id FROM sync_item_writers WHERE fingerprint = ?1
                 )",
                [&fingerprint],
            )?;
        }
    }
    Ok(())
}

fn reseal_sync_value(
    old_key: &MasterKey,
    new_key: &MasterKey,
    binding: &RecordBinding<'_>,
    blob: &[u8],
) -> rusqlite::Result<Option<Vec<u8>>> {
    let Ok(value) = envelope::open(old_key, blob, binding) else {
        return Ok(None);
    };
    envelope::seal(new_key, &value, binding)
        .map(Some)
        .map_err(|_| rusqlite_err("sync value re-seal failed"))
}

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
                "pairing_id",
                "box",
                "verified_target",
                "written_generation",
                "delivered_generation",
                "read_generation",
                "first_abandon_generation",
                "last_written_digest",
                "regressions",
                "removed",
            ],
        ),
        (
            "sync_retained_lists",
            &["fingerprint", "pairing_id", "floor", "envelope", "corrupt"],
        ),
        ("sync_peer_abandons", &["fingerprint", "abandon_id"]),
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
            &["domain", "name", "fingerprint", "pairing_id"],
        ),
        (
            "sync_conditions",
            &[
                "fingerprint",
                "pairing_id",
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
        migrate_through_for_test(&store, 70).unwrap();
        let schema =
            |conn: &rusqlite::Connection| -> rusqlite::Result<BTreeMap<(String, String), String>> {
                let mut stmt = conn
                    .prepare("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL")?;
                let rows = stmt.query_map([], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?;
                rows.collect()
            };
        let before = store.with_conn(schema).unwrap();
        EncryptedStore::migrate(&store).unwrap();
        let mut after = store.with_conn(schema).unwrap();
        store
            .with_conn(|conn| {
                assert_eq!(read_schema_version(conn)?, 71);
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
            tx.execute("INSERT INTO sync_retained_lists (fingerprint, pairing_id, floor, envelope)
                        VALUES ('good-writer', 'pair', '9', ?1), ('bad-writer', 'pair', '11', X'00')", [blob])?;
            tx.execute_batch("UPDATE sync_owned_items SET envelope = X'00' WHERE name = 'apikey:corrupt-sync-item';
                INSERT INTO sync_item_writers VALUES ('bad-item', 'bad-writer', 1, 0);
                INSERT INTO sync_live_peer_refs VALUES ('credential', 'apikey:held-row', 'bad-item', 1, 'bad-box');
                INSERT INTO sync_name_backing VALUES ('credential', 'apikey:held-row', 'bad-item');")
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
