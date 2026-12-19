//! Local credential metadata; the mark is never part of a sealed sync item.

use super::*;
use rusqlite::{params, Connection, Transaction};

pub(super) fn marked(conn: &Connection, id: &str) -> rusqlite::Result<bool> {
    if read_schema_version(conn)? < THIS_COMPUTER_ONLY_SCHEMA_VERSION {
        return Ok(false);
    }
    Ok(conn
        .query_row(
            "SELECT this_computer_only FROM credentials WHERE credential_id = ?1",
            [id],
            |row| row.get::<_, bool>(0),
        )
        .optional()?
        .unwrap_or(false))
}

pub(super) fn ids(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    if read_schema_version(conn)? < THIS_COMPUTER_ONLY_SCHEMA_VERSION {
        return Ok(BTreeSet::new());
    }
    let mut stmt =
        conn.prepare("SELECT credential_id FROM credentials WHERE this_computer_only = 1")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    rows.collect()
}

pub fn this_computer_only_ids_read_only(
    path: &std::path::Path,
) -> Result<BTreeSet<String>, StoreOpError> {
    let map = |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(map)?;
    let tx = conn.unchecked_transaction().map_err(map)?;
    ids(&tx).map_err(map)
}

pub(super) fn target(
    conn: &Connection,
    key: &MasterKey,
    id: &str,
    incarnation: Option<&str>,
) -> rusqlite::Result<Result<bool, StoreOpError>> {
    let row = conn.query_row(
        "SELECT incarnation, record_version, envelope FROM credentials WHERE credential_id = ?1",
        [id],
        |r| Ok((r.get::<_, String>(0)?, get_sql_uint(r, 1)?, r.get::<_, Vec<u8>>(2)?)),
    ).optional()?;
    let Some((current, version, sealed)) = row else {
        return Ok(Err(StoreOpError::NotFound));
    };
    if incarnation.is_some_and(|expected| expected != current) {
        return Ok(Err(StoreOpError::NotFound));
    }
    let binding = RecordBinding {
        credential_id: id,
        record_version: version,
    };
    let applicable = open_credential_envelope(key, &sealed, &binding)
        .ok()
        .and_then(|plain| VaultRecord::decode(&plain).ok())
        .is_some_and(|record| sync_local::credential_syncs(id, &record, false));
    if !applicable {
        return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
    }
    Ok(Ok(marked(conn, id)?))
}

impl EncryptedStore {
    fn detach_unpublished_owned_item_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let owned = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_owned_items WHERE domain = 'credential' AND name = ?1)",
            [id],
            |row| row.get::<_, bool>(0),
        )?;
        if !owned {
            return Ok(Ok(()));
        }
        let published: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_state WHERE ever_published = 1)",
            [],
            |row| row.get(0),
        )?;
        if published {
            return Ok(Err(StoreOpError::ThisComputerOnlySynced));
        }
        if self
            .active_sync_sends
            .load(std::sync::atomic::Ordering::SeqCst)
            != 0
        {
            return Ok(Err(StoreOpError::ThisComputerOnlyBusy));
        }
        // A missing acknowledgement cannot distinguish a refused write from
        // a hub write whose reply was lost. Keep the durable reservation.
        let gap: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_peers
                WHERE CAST(written_generation AS INTEGER) > CAST(delivered_generation AS INTEGER))",
            [],
            |row| row.get(0),
        )?;
        if gap {
            return Ok(Err(StoreOpError::ThisComputerOnlySynced));
        }
        tx.execute(
            "DELETE FROM sync_owned_items WHERE domain = 'credential' AND name = ?1",
            [id],
        )?;
        Ok(Ok(()))
    }

    /// Check the setter's target before asking the person. Returns whether the row
    /// already carries the mark, in which case setting it again changes nothing.
    pub fn check_this_computer_only_target(
        &self,
        id: &str,
        incarnation: Option<&str>,
    ) -> Result<bool, StoreOpError> {
        self.store
            .with_read(|conn| target(conn, &self.key, id, incarnation))?
    }

    pub(super) fn mark_credential_write_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        if !sync_local::credential_syncs(id, record, false) {
            return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
        }
        if let Err(error) = self.detach_unpublished_owned_item_tx(tx, id)? {
            return Ok(Err(error));
        }
        self.mark_written_credential_tx(tx, id, ctx)?;
        Ok(Ok(()))
    }

    fn mark_written_credential_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        if !marked(tx, id)? {
            sync::discard_peer_credential_tx(tx, &self.key, id)?;
            self.write_this_computer_only_tx(tx, id, true, ctx)?;
        }
        Ok(())
    }

    fn write_this_computer_only_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        new: bool,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        tx.execute(
            "UPDATE credentials SET this_computer_only = ?2 WHERE credential_id = ?1",
            params![id, new],
        )?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::SetThisComputerOnly,
                credential_id: Some(format!(
                    "this_computer_only:{id}|{}|{}",
                    u8::from(!new),
                    u8::from(new)
                )),
                payload_hash: None,
                actor: ctx.actor.to_owned(),
                alarm: ctx.alarm,
            },
        )?;
        Ok(())
    }

    pub(crate) fn set_this_computer_only_approved(
        &self,
        id: &str,
        incarnation: Option<&str>,
        new: bool,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let old = match target(tx, &self.key, id, incarnation)? {
                Ok(old) => old,
                Err(error) => return Ok(Err(error)),
            };
            if old == new {
                return Ok(Ok(()));
            }
            let ctx = AuditCtx::route_admin(AuditOp::SetThisComputerOnly, actor);
            if new {
                if let Err(error) = self.detach_unpublished_owned_item_tx(tx, id)? {
                    return Ok(Err(error));
                }
                self.mark_written_credential_tx(tx, id, ctx)?;
            } else {
                if let Err(error) = approval.check(self, tx)? {
                    return Ok(Err(error));
                }
                let sync = self.sync_local_before_tx(tx, SyncName::Credential(id))?;
                self.write_this_computer_only_tx(tx, id, false, ctx)?;
                self.sync_local_finish_tx(tx, sync)?;
            }
            Ok(Ok(()))
        })
    }

    /// Set the mark on a replaced row so every other computer deletes the name while
    /// this computer keeps it; other reviews leave the mark alone. Call after the row
    /// write and before its `sync_local_finish_tx`: the finish then sees the row
    /// leave sync and retires owned items and notes peer items, as a delete does.
    /// Returns whether the mark was newly set; if so, call
    /// `discard_kept_peer_items_tx` after the finish.
    pub(super) fn keep_here_if_reviewed_tx(
        &self,
        tx: &Transaction<'_>,
        review: SyncChangeReview<'_>,
        id: &str,
        record: &VaultRecord,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<Result<bool, StoreOpError>> {
        if !matches!(review, SyncChangeReview::KeepOnlyHere(_)) {
            return Ok(Ok(false));
        }
        if !sync_local::credential_syncs(id, record, false) {
            return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
        }
        if marked(tx, id)? {
            return Ok(Ok(false));
        }
        self.write_this_computer_only_tx(tx, id, true, ctx)?;
        Ok(Ok(true))
    }

    /// Drop the peer items retained for a newly kept name. This must follow the
    /// finish that writes the delete notes: it clears the peer references the notes
    /// are written from.
    pub(super) fn discard_kept_peer_items_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
    ) -> rusqlite::Result<()> {
        sync::discard_peer_credential_tx(tx, &self.key, id)
    }

    /// Set the mark and delete the name from the person's other computers, keeping
    /// this computer's row, value and handles. A name with live sync items needs the
    /// reviewed set, checked as for a person's delete. Setting an existing mark
    /// does nothing.
    pub(crate) fn keep_on_this_computer_only_approved(
        &self,
        id: &str,
        incarnation: Option<&str>,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            match target(tx, &self.key, id, incarnation)? {
                Ok(false) => {}
                Ok(true) => return Ok(Ok(())),
                Err(error) => return Ok(Err(error)),
            }
            let name = SyncName::Credential(id);
            if let Err(error) = SyncChangeReview::Person(items).prepare(self, tx, name)? {
                return Ok(Err(error));
            }
            if let Err(error) = approval.check(self, tx)? {
                return Ok(Err(error));
            }
            let ctx = AuditCtx::route_admin(AuditOp::SetThisComputerOnly, actor);
            let sync = self.sync_local_before_tx(tx, name)?;
            self.write_this_computer_only_tx(tx, id, true, ctx)?;
            self.sync_local_finish_tx(tx, sync)?;
            self.discard_kept_peer_items_tx(tx, id)?;
            Ok(Ok(()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_computer_only_migration_defaults_every_v75_credential_to_false() {
        use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
        let root = crate::test_support::TestTempDir::new("this-computer-only-migration");
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        migrate_through_for_test(&sqlite, 75).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([76; 32])).unwrap();
        let names = ["opaque:local-one", "opaque:local-two"];
        for id in names {
            let record = VaultRecord::new_static(CredentialKind::Opaque, "fixture", vec![1], None);
            store.create(id, &record).unwrap();
        }
        assert!(store.store.with_conn(ids).unwrap().is_empty());
        EncryptedStore::migrate(&store.store).unwrap();
        store.store.with_conn(|conn| {
            assert_eq!(read_schema_version(conn)?, newest_migration_version());
            let mut rows = conn.prepare("SELECT credential_id, this_computer_only FROM credentials ORDER BY credential_id")?;
            let actual = rows.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(actual, names.map(|id| (id.to_owned(), 0)));
            assert!(conn.execute("UPDATE credentials SET this_computer_only = 2", []).is_err());
            Ok(())
        }).unwrap();
    }
}
