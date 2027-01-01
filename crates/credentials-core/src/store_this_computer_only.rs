//! The this-computer-only mark on saved keys and agent secrets. The mark is local
//! metadata: it is never part of a sealed sync item.

use super::*;
use rusqlite::{params, Connection, Transaction};
use sync::ConflictDomain as Domain;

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

pub(super) fn secret_marked(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    if read_schema_version(conn)? < SECRET_THIS_COMPUTER_ONLY_SCHEMA_VERSION {
        return Ok(false);
    }
    Ok(conn
        .query_row(
            "SELECT this_computer_only FROM agent_secrets WHERE name = ?1",
            [name],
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

pub(super) fn secret_names(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    if read_schema_version(conn)? < SECRET_THIS_COMPUTER_ONLY_SCHEMA_VERSION {
        return Ok(BTreeSet::new());
    }
    let mut stmt = conn.prepare("SELECT name FROM agent_secrets WHERE this_computer_only = 1")?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    rows.collect()
}

/// Every marked name in both sync domains, read once per sync pass. Sync skips these
/// names in both directions: they are never published and incoming items are ignored.
pub(super) struct LocalOnly {
    credentials: BTreeSet<String>,
    secrets: BTreeSet<String>,
}

impl LocalOnly {
    pub(super) fn contains(&self, domain: Domain, id: &str) -> bool {
        match domain {
            Domain::Credential => self.credentials.contains(id),
            Domain::Secret => self.secrets.contains(id),
        }
    }
}

pub(super) fn local_only(conn: &Connection) -> rusqlite::Result<LocalOnly> {
    let mut secrets = secret_names(conn)?;
    if !secrets.is_empty() {
        // A marked secret for a local program keeps back its own address only. A secret of
        // that name on another computer is another secret.
        for row in local_programs::rows(conn)? {
            if secrets.remove(&row.name) {
                secrets.extend(
                    row.computer
                        .map(|machine| local_programs::address(&row.name, &machine)),
                );
            }
        }
    }
    Ok(LocalOnly {
        credentials: ids(conn)?,
        secrets,
    })
}

fn read_only<T>(
    path: &std::path::Path,
    read: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> Result<T, StoreOpError> {
    let map = |error: rusqlite::Error| StoreOpError::from(StoreError::Backend(error.to_string()));
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(map)?;
    let tx = conn.unchecked_transaction().map_err(map)?;
    read(&tx).map_err(map)
}

pub fn this_computer_only_ids_read_only(
    path: &std::path::Path,
) -> Result<BTreeSet<String>, StoreOpError> {
    read_only(path, ids)
}

/// The names of the agent secrets marked this computer only, for `ck auth secret list`.
pub fn this_computer_only_secret_names_read_only(
    path: &std::path::Path,
) -> Result<BTreeSet<String>, StoreOpError> {
    read_only(path, secret_names)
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

/// The secret counterpart of [`target`]. The mark does not apply to a corrupt row, whose
/// value cannot be compared with the copies on other computers. Nor does it apply to a
/// secret for a local program that belongs to another computer, because it would then be
/// kept only where nothing can use it, or that names no computer yet and so never syncs.
fn secret_target(
    conn: &Connection,
    key: &MasterKey,
    name: &str,
    incarnation: Option<&str>,
) -> rusqlite::Result<Result<bool, StoreOpError>> {
    let row = conn
        .query_row(
            "SELECT kind, incarnation, state FROM agent_secrets WHERE name = ?1",
            [name],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((kind, current, state)) = row else {
        let elsewhere = sync::elsewhere_named(conn, key, name)?;
        return Ok(Err(match elsewhere {
            Some(machine) => mark_elsewhere(conn, &machine)?,
            None => StoreOpError::NotFound,
        }));
    };
    if incarnation.is_some_and(|expected| expected != current) {
        return Ok(Err(StoreOpError::NotFound));
    }
    if state != "active" {
        return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
    }
    if kind == "local_program" {
        let Some(machine) = local_programs::row_computers(conn)?.remove(&current) else {
            return Ok(Err(StoreOpError::ThisComputerOnlyNotApplicable));
        };
        if !local_programs::usable_here(conn, &current)? {
            return Ok(Err(mark_elsewhere(conn, &machine)?));
        }
    }
    Ok(Ok(secret_marked(conn, name)?))
}

fn mark_elsewhere(conn: &Connection, machine: &str) -> rusqlite::Result<StoreOpError> {
    let member = local_programs::member_id(conn, machine)?;
    let computer = shared_copies::computer_names_conn(conn)?
        .remove(&member)
        .unwrap_or_else(|| format!("the computer {member}"));
    Ok(StoreOpError::ThisComputerOnlyElsewhere { computer })
}

/// The row a change of the mark was reviewed against. The default checks nothing.
#[derive(Clone, Copy, Default)]
pub(crate) struct ReviewedRow<'a> {
    /// The incarnation in the request's own body: another one is `NotFound`.
    pub(crate) incarnation: Option<&'a str>,
    /// The incarnation a paired phone reviewed: another one is `RowChanged`.
    pub(crate) fence: IncarnationFence<'a>,
}

fn name_target(
    conn: &Connection,
    key: &MasterKey,
    name: SyncName<'_>,
    row: ReviewedRow<'_>,
) -> rusqlite::Result<Result<bool, StoreOpError>> {
    let fenced = match name {
        SyncName::Credential(id) => row.fence.check(conn, id)?,
        SyncName::Secret(name) => row.fence.check_secret(conn, name)?,
    };
    if let Err(error) = fenced {
        return Ok(Err(error));
    }
    match name {
        SyncName::Credential(id) => target(conn, key, id, row.incarnation),
        SyncName::Secret(name) => secret_target(conn, key, name, row.incarnation),
    }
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

    /// Whether the credential carries the mark. False when there is no such row.
    pub fn is_this_computer_only(&self, id: &str) -> Result<bool, StoreOpError> {
        Ok(self.store.with_conn(|conn| marked(conn, id))?)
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

    pub(super) fn mark_written_credential_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        if !marked(tx, id)? {
            let name = SyncName::Credential(id);
            sync::discard_peer_name_tx(tx, &self.key, name)?;
            self.write_this_computer_only_tx(tx, name, true, ctx)?;
        }
        Ok(())
    }

    /// Mark a secret this transaction has just inserted, before its sync projection
    /// runs, so the secret is never published. Retained peer items with the same name
    /// are dropped without notes, as when a new key is saved with the mark.
    pub(super) fn mark_created_secret_tx(
        &self,
        tx: &Transaction<'_>,
        name: &str,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        let name = SyncName::Secret(name);
        sync::discard_peer_name_tx(tx, &self.key, name)?;
        self.write_this_computer_only_tx(tx, name, true, ctx)
    }

    /// Write the mark and its audit row. A credential's target is
    /// `this_computer_only:<id>|<old>|<new>`; a secret's names its domain, as
    /// `this_computer_only:secret:<name>|<old>|<new>`.
    fn write_this_computer_only_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        new: bool,
        ctx: AuditCtx<'_>,
    ) -> rusqlite::Result<()> {
        let subject = match name {
            SyncName::Credential(id) => {
                tx.execute(
                    "UPDATE credentials SET this_computer_only = ?2 WHERE credential_id = ?1",
                    params![id, new],
                )?;
                id.to_owned()
            }
            SyncName::Secret(secret) => {
                tx.execute(
                    "UPDATE agent_secrets SET this_computer_only = ?2 WHERE name = ?1",
                    params![secret, new],
                )?;
                format!("secret:{secret}")
            }
        };
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::SetThisComputerOnly,
                credential_id: Some(format!(
                    "this_computer_only:{subject}|{}|{}",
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

    /// Clear a set mark after the confirmation clearing needs, and let the name sync
    /// again: the finish publishes the row as a new owned item.
    fn clear_this_computer_only_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        if let Err(error) = approval.check(self, tx)? {
            return Ok(Err(error));
        }
        let ctx = AuditCtx::route_admin(AuditOp::SetThisComputerOnly, actor);
        let sync = self.sync_local_before_tx(tx, name)?;
        self.write_this_computer_only_tx(tx, name, false, ctx)?;
        self.sync_local_finish_tx(tx, sync)?;
        Ok(Ok(()))
    }

    pub(crate) fn set_this_computer_only_approved(
        &self,
        id: &str,
        row: ReviewedRow<'_>,
        new: bool,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        check_relay_own_mutation(id)?;
        self.fenced_write_or_refuse(|tx| {
            let old = match name_target(tx, &self.key, SyncName::Credential(id), row)? {
                Ok(old) => old,
                Err(error) => return Ok(Err(error)),
            };
            if old == new {
                return Ok(Ok(()));
            }
            if !new {
                return self.clear_this_computer_only_tx(
                    tx,
                    SyncName::Credential(id),
                    actor,
                    approval,
                );
            }
            let ctx = AuditCtx::route_admin(AuditOp::SetThisComputerOnly, actor);
            if let Err(error) = self.check_mark_here_tx(tx, SyncName::Credential(id))? {
                return Ok(Err(error));
            }
            if let Err(error) = self.detach_unpublished_owned_item_tx(tx, id)? {
                return Ok(Err(error));
            }
            self.mark_written_credential_tx(tx, id, ctx)?;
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
        self.write_this_computer_only_tx(tx, SyncName::Credential(id), true, ctx)?;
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
        sync::discard_peer_name_tx(tx, &self.key, SyncName::Credential(id))
    }

    /// Set the mark and delete the name from the person's other computers, keeping
    /// this computer's row, value and handles. A name with live sync items needs the
    /// reviewed set, checked as for a person's delete. If the live values differ, the
    /// other computers keep theirs and only this vault's item is retired. Setting an
    /// existing mark does nothing.
    pub(crate) fn keep_on_this_computer_only_approved(
        &self,
        id: &str,
        row: ReviewedRow<'_>,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.keep_name_here_approved(SyncName::Credential(id), row, items, actor, approval)
    }

    fn keep_name_here_approved(
        &self,
        name: SyncName<'_>,
        row: ReviewedRow<'_>,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            match name_target(tx, &self.key, name, row)? {
                Ok(false) => {}
                Ok(true) => return Ok(Ok(())),
                Err(error) => return Ok(Err(error)),
            }
            if let SyncName::Secret(secret) = name {
                if let Some(error) = sync::replacement::refusal(tx, secret)? {
                    return Ok(Err(error));
                }
            }
            if let Err(error) = SyncChangeReview::KeepOnlyHere(items).prepare(self, tx, name)? {
                return Ok(Err(error));
            }
            if let Err(error) = approval.check(self, tx)? {
                return Ok(Err(error));
            }
            let ctx = AuditCtx::route_admin(AuditOp::SetThisComputerOnly, actor);
            let sync = self.sync_local_before_tx(tx, name)?;
            if let SyncName::Secret(secret) = name {
                if let Err(error) = self.reset_secret_sync_identity_for_mark_tx(tx, secret)? {
                    return Ok(Err(error));
                }
            }
            self.write_this_computer_only_tx(tx, name, true, ctx)?;
            // The finish sees the row leave sync: it retires this vault's items for
            // the name and writes delete notes for the live peer items, unless the
            // review left them out because the values differ.
            self.sync_local_finish_tx(tx, sync)?;
            sync::discard_peer_name_tx(tx, &self.key, name)?;
            Ok(Ok(()))
        })
    }

    /// Check the secret setter's target before asking the person. Returns whether the
    /// secret already carries the mark.
    pub fn check_secret_this_computer_only_target(
        &self,
        name: &str,
        incarnation: Option<&str>,
        keep: bool,
    ) -> Result<bool, StoreOpError> {
        self.store.with_read(|conn| {
            let target = secret_target(conn, &self.key, name, incarnation)?;
            if keep && matches!(target, Ok(false)) {
                if let Some(error) = sync::replacement::refusal(conn, name)? {
                    return Ok(Err(error));
                }
            }
            Ok(target)
        })?
    }

    /// `admin.secret_set_this_computer_only`: setting the mark keeps the secret here
    /// and deletes it from the person's other computers, exactly as the v2 credential
    /// setter does; clearing it lets the secret sync again.
    pub(crate) fn set_secret_this_computer_only_approved(
        &self,
        name: &str,
        row: ReviewedRow<'_>,
        new: bool,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
        approval: admin_approval::ApprovalGuard<'_>,
    ) -> Result<(), StoreOpError> {
        let name = SyncName::Secret(name);
        if new {
            return self.keep_name_here_approved(name, row, items, actor, approval);
        }
        self.fenced_write_or_refuse(|tx| {
            match name_target(tx, &self.key, name, row)? {
                Ok(true) => {}
                Ok(false) => return Ok(Ok(())),
                Err(error) => return Ok(Err(error)),
            }
            self.clear_this_computer_only_tx(tx, name, actor, approval)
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

    #[test]
    fn secret_this_computer_only_migration_defaults_every_v77_secret_to_false() {
        use base64::Engine as _;
        use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};
        let root = crate::test_support::TestTempDir::new("secret-this-computer-only-migration");
        let sqlite = open_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        })
        .unwrap();
        migrate_through_for_test(&sqlite, 77).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([78; 32])).unwrap();
        let names = ["local-one", "local-two"];
        for name in names {
            let material = crate::agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
                b"fixture-service-key".to_vec(),
            ));
            let put = crate::agent_secret::SecretPut {
                port: None,
                name: name.into(),
                kind: "agent_api_key".into(),
                host: Some("x.test".into()),
                path_prefix: None,
                location: Some("authorization_bearer".into()),
                origin: None,
                rules: None,
                origins: None,
                program: None,
                r#use: None,
                targets: None,
                material_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(crate::agent_secret::deposit_plaintext(&material).expose()),
            };
            store.secret_put_audited(&put, "operator:test").unwrap();
        }
        // Before the migration no secret reads as marked, and the column is absent.
        assert!(store.store.with_conn(secret_names).unwrap().is_empty());
        EncryptedStore::migrate(&store.store).unwrap();
        store
            .store
            .with_conn(|conn| {
                assert_eq!(read_schema_version(conn)?, newest_migration_version());
                let mut rows = conn
                    .prepare("SELECT name, this_computer_only FROM agent_secrets ORDER BY name")?;
                let actual = rows
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                assert_eq!(actual, names.map(|name| (name.to_owned(), 0)));
                assert!(conn
                    .execute("UPDATE agent_secrets SET this_computer_only = 2", [])
                    .is_err());
                Ok(())
            })
            .unwrap();
    }
}
