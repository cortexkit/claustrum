//! Project local rows into sealed sync items, in the same transaction as the write.

use super::sync::{SyncItemName, MAX_ITEM_VERSION};
use super::*;
use crate::agent_secret::{self, SecretScope};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rusqlite::{params, Connection, Transaction};
use serde::Serialize;

pub(super) enum RowValue {
    Missing,
    Ineligible,
    Unreadable,
    Eligible {
        bytes: Zeroizing<Vec<u8>>,
        created_at_ms: i64,
    },
}

/// A pre-write snapshot. Comparing two row projections (not two record envelopes)
/// also detects a no-op on a peer-backed row without taking ownership of it.
pub(super) struct LocalSyncWrite {
    /// Taken before the write, because the row that a delete removes decides it.
    name: SyncItemName,
    before: Option<RowValue>,
    /// The row was marked for this computer only before the write.
    marked: bool,
}

pub(super) fn credential_kind_syncs(id: &str, kind: CredentialKind) -> bool {
    matches!(
        kind,
        CredentialKind::ApiKey
            | CredentialKind::Cookie
            | CredentialKind::Dsn
            | CredentialKind::Opaque
            | CredentialKind::TokenKey
    ) && !handles::vault_managed_credential_id(id)
}

pub(super) fn credential_syncs(id: &str, record: &VaultRecord, this_computer_only: bool) -> bool {
    !this_computer_only
        && credential_kind_syncs(id, record.kind)
        && record.refresh_adapter.is_none()
        && record.oauth.is_none()
        && !record.audit_each_signature
        && !record.operator_sign
        && record.agent_ssh.is_none()
}

#[derive(Serialize)]
struct CredentialValue<'a> {
    kind: CredentialKind,
    payload: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
    categories: Vec<String>,
    provider_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gateway: Option<crate::gateway::GatewaySettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    plan: Option<sync::live::SyncPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    charge_basis: Option<charge_basis_store::SyncChargeBasis>,
    /// Only for a key whose provider needs one; vaults that don't know this member refuse it.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_id: Option<&'a str>,
}

#[derive(Serialize)]
struct SecretValue<'a> {
    kind: &'a str,
    scope: serde_json::Value,
    material: &'a str,
    #[serde(flatten)]
    members: Option<sync::secret_members::SecretMembers>,
}

fn encode_value(value: &impl Serialize, created_at_ms: i64) -> rusqlite::Result<RowValue> {
    let mut bytes = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *bytes, value)
        .map_err(|_| rusqlite_err("sync value encoding failed"))?;
    Ok(RowValue::Eligible {
        bytes,
        created_at_ms,
    })
}

fn credential_value(conn: &Connection, key: &MasterKey, id: &str) -> rusqlite::Result<RowValue> {
    if handles::vault_managed_credential_id(id) {
        return Ok(RowValue::Ineligible);
    }
    let row = conn
        .query_row(
            "SELECT c.record_version, c.envelope, c.state, c.created_at_ms, l.label
         FROM credentials c LEFT JOIN sync_credential_labels l USING (credential_id)
         WHERE c.credential_id = ?1",
            [id],
            |r| {
                Ok((
                    get_sql_uint::<u64>(r, 0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )
        .optional()?;
    let Some((version, blob, state, created_at_ms, label)) = row else {
        return Ok(RowValue::Missing);
    };
    let marked = this_computer_only::marked(conn, id)?;
    let unreadable = if marked {
        RowValue::Ineligible
    } else {
        RowValue::Unreadable
    };
    let binding = RecordBinding {
        credential_id: id,
        record_version: version,
    };
    let Ok(body) = envelope::open(key, &blob, &binding) else {
        return Ok(unreadable);
    };
    let Ok(record) = VaultRecord::decode(&body) else {
        return Ok(unreadable);
    };
    if !credential_syncs(id, &record, marked) {
        return Ok(RowValue::Ineligible);
    }
    if RecordState::from_str(&state) == RecordState::Corrupt {
        return Ok(RowValue::Unreadable);
    }
    let categories = credential_categories(conn, id)?;
    let gateway = match gateway::from_conn(conn, id, SYNC_SCHEMA_VERSION) {
        Ok(settings) => settings.map(|stored| stored.settings),
        Err(rusqlite::Error::FromSqlConversionFailure(..)) => return Ok(RowValue::Unreadable),
        Err(error) => return Err(error),
    };
    let plan = credential_plan(conn, id)?;
    let payload = Zeroizing::new(STANDARD.encode(record.payload.expose()));
    encode_value(
        &CredentialValue {
            kind: record.kind,
            payload: &payload,
            expires_at_ms: record.expires_at_ms,
            resource: record.resource.as_deref(),
            label: label.as_deref(),
            categories,
            provider_ids: provider_ids_from_conn(conn, id, SYNC_SCHEMA_VERSION)?,
            gateway,
            plan,
            charge_basis: charge_basis_store::sync_charge_setting(conn, id)?,
            account_id: sync::account_id::of_record(id, &record),
        },
        created_at_ms,
    )
}

pub(super) fn credential_categories(conn: &Connection, id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT category FROM credential_categories WHERE credential_id = ?1 ORDER BY category",
    )?;
    let rows = stmt.query_map([id], |r| r.get(0))?;
    rows.collect()
}

pub(super) fn credential_plan(
    conn: &Connection,
    id: &str,
) -> rusqlite::Result<Option<sync::live::SyncPlan>> {
    conn.query_row(
        "SELECT plan_tier, since_ms FROM credential_plan_tiers WHERE credential_id = ?1",
        [id],
        |row| {
            Ok(sync::live::SyncPlan {
                plan_tier: row.get(0)?,
                since_ms: row.get(1)?,
            })
        },
    )
    .optional()
}

fn secret_value(conn: &Connection, key: &MasterKey, id: &str) -> rusqlite::Result<RowValue> {
    let Some(name) = local_programs::row_name(conn, id)? else {
        return Ok(RowValue::Missing);
    };
    let machine = local_programs::split_address(id).map(|(_, machine)| machine);
    let row = conn.query_row(
        "SELECT kind, incarnation, state, envelope, created_at_ms, host, path_prefix, location, origin, scope_json
         FROM agent_secrets WHERE name = ?1",
        [name],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
            r.get::<_, Vec<u8>>(3)?, r.get::<_, i64>(4)?, r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?, r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?, r.get::<_, Option<String>>(9)?)),
    ).optional()?;
    let Some((
        kind,
        incarnation,
        state,
        blob,
        created_at_ms,
        host,
        prefix,
        location,
        origin,
        scope_json,
    )) = row
    else {
        return Ok(RowValue::Missing);
    };
    // A secret for a local program syncs only under the address of its own computer. Any
    // other row under the name stands in the way of the item and is left alone.
    let row_machine = if kind == "local_program" {
        match local_programs::row_computers(conn)?.remove(&incarnation) {
            Some(machine) => Some(machine),
            None => return Ok(RowValue::Ineligible),
        }
    } else {
        None
    };
    if row_machine.as_deref() != machine || this_computer_only::secret_marked(conn, name)? {
        return Ok(RowValue::Ineligible);
    }
    if state != "active" {
        return Ok(RowValue::Unreadable);
    }
    let Ok(scope) = SecretScope::from_columns(
        &kind,
        host.as_deref(),
        prefix.as_deref(),
        location.as_deref(),
        origin.as_deref(),
        scope_json.as_deref(),
    ) else {
        return Ok(RowValue::Unreadable);
    };
    let Ok(material) = agent_secret::open(key, &incarnation, name, &scope, &blob) else {
        return Ok(RowValue::Unreadable);
    };
    if agent_secret::validate_material_for_scope(&scope, &material).is_err() {
        return Ok(RowValue::Unreadable);
    }
    let material = agent_secret::deposit_plaintext(&material);
    let material = Zeroizing::new(STANDARD.encode(material.expose()));
    encode_value(
        &SecretValue {
            kind: scope.kind(),
            scope: scope.use_fields(),
            material: &material,
            members: sync::secret_members::SecretMembers::from_row(conn, &incarnation, &scope)?,
        },
        created_at_ms,
    )
}

pub(super) fn row_value(
    conn: &Connection,
    key: &MasterKey,
    name: SyncName<'_>,
) -> rusqlite::Result<RowValue> {
    match name {
        SyncName::Credential(id) => credential_value(conn, key, id),
        SyncName::Secret(name) => secret_value(conn, key, name),
    }
}

impl EncryptedStore {
    pub(super) fn start_sync_store(&self) -> Result<(), StoreOpError> {
        if self.store.with_conn(sync::sync_schema_present)? {
            self.fenced_write(|tx| {
                seed_tx(tx, &self.key)?;
                sync::begin_sync_recovery_tx(tx)?;
                sync::settle_after_start_tx(self, tx)
            })?;
        }
        Ok(())
    }

    pub(super) fn sync_local_before_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
    ) -> rusqlite::Result<LocalSyncWrite> {
        let name = SyncItemName::of(tx, name)?;
        let before = if sync_seeded_tx(tx)? {
            Some(row_value(tx, &self.key, name.as_name())?)
        } else {
            None
        };
        let marked = before.is_some() && name_marked(tx, name.as_name())?;
        Ok(LocalSyncWrite {
            name,
            before,
            marked,
        })
    }

    /// Create-only callers already know there was no row. Call after writing all of
    /// its projected fields, including categories, provider ids and gateway settings.
    pub(super) fn sync_local_create_tx(
        &self,
        tx: &Transaction<'_>,
        name: SyncName<'_>,
    ) -> rusqlite::Result<()> {
        self.sync_local_finish_tx(
            tx,
            LocalSyncWrite {
                name: SyncItemName::of(tx, name)?,
                before: sync_seeded_tx(tx)?.then_some(RowValue::Missing),
                marked: false,
            },
        )
    }

    pub(super) fn sync_local_finish_tx(
        &self,
        tx: &Transaction<'_>,
        write: LocalSyncWrite,
    ) -> rusqlite::Result<()> {
        self.finish_local_sync_write(tx, write, false)
    }

    /// An explicit replacement still creates an item version if its value is byte-for-byte equal.
    pub(super) fn sync_local_edit_finish_tx(
        &self,
        tx: &Transaction<'_>,
        write: LocalSyncWrite,
        incarnation: &str,
    ) -> rusqlite::Result<()> {
        let sync_name = write.name.as_name().parts().1.to_owned();
        let publishes = write.before.is_some() && !write.marked;
        self.finish_local_sync_write(tx, write, true)?;
        if !publishes {
            return Ok(());
        }
        tx.execute(
            "UPDATE agent_secrets SET (held_item, held_version) = (
                SELECT i.item_id, i.version FROM sync_owned_items i
                JOIN sync_name_backing b USING (domain, name, item_id)
                WHERE i.domain='secret' AND i.name=?1
             ) WHERE incarnation=?2 AND this_computer_only=0",
            params![sync_name, incarnation],
        )?;
        Ok(())
    }

    fn finish_local_sync_write(
        &self,
        tx: &Transaction<'_>,
        write: LocalSyncWrite,
        force: bool,
    ) -> rusqlite::Result<()> {
        let Some(before) = write.before else {
            return Ok(());
        };
        let name = write.name.as_name();
        let after = row_value(tx, &self.key, name)?;
        if let SyncName::Credential(id) = name {
            if !matches!(after, RowValue::Missing) {
                sync::forget_switched_off_tx(tx, id)?;
            }
        }
        if write.marked && !name_marked(tx, name)? {
            // The other computers' items of this name were ignored while the mark
            // stood, and nothing of them was kept here.
            sync::request_reread_tx(tx)?;
        }
        if matches!(before, RowValue::Ineligible) && matches!(after, RowValue::Missing) {
            self.sync_uncover_collision_tx(tx, name)?;
            return self.uncover_other_kind_tx(tx, &write.name);
        }
        let next = match (&before, &after) {
            (RowValue::Eligible { bytes: old, .. }, RowValue::Eligible { bytes: new, .. })
                if !force && old == new =>
            {
                return Ok(())
            }
            (_, RowValue::Eligible { bytes, .. }) => Some(bytes.as_slice()),
            (
                RowValue::Eligible { .. } | RowValue::Unreadable,
                RowValue::Missing | RowValue::Ineligible,
            ) => None,
            _ => return Ok(()),
        };
        if self.sync_update_needed(tx, name)? {
            // Whatever way the write came, it must not replace what this build can't read.
            return Err(rusqlite_err(SYNC_UPDATE_NEEDED));
        }
        local_change_tx(tx, &self.key, name, &before, next)?;
        if next.is_some() && !force {
            sync::secret_members::record_owned_backing(tx, name)?;
        }
        if matches!(after, RowValue::Missing) {
            self.uncover_other_kind_tx(tx, &write.name)?;
        }
        Ok(())
    }

    /// A row holds its name in `agent_secrets` for both synced ids of that name: the plain
    /// one and the address of this computer. Once the row is gone, the other one can come.
    fn uncover_other_kind_tx(
        &self,
        tx: &Transaction<'_>,
        name: &SyncItemName,
    ) -> rusqlite::Result<()> {
        let SyncName::Secret(id) = name.as_name() else {
            return Ok(());
        };
        if let Some((plain, _)) = local_programs::split_address(id) {
            return self.sync_uncover_collision_tx(tx, SyncName::Secret(plain));
        }
        match local_programs::own_computer(tx)? {
            Some(machine) => {
                let address = local_programs::address(id, &machine);
                self.sync_uncover_collision_tx(tx, SyncName::Secret(&address))
            }
            None => Ok(()),
        }
    }
}

fn name_marked(conn: &Connection, name: SyncName<'_>) -> rusqlite::Result<bool> {
    match name {
        SyncName::Credential(id) => this_computer_only::marked(conn, id),
        SyncName::Secret(id) => match local_programs::row_name(conn, id)? {
            Some(name) => this_computer_only::secret_marked(conn, name),
            None => Ok(false),
        },
    }
}

fn sync_seeded_tx(tx: &Transaction<'_>) -> rusqlite::Result<bool> {
    if !sync::sync_schema_present(tx)? {
        return Ok(false);
    }
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_state WHERE singleton = 1 AND seeded = 1)",
        [],
        |row| row.get(0),
    )
}

fn seed_tx(tx: &Transaction<'_>, key: &MasterKey) -> rusqlite::Result<()> {
    let inserted = tx.execute(
        "INSERT INTO sync_state (singleton, seeded) VALUES (1, 1) ON CONFLICT DO NOTHING",
        [],
    )?;
    if inserted == 0 {
        return Ok(());
    }
    for (select, credentials) in [
        ("SELECT credential_id FROM credentials", true),
        ("SELECT name FROM agent_secrets", false),
    ] {
        let mut stmt = tx.prepare(select)?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for id in rows {
            let id = id?;
            let name = SyncItemName::of(
                tx,
                if credentials {
                    SyncName::Credential(&id)
                } else {
                    SyncName::Secret(&id)
                },
            )?;
            let name = name.as_name();
            if let RowValue::Eligible {
                bytes,
                created_at_ms,
            } = row_value(tx, key, name)?
            {
                let item = sync::insert_owned_item_tx(tx, key, name, created_at_ms, None, &bytes)?;
                sync::associate_backing_tx(tx, name, &item)?;
                sync::secret_members::record_owned_backing(tx, name)?;
            }
        }
    }
    Ok(())
}

/// Whether an owned item can take a new value under its own id. An item from before the
/// current recovery check can't, because the peers may know versions this vault lost.
pub(super) fn can_raise(
    version: u64,
    recovery_id: Option<&String>,
    born_in_recovery: Option<&String>,
) -> bool {
    version < MAX_ITEM_VERSION && (recovery_id.is_none() || recovery_id == born_in_recovery)
}

pub(super) fn raise_owned_item_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: SyncName<'_>,
    item_id: &str,
    version: u64,
    value: &[u8],
) -> rusqlite::Result<()> {
    let version = version + 1;
    let blob = sync::seal_owned_value(key, name, item_id, version, value)?;
    tx.execute(
        "UPDATE sync_owned_items SET version = ?2, envelope = ?3, corrupt = 0,
         from_owner = NULL, from_item_id = NULL, from_version = NULL WHERE item_id = ?1",
        params![item_id, sql_i64(version)?, blob],
    )?;
    Ok(())
}

pub(super) fn local_change_tx(
    tx: &Transaction<'_>,
    key: &MasterKey,
    name: SyncName<'_>,
    before: &RowValue,
    next: Option<&[u8]>,
) -> rusqlite::Result<()> {
    let (domain, id) = name.parts();
    let recovery_id = sync::recovery_id_tx(tx)?;
    let backing: Option<String> = tx
        .query_row(
            "SELECT item_id FROM sync_name_backing WHERE domain = ?1 AND name = ?2",
            params![domain, id],
            |r| r.get(0),
        )
        .optional()?;
    let credential_lineage = match (name, before, next) {
        (SyncName::Credential(id), RowValue::Eligible { bytes, .. }, Some(next)) => {
            let old = serde_json::from_slice(bytes)
                .map_err(|_| rusqlite_err("invalid preceding synced credential"))?;
            let value = serde_json::from_slice(next)
                .map_err(|_| rusqlite_err("invalid next synced credential"))?;
            if !sync::live::kind_changed(&old, &value) {
                sync::credential_backing(tx, id)?
                    .map(|(_, lineage)| {
                        let bytes = sync::with_credential_lineage(value, Some(&lineage))?;
                        Ok::<_, rusqlite::Error>((lineage, bytes))
                    })
                    .transpose()?
            } else {
                None
            }
        }
        _ => None,
    };
    let next = credential_lineage
        .as_ref()
        .map(|(_, bytes)| bytes.as_slice())
        .or(next);
    let owned = {
        let mut stmt = tx.prepare("SELECT item_id, version, recovery_id FROM sync_owned_items WHERE domain = ?1 AND name = ?2")?;
        let rows = stmt.query_map(params![domain, id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                get_sql_uint::<u64>(r, 1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut raised = None;
    for (item_id, version, born_in_recovery) in owned {
        if let Some(value) = next.filter(|_| {
            backing.as_ref() == Some(&item_id)
                && can_raise(version, recovery_id.as_ref(), born_in_recovery.as_ref())
        }) {
            raise_owned_item_tx(tx, key, name, &item_id, version, value)?;
            raised = Some(item_id);
        } else {
            sync::retire_owned_item_tx(tx, &item_id)?;
        }
    }

    // Removing an ineligible collision must uncover the peer's item, not delete it.
    // An unreadable row can still have a known backing item from before it broke.
    if matches!(before, RowValue::Eligible { .. }) || backing.is_some() {
        note_live_peers_tx(tx, name)?;
    }
    if let Some(value) = next {
        let item_id = match raised {
            Some(id) => id,
            None => {
                sync::insert_owned_item_tx(tx, key, name, now_ms(), recovery_id.as_deref(), value)?
            }
        };
        sync::associate_backing_tx(tx, name, &item_id)?;
        if let SyncName::Credential(id) = name {
            sync::remember_credential_lineage(
                tx,
                id,
                credential_lineage
                    .as_ref()
                    .map(|(lineage, _)| lineage.as_str()),
            )?;
        }
    } else {
        tx.execute(
            "DELETE FROM sync_name_backing WHERE domain = ?1 AND name = ?2",
            params![domain, id],
        )?;
    }
    // A user edit or delete supersedes a row held while waiting for hand-over.
    tx.execute(
        "DELETE FROM sync_held_rows WHERE domain = ?1 AND name = ?2",
        params![domain, id],
    )?;
    Ok(())
}

pub(super) fn note_live_peers_tx(tx: &Transaction<'_>, name: SyncName<'_>) -> rusqlite::Result<()> {
    let (domain, id) = name.parts();
    tx.execute(
        "INSERT INTO sync_replace_notes (item_id, version, owner)
         SELECT item_id, version, owner FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2
         ON CONFLICT(item_id, version) DO NOTHING",
        params![domain, id],
    )?;
    tx.execute(
        "INSERT INTO sync_deletion_memory (item_id, version, cause, seen_at_ms)
         SELECT item_id, version, 'note', ?3 FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2
         ON CONFLICT(item_id, version, cause) DO NOTHING",
        params![domain, id, now_ms()],
    )?;
    tx.execute(
        "DELETE FROM sync_live_peer_refs WHERE domain = ?1 AND name = ?2",
        params![domain, id],
    )?;
    Ok(())
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::admin_approval::ApprovalGuard;
    use crate::store::taxonomy_tests::{api_record, rig, sqlite};
    use cortexkit_store::{open_sqlite, Isolation, StorageBackend, StorageDescriptor};

    const ID: &str = "apikey:openai";
    const PEER: &str = "11111111111111111111111111111111";
    const PEER_ITEM: &str = "aabbccddeeff00112233445566778899";

    pub(in crate::store) fn item_meta(
        store: &EncryptedStore,
        name: SyncName<'_>,
    ) -> Option<(String, i64)> {
        store.with_raw_conn(|conn| {
            let (domain, name) = name.parts();
            conn.query_row(
                "SELECT i.item_id, i.version FROM sync_owned_items i JOIN sync_name_backing b USING (domain, name, item_id)
                 WHERE b.domain = ?1 AND b.name = ?2",
                params![domain, name], |row| Ok((row.get(0)?, row.get(1)?)),
            ).optional()
        }).unwrap()
    }

    pub(in crate::store) fn item_value(
        store: &EncryptedStore,
        name: SyncName<'_>,
    ) -> serde_json::Value {
        let (item_id, version) = item_meta(store, name).expect("owned backing item");
        let (domain, name) = name.parts();
        let blob: Vec<u8> = store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT envelope FROM sync_owned_items WHERE item_id = ?1",
                    [&item_id],
                    |r| r.get(0),
                )
            })
            .unwrap();
        let binding = RecordBinding {
            credential_id: &sync::owned_binding_id(&item_id, domain, name),
            record_version: version as u64,
        };
        let value = envelope::open(&store.key, &blob, &binding).expect("open owned sync value");
        serde_json::from_slice(&value).expect("decode owned sync value")
    }

    pub(in crate::store) fn count(store: &EncryptedStore, table: &str) -> i64 {
        store
            .with_raw_conn(|conn| {
                conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            })
            .unwrap()
    }

    pub(in crate::store) fn stop_audit(store: &EncryptedStore, stop: bool) {
        store.fenced_write(|tx| tx.execute_batch(if stop {
            "CREATE TRIGGER stop_sync_test BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'stop sync test'); END;"
        } else {
            "DROP TRIGGER stop_sync_test;"
        })).unwrap();
    }

    fn retired(store: &EncryptedStore, item_id: &str) -> Option<i64> {
        store
            .with_raw_conn(|c| {
                c.query_row(
                    "SELECT version FROM sync_retired_items WHERE item_id = ?1",
                    [item_id],
                    |r| r.get(0),
                )
                .optional()
            })
            .unwrap()
    }

    fn record_with(payload: &[u8]) -> VaultRecord {
        VaultRecord::new_static(CredentialKind::ApiKey, "opencode", payload.to_vec(), None)
    }

    fn operator_put() -> agent_secret::SecretPut {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let material = agent_secret::SecretMaterial::ApiKey(crate::secret::Secret::new(
            b"fixture-service-key".to_vec(),
        ));
        agent_secret::SecretPut {
            port: None,
            name: "ops-secret".into(),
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
            material_b64url: URL_SAFE_NO_PAD
                .encode(agent_secret::deposit_plaintext(&material).expose()),
        }
    }

    #[test]
    fn a_legacy_short_key_is_listed_seeded_received_and_removable() {
        use crate::store::{list_agent_secrets_read_only, SyncChangeReview, SyncReadContext};
        use serde_json::json;

        let (root, sqlite) = sqlite("sync-legacy-secret", 31);
        migrate_through_for_test(&sqlite, 73).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([31; 32])).unwrap();
        let name = "legacy-key";
        let incarnation = "00000000000000000000000000000149";
        let location = "authorization_bearer";
        let scope = agent_secret::SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: None,
            location: location.into(),
        };
        let material = agent_secret::SecretMaterial::ApiKey(b"legacy".to_vec().into());
        let sealed = agent_secret::seal(&store.key, incarnation, name, &scope, &material).unwrap();
        store.fenced_write(|tx| tx.execute(
            "INSERT INTO agent_secrets (name,kind,incarnation,state,host,location,record_version,key_id,envelope,created_at_ms)
             VALUES (?1,'agent_api_key',?2,'active','x.test',?3,1,?4,?5,10)",
            params![name, incarnation, location, store.key.key_id().to_hex(), sealed],
        )).unwrap();
        drop(store);

        let path = root.join("store.db");
        let sqlite = reopen_raw(&path);
        EncryptedStore::migrate(&sqlite).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([31; 32])).unwrap();
        let listing = list_agent_secrets_read_only(&path).unwrap().unwrap();
        assert_eq!(listing.secrets[0].name, name);
        assert_eq!(listing.secrets[0].state, "active");
        let (item_id, version) = item_meta(&store, SyncName::Secret(name)).unwrap();
        let writer_box = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let wire = json!({"kind":"list","generation":"1","items":[{"item_id":item_id,
            "owner":writer_box,"name":{"domain":"secret","id":name},"version":version,
            "created_at_ms":10,"value":item_value(&store, SyncName::Secret(name))}],"notes":[],
            "for_you":{"floor":"0","held":[],"deleted":[],"regressed":[],"notes_done":[]}});

        let (peer_root, peer) = rig("sync-legacy-secret-peer", 32);
        peer.apply_verified_sync_list(
            &SyncReadContext {
                writer_box,
                fingerprint: writer_box,
                stream_key: "pair",
                generation: 1,
                own_box: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            },
            &serde_json::to_vec(&wire).unwrap(),
        )
        .unwrap();
        let path = peer_root.join("store.db");
        let listing = list_agent_secrets_read_only(&path).unwrap().unwrap();
        assert_eq!(listing.secrets[0].name, name);
        assert_eq!(listing.secrets[0].state, "active");
        let items = peer.sync_items_for("secret", name).unwrap().unwrap();
        peer.secret_operator_delete_reviewed(
            name,
            "operator:test",
            SyncChangeReview::Person(Some(&items)),
        )
        .unwrap();
        assert!(list_agent_secrets_read_only(&path)
            .unwrap()
            .unwrap()
            .secrets
            .is_empty());
    }

    fn import(store: &EncryptedStore, record: &VaultRecord) -> Result<(), StoreOpError> {
        store.overwrite_unconditional_audited(ID, record, AuditCtx::admin(AuditOp::Import))
    }

    fn peer_ref(tx: &Transaction<'_>, item: &str, version: i64) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO sync_live_peer_refs VALUES ('credential', ?1, ?2, ?3, ?4)",
            params![ID, item, version, PEER],
        )?;
        Ok(())
    }

    fn end_recovery(store: &EncryptedStore) {
        store
            .fenced_write(|tx| {
                let id = sync::recovery_id_tx(tx)?.expect("active recovery");
                assert!(!sync::end_sync_recovery_tx(tx, "not-the-current-check")?);
                assert!(sync::end_sync_recovery_tx(tx, &id)?);
                Ok(())
            })
            .unwrap();
    }

    fn reopen_raw(path: &std::path::Path) -> SqliteStore {
        open_sqlite(&StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_string_lossy().into_owned(),
            },
        })
        .unwrap()
    }

    #[test]
    fn first_start_seeds_only_readable_eligible_rows_and_marker_atomically() {
        let (root, sqlite) = sqlite("sync-seed", 31);
        migrate_through_for_test(&sqlite, 73).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([31; 32])).unwrap();
        for id in [ID, "apikey:quarantined", "apikey:broken"] {
            store.create(id, &api_record()).unwrap();
        }
        let mut ineligible = api_record();
        ineligible.refresh_adapter = Some("adapter".into());
        store.create("apikey:adapter", &ineligible).unwrap();
        let put = operator_put();
        store.secret_put_audited(&put, "operator:test").unwrap();
        store.fenced_write(|tx| {
            tx.execute("UPDATE credentials SET created_at_ms = 43 WHERE credential_id = ?1", [ID])?;
            tx.execute_batch("UPDATE credentials SET state = 'corrupt' WHERE credential_id = 'apikey:quarantined';
                              UPDATE credentials SET envelope = X'00' WHERE credential_id = 'apikey:broken';")?;
            Ok(())
        }).unwrap();
        drop(store);
        let path = root.join("store.db");
        let sqlite = reopen_raw(&path);
        EncryptedStore::migrate(&sqlite).unwrap();
        sqlite
            .with_conn(|conn| {
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM sync_state", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM sync_owned_items", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                conn.execute_batch(
                    "CREATE TRIGGER fail_seed BEFORE INSERT ON sync_name_backing
                BEGIN SELECT RAISE(ABORT, 'seed rollback'); END;",
                )
            })
            .unwrap();
        assert!(EncryptedStore::open(sqlite, MasterKey::from_bytes([31; 32])).is_err());
        let sqlite = reopen_raw(&path);
        sqlite
            .with_conn(|conn| {
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM sync_state", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                assert_eq!(
                    conn.query_row("SELECT count(*) FROM sync_owned_items", [], |r| r
                        .get::<_, i64>(0))?,
                    0
                );
                conn.execute_batch("DROP TRIGGER fail_seed")
            })
            .unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([31; 32])).unwrap();
        let own = item_meta(&store, SyncName::Credential(ID)).unwrap();
        assert_eq!(own.1, 1);
        assert!(crate::federation::is_lower_hex_16_bytes(&own.0));
        let secret = item_meta(&store, SyncName::Secret(&put.name)).unwrap();
        assert_eq!(secret.1, 1);
        assert_eq!(count(&store, "sync_owned_items"), 2);
        assert_eq!(count(&store, "sync_state"), 1);
        assert_eq!(
            store
                .with_raw_conn(|c| c.query_row(
                    "SELECT created_at_ms FROM sync_owned_items WHERE item_id = ?1",
                    [&own.0],
                    |r| r.get::<_, i64>(0)
                ))
                .unwrap(),
            43
        );
        drop(store);
        let store =
            EncryptedStore::open(reopen_raw(&path), MasterKey::from_bytes([31; 32])).unwrap();
        assert_eq!(item_meta(&store, SyncName::Credential(ID)), Some(own));
        assert_eq!(item_meta(&store, SyncName::Secret(&put.name)), Some(secret));
        assert_eq!(count(&store, "sync_owned_items"), 2);
    }

    #[test]
    fn importer_creates_then_replaces_peer_at_exact_version_and_retry_commits_once() {
        let (_root, store) = rig("sync-import", 32);
        let name = SyncName::Credential(ID);
        let old = record_with(b"import-before");
        let next = record_with(b"import-after");
        store
            .create_audited(ID, &old, AuditCtx::admin(AuditOp::Import))
            .unwrap();
        let (first, version) = item_meta(&store, name).unwrap();
        assert_eq!(version, 1);
        store
            .fenced_write(|tx| {
                sync::retire_owned_item_tx(tx, &first)?;
                peer_ref(tx, PEER_ITEM, 4)?;
                sync::associate_backing_tx(tx, name, PEER_ITEM)
            })
            .unwrap();

        import(&store, &old).unwrap();
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        stop_audit(&store, true);
        assert!(import(&store, &next).is_err());
        assert!(store.get(ID).unwrap().payload.expose() == old.payload.expose());
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_deletion_memory"), 0);
        assert_eq!(count(&store, "sync_live_peer_refs"), 1);
        stop_audit(&store, false);

        import(&store, &next).unwrap();
        let item = item_meta(&store, name).unwrap();
        assert_eq!(item.1, 1);
        assert_ne!(item.0, PEER_ITEM);
        assert!(store.get(ID).unwrap().payload.expose() == next.payload.expose());
        let note = store
            .with_raw_conn(|c| {
                c.query_row(
                    "SELECT item_id, version, owner, handover FROM sync_replace_notes",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, bool>(3)?,
                        ))
                    },
                )
            })
            .unwrap();
        assert_eq!(note, (PEER_ITEM.into(), 4, PEER.into(), false));
        assert_eq!(count(&store, "sync_live_peer_refs"), 0);
        import(&store, &next).unwrap();
        assert_eq!(item_meta(&store, name), Some(item));
        assert_eq!(count(&store, "sync_replace_notes"), 1);
    }

    #[test]
    fn recovery_edit_retires_a_preexisting_id_and_raises_an_id_born_in_the_current_check() {
        let (root, store) = rig("sync-recovery-edit", 33);
        let name = SyncName::Credential(ID);
        end_recovery(&store);
        store.create(ID, &api_record()).unwrap();
        let was = item_meta(&store, name).unwrap();
        drop(store);
        let path = root.join("store.db");
        let store =
            EncryptedStore::open(reopen_raw(&path), MasterKey::from_bytes([33; 32])).unwrap();
        import(&store, &record_with(b"first-edit")).unwrap();
        let during = item_meta(&store, name).unwrap();
        assert_eq!(retired(&store, &was.0), Some(1));
        assert_ne!(during.0, was.0);
        assert_eq!(during.1, 1);
        import(&store, &record_with(b"second-edit")).unwrap();
        assert_eq!(item_meta(&store, name), Some((during.0.clone(), 2)));
        assert_eq!(count(&store, "sync_retired_items"), 1);
        let earlier = store.fenced_write(sync::recovery_id_tx).unwrap().unwrap();
        drop(store);
        let store =
            EncryptedStore::open(reopen_raw(&path), MasterKey::from_bytes([33; 32])).unwrap();
        assert_eq!(item_meta(&store, name), Some((during.0.clone(), 2)));
        store
            .fenced_write(|tx| {
                assert_ne!(sync::recovery_id_tx(tx)?.as_deref(), Some(earlier.as_str()));
                assert!(!sync::end_sync_recovery_tx(tx, &earlier)?);
                Ok(())
            })
            .unwrap();
        import(&store, &record_with(b"third-edit")).unwrap();
        let restarted = item_meta(&store, name).unwrap();
        assert_ne!(restarted.0, during.0);
        assert_eq!(restarted.1, 1);
        assert_eq!(retired(&store, &during.0), Some(2));
    }

    #[test]
    fn editing_duplicates_raises_backing_item_then_retires_it_at_maximum() {
        let (_root, store) = rig("sync-duplicates", 34);
        let name = SyncName::Credential(ID);
        end_recovery(&store);
        store.create(ID, &api_record()).unwrap();
        let backing = item_meta(&store, name).unwrap().0;
        let limit = 9_007_199_254_740_991_i64;
        assert!(store
            .fenced_write(|tx| tx.execute(
                "UPDATE sync_owned_items SET version = ?2 WHERE item_id = ?1",
                params![backing, limit + 1]
            ))
            .is_err());
        let other_owned = store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE sync_owned_items SET version = ?2 WHERE item_id = ?1",
                    params![backing, limit - 1],
                )?;
                peer_ref(tx, PEER_ITEM, 2)?;
                sync::insert_owned_item_tx(tx, &store.key, name, 5, None, b"other-owned")
            })
            .unwrap();
        import(&store, &record_with(b"max-version")).unwrap();
        assert_eq!(item_meta(&store, name), Some((backing.clone(), limit)));
        assert_eq!(count(&store, "sync_owned_items"), 1);
        assert_eq!(retired(&store, &other_owned), Some(1));
        assert_eq!(count(&store, "sync_replace_notes"), 1);

        import(&store, &record_with(b"new-at-max")).unwrap();
        let (fresh, version) = item_meta(&store, name).unwrap();
        assert_ne!(fresh, backing);
        assert_eq!(version, 1);
        assert_eq!(retired(&store, &backing), Some(limit));
        store
            .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(retired(&store, &fresh), Some(1));
    }

    #[test]
    fn kind_refusal_and_eligibility_changes_do_not_reuse_an_item() {
        let (_root, store) = rig("sync-eligibility", 35);
        let name = SyncName::Credential(ID);
        store.create(ID, &api_record()).unwrap();
        let first = item_meta(&store, name).unwrap();
        let different_kind =
            VaultRecord::new_static(CredentialKind::Opaque, "operator", b"opaque".to_vec(), None);
        assert!(import(&store, &different_kind).is_err());
        assert_eq!(item_meta(&store, name), Some(first.clone()));
        let mut with_adapter = api_record();
        with_adapter.refresh_adapter = Some("adapter".into());
        import(&store, &with_adapter).unwrap();
        assert!(store.get(ID).unwrap().refresh_adapter.is_some());
        assert_eq!(item_meta(&store, name), None);
        assert_eq!(retired(&store, &first.0), Some(1));
        import(&store, &api_record()).unwrap();
        let second = item_meta(&store, name).unwrap();
        assert_ne!(second.0, first.0);
        assert_eq!(second.1, 1);
        store
            .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        store.create(ID, &different_kind).unwrap();
        let third = item_meta(&store, name).unwrap();
        assert_ne!(third.0, second.0);
        assert_eq!(third.1, 1);
        assert_eq!(retired(&store, &second.0), Some(1));
    }

    #[test]
    fn deleting_peer_backing_notes_only_its_held_version_but_not_an_ineligible_collision() {
        let (_root, store) = rig("sync-peer-delete", 35);
        let name = SyncName::Credential(ID);
        let mut ineligible = api_record();
        ineligible.refresh_adapter = Some("adapter".into());
        store.create(ID, &ineligible).unwrap();
        store.fenced_write(|tx| peer_ref(tx, PEER_ITEM, 6)).unwrap();
        store
            .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        assert_eq!(count(&store, "sync_replace_notes"), 0);
        assert_eq!(count(&store, "sync_live_peer_refs"), 1);

        store.create(ID, &api_record()).unwrap();
        let local = item_meta(&store, name).unwrap();
        store
            .fenced_write(|tx| sync::associate_backing_tx(tx, name, PEER_ITEM))
            .unwrap();
        store
            .remove_audited(ID, AuditCtx::admin(AuditOp::Remove))
            .unwrap();
        assert_eq!(count(&store, "sync_live_peer_refs"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert_eq!(retired(&store, &local.0), Some(1));
        assert_eq!(retired(&store, PEER_ITEM), None);
        let note = store
            .with_raw_conn(|c| {
                c.query_row("SELECT item_id, version FROM sync_replace_notes", [], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
            })
            .unwrap();
        assert_eq!(note, (PEER_ITEM.to_owned(), 6));
    }

    #[test]
    fn local_metadata_changes_sync_but_repeated_and_probe_writes_do_not() {
        let (_root, store) = rig("sync-metadata", 36);
        let name = SyncName::Credential(ID);
        end_recovery(&store);
        store.create(ID, &api_record()).unwrap();
        let (item, _) = item_meta(&store, name).unwrap();
        let categories = ["monitoring".to_owned()];
        let provider_ids = ["openai".to_owned()];
        for _ in 0..2 {
            store
                .set_categories_audited(
                    ID,
                    SetCategoryMode::Set,
                    &categories,
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
            store
                .set_providers_audited(
                    ID,
                    SetProvidersMode::Set,
                    &provider_ids,
                    AuditCtx::admin(AuditOp::SetProviders),
                )
                .unwrap();
        }
        assert_eq!(item_meta(&store, name), Some((item.clone(), 3)));
        let value = item_value(&store, name);
        assert!(value["categories"] == serde_json::json!(["monitoring"]));
        assert!(value["provider_ids"] == serde_json::json!(["openai"]));

        // Exercise the probe's commit path with an eligible row. The public probe reader
        // only creates this snapshot for Claude OAuth, which is not an eligible kind.
        let record = store.get(ID).unwrap();
        let before = record.record_version;
        let probe = ClaudeProfileProbe {
            credential_id: ID.to_owned(),
            incarnation: store.credential_incarnation(ID).unwrap(),
            record,
        };
        let plan = crate::plan_detection::DetectedPlan::observed(Some("pro".into()), Some("pro"));
        assert!(store.commit_long_lived_plan(probe, plan).unwrap());
        assert_eq!(store.get(ID).unwrap().record_version, before + 1);
        assert_eq!(item_meta(&store, name), Some((item, 3)));
        assert!(item_value(&store, name) == value);
        assert_eq!(
            store
                .reclassify_audited(true, AuditCtx::admin(AuditOp::SetCategory))
                .unwrap(),
            1
        );
        let version = item_meta(&store, name).unwrap().1;
        assert_eq!(version, 4);
        assert!(
            item_value(&store, name)["categories"]
                == serde_json::json!(store.categories(ID).unwrap())
        );
        assert_eq!(
            store
                .reclassify_audited(true, AuditCtx::admin(AuditOp::SetCategory))
                .unwrap(),
            0
        );
        assert_eq!(item_meta(&store, name).unwrap().1, version);
    }

    #[test]
    fn refresh_updates_eligible_material_only_when_the_version_guard_matches() {
        let (_root, store) = rig("sync-refresh", 36);
        let name = SyncName::Credential(ID);
        store.create(ID, &api_record()).unwrap();
        let (item_id, _) = item_meta(&store, name).unwrap();
        let incarnation = store.credential_incarnation(ID).unwrap();
        let next = record_with(b"refreshed");
        assert_eq!(
            store
                .commit_refresh(ID, 1, &incarnation, &next, None)
                .unwrap(),
            2
        );
        assert_eq!(item_meta(&store, name), Some((item_id.clone(), 2)));
        assert!(store
            .commit_refresh(ID, 1, &incarnation, &record_with(b"stale"), None)
            .is_err());
        assert_eq!(item_meta(&store, name), Some((item_id, 2)));
        assert!(store.get(ID).unwrap().payload.expose() == next.payload.expose());

        let id = "oauth:stub";
        let oauth = VaultRecord::new_oauth(
            "operator",
            "stub",
            crate::oauth::OAuthCredential {
                access_token: "access".to_owned().into(),
                refresh_token: "refresh".to_owned().into(),
                expires_at_ms: None,
                token_url: String::new(),
                client_id: None,
                client_secret: None,
                mcp_token_auth: None,
                service_resource: None,
                scopes: Vec::new(),
            },
            vec![],
        );
        store.create(id, &oauth).unwrap();
        let incarnation = store.credential_incarnation(id).unwrap();
        assert_eq!(
            store
                .commit_refresh(id, 1, &incarnation, &oauth, None)
                .unwrap(),
            2
        );
        assert!(item_meta(&store, SyncName::Credential(id)).is_none());
        assert_eq!(count(&store, "sync_owned_items"), 1);
    }

    #[test]
    fn token_key_local_create_rolls_back_with_audit() {
        let (_root, store) = rig("sync-local-token-key", 38);
        let id = "tokenkey:appstoreconnect:release";
        let write = || {
            store.store_token_key_audited(
                id,
                b"fixture".to_vec(),
                &[],
                &[],
                TokenKeyWriteMode::CreateLocal { media: None },
                "operator:test",
                ApprovalGuard::EXEMPT,
            )
        };
        let before = store.audit_tip().unwrap();
        stop_audit(&store, true);
        assert!(write().is_err());
        stop_audit(&store, false);
        assert_eq!(store.audit_tip().unwrap(), before);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        write().unwrap();
        assert_eq!(count(&store, "sync_owned_items"), 0);
        store.start_sync_store().unwrap();
        assert_eq!(count(&store, "sync_owned_items"), 0);
        assert!(store.check_this_computer_only_target(id, None).unwrap());
    }

    #[test]
    fn token_key_replace_commits_final_metadata_and_rolls_back_with_audit() {
        let (_root, store) = rig("sync-token-key", 37);
        let id = "tokenkey:appstoreconnect";
        let name = SyncName::Credential(id);
        let write = |bytes: &[u8], provider: &str, mode| {
            store.store_token_key_audited(
                id,
                bytes.to_vec(),
                &[provider.to_owned()],
                &[],
                mode,
                "operator:test",
                ApprovalGuard::EXEMPT,
            )
        };
        write(
            b"first",
            "openai",
            TokenKeyWriteMode::Create { media: None },
        )
        .unwrap();
        let item = item_meta(&store, name).unwrap();
        let incarnation = store.credential_incarnation(id).unwrap();
        assert_eq!(item.1, 1);
        stop_audit(&store, true);
        assert!(write(b"changed", "anthropic", TokenKeyWriteMode::Replace).is_err());
        stop_audit(&store, false);
        assert_eq!(item_meta(&store, name), Some(item.clone()));
        assert_eq!(store.credential_incarnation(id).unwrap(), incarnation);
        assert_eq!(store.provider_ids(id).unwrap(), ["openai"]);
        write(b"changed", "anthropic", TokenKeyWriteMode::Replace).unwrap();
        assert_eq!(item_meta(&store, name), Some((item.0, 2)));
        assert_ne!(store.credential_incarnation(id).unwrap(), incarnation);
        assert!(item_value(&store, name)["provider_ids"] == serde_json::json!(["anthropic"]));
    }

    #[test]
    fn reserved_ids_are_ineligible_and_both_write_guards_keep_their_refusals() {
        let (_root, store) = rig("sync-reserved", 38);
        let candidate =
            VaultRecord::new_static(CredentialKind::Opaque, "sync", b"fixture".to_vec(), None);
        let companion = "opaque:github-app-webhook:demo";
        for id in [
            companion,
            sync_key::SYNC_KEY_RECORD_ID,
            crate::agent_secret::DEPOSIT_KEY_ID,
            crate::federation::VAULT_TRANSFER_ID,
            GH_MANIFEST_ROOT_KEY_ID,
        ] {
            assert!(!credential_syncs(id, &candidate, false));
        }
        assert!(credential_syncs("opaque:ordinary", &candidate, false));
        assert!(matches!(
            store.check_vault_transfer_key_writable(sync_key::SYNC_KEY_RECORD_ID),
            Err(StoreOpError::NotFound)
        ));
        let transfer = crate::federation::VAULT_TRANSFER_ID;
        assert!(store.check_vault_transfer_key_writable(transfer).is_ok());
        store
            .create(
                transfer,
                &VaultRecord::new_static(CredentialKind::KemKey, "operator", vec![1], None),
            )
            .unwrap();
        store.ensure_secret_deposit_key().unwrap();
        assert!(matches!(
            store.check_vault_transfer_key_writable(transfer),
            Err(StoreOpError::TransferKeyProtected)
        ));
        assert!(matches!(
            store.check_vault_transfer_key_writable(crate::agent_secret::DEPOSIT_KEY_ID),
            Err(StoreOpError::NotFound)
        ));
        for id in [
            transfer,
            crate::agent_secret::DEPOSIT_KEY_ID,
            sync_key::SYNC_KEY_RECORD_ID,
        ] {
            assert!(matches!(
                store.fenced_write_unless_transfer_key_protected(id, |_| Ok(())),
                Err(StoreOpError::TransferKeyProtected)
            ));
        }
        store
            .force_vault_transfer_key_state_for_test(RecordState::Corrupt)
            .unwrap();
        assert!(store.check_vault_transfer_key_writable(transfer).is_ok());
        assert!(store
            .fenced_write_unless_transfer_key_protected(transfer, |_| Ok(()))
            .is_ok());

        store
            .fenced_write(|tx| {
                assert!(store
                    .insert_prepared_record_in_tx(tx, companion, &candidate, 3, Some(&[]))?
                    .is_ok());
                tx.execute("DELETE FROM sync_state", [])?;
                seed_tx(tx, &store.key)
            })
            .unwrap();
        assert_eq!(count(&store, "sync_owned_items"), 0);
    }

    /// This vault doesn't know its computer yet, so the secret for a local program has no
    /// name to sync under, and never one that could reach the retired item.
    #[test]
    fn operator_delete_then_put_as_local_program_retires_but_does_not_republish() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let (_root, store) = rig("sync-local-program", 39);
        let mut put = operator_put();
        let name_text = put.name.clone();
        let name = SyncName::Secret(&name_text);
        stop_audit(&store, true);
        assert!(store.secret_put_audited(&put, "operator:test").is_err());
        assert_eq!(count(&store, "agent_secrets"), 0);
        assert_eq!(count(&store, "sync_owned_items"), 0);
        stop_audit(&store, false);

        store.secret_put_audited(&put, "operator:test").unwrap();
        let (old, version) = item_meta(&store, name).unwrap();
        assert_eq!(version, 1);
        assert!(item_value(&store, name)["scope"]["path_prefix"] == "");
        stop_audit(&store, true);
        assert!(store
            .secret_operator_delete_audited(&put.name, "operator:test")
            .is_err());
        assert_eq!(count(&store, "agent_secrets"), 1);
        assert_eq!(item_meta(&store, name), Some((old.clone(), 1)));
        assert_eq!(retired(&store, &old), None);
        stop_audit(&store, false);
        store
            .secret_operator_delete_audited(&put.name, "operator:test")
            .unwrap();
        assert_eq!(retired(&store, &old), Some(1));

        store
            .set_secret_local_programs_audited(
                true,
                AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
            )
            .unwrap();
        put.kind = "local_program".into();
        put.host = None;
        put.location = None;
        put.program = Some("sudo".into());
        put.r#use = Some("sudo_password".into());
        put.targets = Some(serde_json::json!([{ "user": "root" }]));
        let material = agent_secret::SecretMaterial::LocalProgram(crate::secret::Secret::new(
            "fixture".into(),
        ));
        put.material_b64url =
            URL_SAFE_NO_PAD.encode(agent_secret::deposit_plaintext(&material).expose());
        store.secret_put_audited(&put, "operator:test").unwrap();
        assert_eq!(count(&store, "agent_secrets"), 1);
        assert!(item_meta(&store, name).is_none());
        assert_eq!(count(&store, "sync_owned_items"), 0);
    }
}
