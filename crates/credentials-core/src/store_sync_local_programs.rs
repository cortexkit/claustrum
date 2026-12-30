//! Synced secrets for local programs: which of them this computer may use, and the ones of
//! other computers, which it only lists and deletes. See [`local_programs`] for the names.

use super::{
    apply::{Domain, ItemName},
    live::{self, Candidate, SyncValue},
    *,
};
use crate::agent_secret::{self, SecretScope};
use crate::store::store_agent_secrets::delete_elsewhere::ElsewhereDeleteBinding;
use rusqlite::{Connection, Transaction};

/// A secret for a local program that belongs to another computer. It holds no value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtherComputerSecret {
    pub name: String,
    /// The machine id of the computer it belongs to. That computer may be gone: the entry
    /// stays until somebody deletes it.
    pub machine: String,
    /// The `fed-computer:` id by which this vault knows that computer.
    pub computer: String,
    pub scope: SecretScope,
    pub sync: SyncInventory,
    pub sync_conflict: Option<SyncConflict>,
}

/// The box to read live items as. A vault that hasn't synced yet has none, but one that was
/// restored on another computer already lists what it kept from the first one.
pub(super) fn reading_box(conn: &Connection) -> rusqlite::Result<Option<String>> {
    match own_box(conn)? {
        Some(own_box) => Ok(Some(own_box)),
        None => local_programs::own_computer(conn),
    }
}

/// Every secret for a local program of another computer, by machine id and name.
pub(in crate::store) fn elsewhere_from_snapshot(
    conn: &Connection,
    key: &MasterKey,
) -> rusqlite::Result<Vec<OtherComputerSecret>> {
    let mut found = Vec::new();
    if !sync_schema_present(conn)? {
        return Ok(found);
    }
    let mut backings = live::backings(conn)?;
    backings.retain(|name, _| {
        name.domain == Domain::Secret && local_programs::split_address(&name.id).is_some()
    });
    let Some(own_box) = reading_box(conn)?.filter(|_| !backings.is_empty()) else {
        return Ok(found);
    };
    let retained = apply::load_retained(conn, key)?;
    let mut live = live::read_live(conn, key, &own_box, &retained)?;
    for (address, backing) in backings {
        let Some((name, machine)) = local_programs::split_address(&address.id) else {
            continue;
        };
        if local_programs::row_name(conn, &address.id)?.is_some() {
            continue;
        }
        let update_needed = live.needs_update(&address);
        let Some(candidates) = live.by_name.remove(&address) else {
            continue;
        };
        let served = candidates
            .iter()
            .find(|candidate| candidate.id == backing)
            .or(candidates.first());
        let Some(SyncValue::Secret(scope, ..)) = served.map(|candidate| &candidate.value) else {
            continue;
        };
        let scope = scope.clone();
        let items = live::row_inventory(candidates, &backing, update_needed);
        found.push(OtherComputerSecret {
            name: name.to_owned(),
            machine: machine.to_owned(),
            computer: local_programs::member_id(conn, machine)?,
            scope,
            sync: items.live,
            sync_conflict: items.conflict,
        });
    }
    found.sort_by(|a, b| (&a.machine, &a.name).cmp(&(&b.machine, &b.name)));
    Ok(found)
}

/// The machine id of a computer that has a secret for a local program of this name.
pub(in crate::store) fn elsewhere_named(
    conn: &Connection,
    key: &MasterKey,
    name: &str,
) -> rusqlite::Result<Option<String>> {
    Ok(elsewhere_from_snapshot(conn, key)?
        .into_iter()
        .find(|secret| secret.name == name)
        .map(|secret| secret.machine))
}

/// Where the rows of a vault come from that never recorded their computer: from the
/// computer of its last exchange, unless the vault has already run on this one.
fn earlier_computer(conn: &Connection, machine: &str) -> rusqlite::Result<Option<String>> {
    let mut stmt = conn.prepare("SELECT machine_id FROM fleet_own_key_history ORDER BY rowid")?;
    let known = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if known.iter().any(|earlier| earlier == machine) {
        return Ok(None);
    }
    Ok(own_box(conn)?
        .or_else(|| known.into_iter().next_back())
        .filter(|earlier| crate::federation::is_lower_hex_16_bytes(earlier)))
}

impl EncryptedStore {
    /// Record which computer this vault runs on. Call it at every start, before anything is
    /// served; `None` means that the supervisor named no machine id.
    ///
    /// The secrets for local programs that belong to this computer start to sync. Those of
    /// another one, whose vault was restored here or whose identity this computer had
    /// before, stop answering: their rows go, and their items stay for that computer.
    pub fn settle_local_programs(&self, machine: Option<&str>) -> Result<(), StoreOpError> {
        let machine = machine.filter(|id| crate::federation::is_lower_hex_16_bytes(id));
        self.fenced_write_after_commit(
            |tx| self.settle_local_programs_tx(tx, machine),
            |credentials| {
                for id in credentials {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(())
    }

    fn settle_local_programs_tx(
        &self,
        tx: &Transaction<'_>,
        machine: Option<&str>,
    ) -> rusqlite::Result<Vec<String>> {
        let before = local_programs::recorded_computer(tx)?;
        let Some(machine) = machine else {
            // Nobody can say whether this is still the same computer.
            if before.is_some_and(|before| !before.is_empty()) {
                local_programs::record_computer_tx(tx, "")?;
            }
            return Ok(Vec::new());
        };
        let moved = before.as_deref() != Some(machine);
        if moved {
            local_programs::record_computer_tx(tx, machine)?;
        }
        let rows = local_programs::rows(tx)?;
        if rows.iter().any(|row| row.computer.is_none()) {
            let origin = match before.filter(|before| !before.is_empty()) {
                Some(before) => before,
                None => earlier_computer(tx, machine)?.unwrap_or_else(|| machine.to_owned()),
            };
            let mut computers = local_programs::row_computers(tx)?;
            for row in &rows {
                computers
                    .entry(row.incarnation.clone())
                    .or_insert_with(|| origin.clone());
            }
            local_programs::write_row_computers_tx(tx, computers)?;
        }
        for row in local_programs::rows(tx)? {
            let Some(computer) = &row.computer else {
                continue;
            };
            let address = local_programs::address(&row.name, computer);
            let backed = self.publish_local_program_tx(tx, &address)?;
            // A row without an item, such as one marked "this computer only", would be lost.
            // It stays, and the check at every use refuses it.
            if computer != machine && backed {
                store_agent_secrets::delete_synced_secret_rows_tx(
                    self,
                    tx,
                    &row.name,
                    &row.incarnation,
                    now_ms(),
                )?;
                self.sync_row_audit(tx, SyncName::Secret(&address), machine, AuditOp::SyncApply)?;
            }
        }
        // Another computer may have kept a secret for this one, from before it was removed or
        // got another identity for a time.
        if !moved {
            return Ok(Vec::new());
        }
        let own_box = own_box(tx)?.unwrap_or_else(|| machine.to_owned());
        let retained = apply::load_retained(tx, &self.key)?;
        self.sync_materialize_tx(tx, &retained, &own_box, None, now_ms())
    }

    /// Give a row that syncs its first item. Returns whether an item holds its value.
    fn publish_local_program_tx(
        &self,
        tx: &Transaction<'_>,
        address: &str,
    ) -> rusqlite::Result<bool> {
        let name = SyncName::Secret(address);
        let sync_local::RowValue::Eligible {
            bytes,
            created_at_ms,
        } = sync_local::row_value(tx, &self.key, name)?
        else {
            return Ok(false);
        };
        let (domain, id) = name.parts();
        let backed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_name_backing WHERE domain = ?1 AND name = ?2)",
            [domain, id],
            |r| r.get(0),
        )?;
        if backed {
            return Ok(true);
        }
        if self.sync_update_needed(tx, name)? {
            return Ok(false);
        }
        let recovery_id = recovery_id_tx(tx)?;
        let item = insert_owned_item_tx(
            tx,
            &self.key,
            name,
            created_at_ms,
            recovery_id.as_deref(),
            &bytes,
        )?;
        associate_backing_tx(tx, name, &item)?;
        Ok(true)
    }

    /// Delete a secret for a local program that belongs to another computer, everywhere and
    /// also there. `computer` and `items` are what the listing showed. Different values
    /// don't stand in the way: the change keeps none of them.
    pub(crate) fn delete_other_computers_secret(
        &self,
        name: &str,
        computer: &str,
        items: Option<&[SyncResolveCandidate]>,
        actor: &str,
    ) -> Result<serde_json::Value, StoreOpError> {
        self.fenced_write_or_refuse(|tx| {
            let mut listed = Vec::new();
            for secret in elsewhere_from_snapshot(tx, &self.key)? {
                if secret.name == name
                    && local_programs::names_computer(tx, computer, &secret.machine)?
                {
                    listed.push(secret);
                }
            }
            if listed.is_empty() {
                return Ok(Err(StoreOpError::NotFound));
            }
            let Some(items) = items else {
                return Ok(Err(StoreOpError::SyncChangeOutdated));
            };
            let Some(secret) = listed
                .iter()
                .find(|secret| secret.sync.reviewed_items() == items)
            else {
                return Ok(Err(StoreOpError::SyncChangeStale));
            };
            if secret.sync.update_needed {
                return Ok(Err(StoreOpError::SyncUpdateNeeded));
            }
            let binding = ElsewhereDeleteBinding::new(&secret.name, &secret.machine)
                .ok_or_else(|| rusqlite_err("listed local-program address is invalid"))?;
            self.delete_elsewhere_address_tx(tx, &binding, actor, None)?;
            Ok(Ok(serde_json::json!({"status":"deleted"})))
        })
    }

    /// Delete the reviewed copies at one computer's address, not the local password
    /// of the same name. The caller must check the target and versions in this same
    /// transaction. The CLI has no pending request; a signed deletion consumes
    /// only the request bound to this address. An error rolls back the whole write.
    pub(in crate::store) fn delete_elsewhere_address_tx(
        &self,
        tx: &Transaction<'_>,
        binding: &ElsewhereDeleteBinding,
        actor: &str,
        envelope: Option<(&str, &str)>,
    ) -> rusqlite::Result<()> {
        let address_id = binding.address();
        let (_, machine) = local_programs::split_address(address_id)
            .ok_or_else(|| rusqlite_err("elsewhere delete binding is not an address"))?;
        if local_programs::row_name(tx, address_id)?.is_some() {
            return Err(rusqlite_err("elsewhere delete address has a local row"));
        }
        let address = ItemName {
            domain: Domain::Secret,
            id: address_id.to_owned(),
        };
        let retained = apply::load_retained(tx, &self.key)?;
        let own_box = reading_box(tx)?.unwrap_or_default();
        let live = live::read_live(tx, &self.key, &own_box, &retained)?;
        let candidates: &[Candidate<'_>] = live
            .by_name
            .get(&address)
            .map(Vec::as_slice)
            .unwrap_or_default();
        live::rebuild_live_peer_refs(tx, address.as_name(), live::live_peers(candidates))?;
        // Both callers require a backing row for the reviewed address. That row
        // makes local_change_tx record the peer versions even without a local value.
        sync_local::local_change_tx(
            tx,
            &self.key,
            address.as_name(),
            &sync_local::RowValue::Missing,
            None,
        )?;
        let target = format!("secret|{}", address.id);
        match envelope {
            None => {
                let request_id = agent_secret::request_id(now_ms())
                    .map_err(|_| rusqlite_err("request id generation failed"))?;
                store_agent_secrets::phone::audit(
                    tx,
                    &self.audit_key,
                    AuditOp::SecretDelete,
                    Some(target),
                    actor,
                    &[b"local_program", machine.as_bytes(), request_id.as_bytes()],
                )?;
            }
            Some((envelope_hash, request_id)) => {
                // Only the authorizing request is consumed, never requests left for
                // a local namesake or other requests for the same address. A row that
                // is already consumed, unknown or not a delete rolls the caller back.
                let consumed = tx.execute(
                    "UPDATE secret_pending_requests SET consumed=1 \
                     WHERE request_id=?1 AND request_kind='delete' AND consumed=0 \
                       AND secret_name=?2 AND incarnation=?3",
                    rusqlite::params![request_id, binding.name(), address_id],
                )?;
                if consumed != 1 {
                    return Err(rusqlite_err(
                        "approved elsewhere delete request is not a pending delete",
                    ));
                }
                // Keep the audit write last: a failure here rolls back the sync writes
                // and the request consumption above together.
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &AuditRecord {
                        op: AuditOp::SecretDelete,
                        credential_id: Some(target),
                        payload_hash: Some(envelope_hash.to_owned()),
                        actor: actor.to_owned(),
                        alarm: None,
                    },
                )?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "store_sync_local_program_tests.rs"]
mod tests;
