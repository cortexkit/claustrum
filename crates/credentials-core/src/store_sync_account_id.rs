//! The account id that some providers' keys need next to them, in synced API keys.
//!
//! An absent account id means that the writer doesn't know it, never that there is none.

use super::{
    apply::{Domain, Item, ItemName, Retained},
    live::{self, Candidate},
    *,
};
use crate::{catalog::AccountIdFormat, sync_seal::ACCOUNT_ID_CAPABILITY};
use rusqlite::{params, Connection, Transaction};

/// The shape of the account id that login asks for with this key, if it asks for one.
pub(super) fn format(id: &str, kind: CredentialKind) -> Option<AccountIdFormat> {
    if kind != CredentialKind::ApiKey {
        return None;
    }
    let row = crate::catalog::api_key_provider_for_credential(id)?;
    row.account_id_prompt.map(|prompt| prompt.format)
}

/// The account id to sync with this record. `admin.set_identity` stores any label, so one
/// of another shape stays on this computer: the other vaults would refuse the item.
pub(in crate::store) fn of_record<'a>(id: &str, record: &'a VaultRecord) -> Option<&'a str> {
    let account_id = record.identity.account_id.as_deref()?;
    format(id, record.kind)?
        .accepts(account_id)
        .then_some(account_id)
}

/// The identity of a row whose key stays the same when an item arrives for it.
pub(super) fn received_identity(
    old: RecordIdentity,
    account_id: &Option<String>,
) -> RecordIdentity {
    if account_id.is_none() || old.account_id == *account_id {
        return old;
    }
    // The other fields describe the account that this row had before.
    RecordIdentity {
        account_id: account_id.clone(),
        ..Default::default()
    }
}

/// Vaults from before the member refuse a whole list that has it. They get the item
/// without it, as before, and not a list without the item: that would delete a key they
/// hold, or leave them with only the note that it was replaced.
pub(super) fn leave_out_credential_member(
    conn: &Connection,
    fingerprint: &str,
    stream_key: &str,
    items: &mut [Item],
    member: &str,
    capability: &str,
) -> rusqlite::Result<()> {
    let has_member = |item: &Item| {
        item.name
            .as_ref()
            .is_some_and(|name| name.domain == Domain::Credential)
            && item.value.get(member).is_some()
    };
    if !items.iter().any(has_member)
        || features::declares(conn, fingerprint, stream_key, capability)?
    {
        return Ok(());
    }
    for item in items.iter_mut().filter(|item| has_member(item)) {
        if let Some(value) = item.value.as_object_mut() {
            value.remove(member);
        }
    }
    Ok(())
}

impl EncryptedStore {
    /// Give the account ids that only this computer's rows hold to the items they came
    /// from. Items from before the member existed lack it, and nobody has to edit them.
    pub(super) fn publish_missing_account_ids_tx(
        &self,
        tx: &Transaction<'_>,
        retained: &[Retained],
        own_box: &str,
    ) -> rusqlite::Result<(bool, Vec<String>)> {
        let mut stmt = tx.prepare(
            "SELECT name FROM sync_name_backing WHERE domain = 'credential' ORDER BY name",
        )?;
        let mut names = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        names.retain(|id| format(id, CredentialKind::ApiKey).is_some());
        if names.is_empty() {
            return Ok((false, Vec::new()));
        }
        let live = live::read_live(tx, &self.key, own_box, retained)?;
        let mut changed = false;
        for id in names {
            let name = ItemName {
                domain: Domain::Credential,
                id,
            };
            // An item that this build can't read may be the one that replaced this row.
            if live.waits(&name) {
                continue;
            }
            let candidates = live.by_name.get(&name).map(Vec::as_slice);
            changed |= self.publish_row_account_id_tx(
                tx,
                &name,
                candidates.unwrap_or_default(),
                |used, _| used.is_none(),
                // An owner that doesn't declare the member may well know the account id and
                // couldn't take it over from an item of this vault either.
                |peer| {
                    features::declares(
                        tx,
                        &peer.fingerprint,
                        &peer.stream_key,
                        ACCOUNT_ID_CAPABILITY,
                    )
                },
            )?;
        }
        let updated = if changed {
            self.sync_materialize_tx(tx, retained, own_box, None, now_ms())?
        } else {
            Vec::new()
        };
        Ok((changed, updated))
    }

    /// A person gave a key another account id on this computer. It replaces the one in the
    /// equal copies, like a change to any other setting. Different keys of the same name
    /// stay as they are, because this request didn't choose between them.
    pub(in crate::store) fn publish_set_account_id_tx(
        &self,
        tx: &Transaction<'_>,
        id: &str,
    ) -> rusqlite::Result<()> {
        if format(id, CredentialKind::ApiKey).is_none() || !sync_schema_present(tx)? {
            return Ok(());
        }
        let own_box = live::own_box(tx)?;
        let retained = apply::load_retained(tx, &self.key)?;
        let live = live::read_live(
            tx,
            &self.key,
            own_box.as_deref().unwrap_or_default(),
            &retained,
        )?;
        let name = ItemName {
            domain: Domain::Credential,
            id: id.into(),
        };
        if live.waits(&name) {
            return Err(rusqlite_err(SYNC_UPDATE_NEEDED));
        }
        let candidates = live.by_name.get(&name).map(Vec::as_slice);
        let changed = self.publish_row_account_id_tx(
            tx,
            &name,
            candidates.unwrap_or_default(),
            |used, account_id| used != Some(account_id),
            |_| Ok(true),
        )?;
        if let Some(own_box) = own_box.filter(|_| changed) {
            self.sync_materialize_tx(tx, &retained, &own_box, None, now_ms())?;
        }
        Ok(())
    }

    /// Publish this row with its account id if the item it uses is `outdated`: raise that
    /// item if this vault owns it, or else replace the owner's if `may_replace` allows it.
    fn publish_row_account_id_tx(
        &self,
        tx: &Transaction<'_>,
        name: &ItemName,
        candidates: &[Candidate<'_>],
        outdated: impl Fn(Option<&str>, &str) -> bool,
        may_replace: impl Fn(&Retained) -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<bool> {
        let sync_name = name.as_name();
        let (domain, id) = sync_name.parts();
        let row = sync_local::row_value(tx, &self.key, sync_name)?;
        let sync_local::RowValue::Eligible { bytes, .. } = &row else {
            return Ok(false);
        };
        let Some(value) = live::eligible_value(name, &row) else {
            return Ok(false);
        };
        let Some(account_id) = value.account_id() else {
            return Ok(false);
        };
        let backing: Option<String> = tx
            .query_row(
                "SELECT item_id FROM sync_name_backing b WHERE domain = ?1 AND name = ?2
                 AND NOT EXISTS (SELECT 1 FROM sync_held_rows h
                                 WHERE h.domain = b.domain AND h.name = b.name)",
                params![domain, id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(used) = candidates
            .iter()
            .find(|c| Some(&c.id) == backing.as_ref() && c.value.equal_group(&value))
        else {
            return Ok(false);
        };
        if !outdated(used.value.account_id(), account_id) {
            return Ok(false);
        }
        let lineage = credential_backing(tx, id)?.map(|(_, lineage)| lineage);
        let projected;
        let bytes = if let Some(lineage) = lineage.as_deref() {
            let value = serde_json::from_slice(bytes)
                .map_err(|_| rusqlite_err("could not read synced credential with account id"))?;
            projected = with_credential_lineage(value, Some(lineage))?;
            projected.as_slice()
        } else {
            bytes.as_slice()
        };
        let recovery_id = recovery_id_tx(tx)?;
        if let Some(peer) = used.stream {
            if !may_replace(peer)? {
                return Ok(false);
            }
        } else {
            let born_in_recovery: Option<String> = tx.query_row(
                "SELECT recovery_id FROM sync_owned_items WHERE item_id = ?1",
                [&used.id],
                |r| r.get(0),
            )?;
            if sync_local::can_raise(
                used.version,
                recovery_id.as_ref(),
                born_in_recovery.as_ref(),
            ) {
                sync_local::raise_owned_item_tx(
                    tx,
                    &self.key,
                    sync_name,
                    &used.id,
                    used.version,
                    bytes,
                )?;
                return Ok(true);
            }
        }
        // The row stands for all equal copies, and of those the earliest wins. So the new
        // item replaces every one of them, but no different key of the same name.
        let equal = || candidates.iter().filter(|c| c.value.equal_group(&value));
        for own in equal().filter(|c| c.stream.is_none()) {
            retire_owned_item_tx(tx, &own.id)?;
        }
        let item = insert_owned_item_tx(
            tx,
            &self.key,
            sync_name,
            now_ms(),
            recovery_id.as_deref(),
            bytes,
        )?;
        associate_backing_tx(tx, sync_name, &item)?;
        remember_credential_lineage(tx, id, lineage.as_deref())?;
        rebuild_live_peer_refs(
            tx,
            sync_name,
            equal()
                .filter(|c| c.stream.is_some())
                .map(|c| (c.id.as_str(), c.version, c.owner)),
        )?;
        sync_local::note_live_peers_tx(tx, sync_name)?;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "store_sync_account_id_tests.rs"]
mod tests;
