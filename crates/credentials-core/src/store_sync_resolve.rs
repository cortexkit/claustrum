//! Resolve a duplicate with the same owned-item edit rules as a local write.

use super::{apply::ItemName, live::ApplyRow, *};
use crate::federation::is_lower_hex_16_bytes;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_SYNC_RESOLVE_CANDIDATES: usize = 256;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SyncResolveCandidate {
    pub item_id: String,
    pub version: u64,
}

impl SyncResolveCandidate {
    /// Check the size before copying or sorting the items in a request.
    pub fn valid_count(count: usize) -> bool {
        (1..=MAX_SYNC_RESOLVE_CANDIDATES).contains(&count)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncResolve {
    pub id: String,
    pub keep: String,
    #[serde(default, deserialize_with = "present_sync_items")]
    pub candidates: Option<Vec<SyncResolveCandidate>>,
}

pub fn present_sync_items<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<SyncResolveCandidate>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::deserialize(deserializer).map(Some)
}

/// A reviewed set is sorted by item ID, with each ID appearing once.
pub fn valid_sync_items(items: &[SyncResolveCandidate]) -> bool {
    SyncResolveCandidate::valid_count(items.len())
        && items.iter().all(|c| apply::address(&c.item_id, c.version))
        && items
            .windows(2)
            .all(|pair| pair[0].item_id < pair[1].item_id)
}

pub(super) fn matches_live_items(
    live: &[live::Candidate<'_>],
    expected: &[SyncResolveCandidate],
) -> bool {
    let mut actual: Vec<_> = live.iter().map(|c| (c.id.as_str(), c.version)).collect();
    actual.sort_unstable();
    actual
        .into_iter()
        .eq(expected.iter().map(|c| (c.item_id.as_str(), c.version)))
}

impl SyncResolve {
    fn name(&self) -> Option<SyncName<'_>> {
        let (domain, name) = self.id.split_once(':')?;
        match domain {
            "secret" if crate::agent_secret::validate_name(name).is_ok() => {
                Some(SyncName::Secret(name))
            }
            "credential" if validate_deposit_credential_id(name).is_ok() => {
                Some(SyncName::Credential(name))
            }
            _ => None,
        }
    }

    fn validated_name(&self) -> Option<SyncName<'_>> {
        self.name().filter(|_| {
            is_lower_hex_16_bytes(&self.keep)
                && self.candidates.as_ref().is_none_or(|candidates| {
                    candidates.len() >= 2
                        && valid_sync_items(candidates)
                        && candidates.iter().any(|c| c.item_id == self.keep)
                })
        })
    }

    pub fn is_valid(&self) -> bool {
        self.validated_name().is_some()
    }

    pub(crate) fn invalid_params() -> StoreOpError {
        StoreOpError::Encode("invalid_params: invalid sync candidate selector or item id".into())
    }
}

impl EncryptedStore {
    pub fn resolve_sync_candidate(
        &self,
        pick: &SyncResolve,
        actor: &str,
    ) -> Result<(), StoreOpError> {
        let name = pick
            .validated_name()
            .ok_or_else(SyncResolve::invalid_params)?;
        let (_, id) = name.parts();
        let changed = self.fenced_write_or_rollback(|tx| {
            let name = ItemName::of(tx, name)?;
            let Some(own_box) = live::own_box(tx)? else {
                return Ok(Err(StoreOpError::NotFound));
            };
            let retained = apply::load_retained(tx, &self.key)?;
            let live = live::read_live(tx, &self.key, &own_box, &retained)?;
            if live.needs_update(&name) && self.row_syncs(tx, name.as_name())? {
                return Ok(Err(StoreOpError::SyncUpdateNeeded));
            }
            let Some(candidates) = live.by_name.get(&name) else {
                return Ok(Err(StoreOpError::NotFound));
            };
            let Some(kept) = candidates
                .iter()
                .find(|candidate| candidate.id == pick.keep)
            else {
                return Ok(Err(StoreOpError::NotFound));
            };
            if pick
                .candidates
                .as_ref()
                .is_some_and(|expected| !matches_live_items(candidates, expected))
            {
                return Ok(Err(StoreOpError::NotFound));
            }
            let current = sync_local::row_value(tx, &self.key, name.as_name())?;
            if matches!(current, sync_local::RowValue::Ineligible) {
                return Ok(Err(StoreOpError::NotFound));
            }
            let bytes = if let Some(peer) = kept.stream {
                let item = peer
                    .list
                    .as_ref()
                    .and_then(|list| list.items.iter().find(|item| item.item_id == kept.id))
                    .ok_or_else(|| rusqlite_err("missing live sync candidate"))?;
                Zeroizing::new(
                    serde_json::to_vec(&item.value)
                        .map_err(|_| rusqlite_err("could not encode sync candidate"))?,
                )
            } else {
                let blob: Vec<u8> = tx.query_row(
                    "SELECT envelope FROM sync_owned_items WHERE item_id = ?1",
                    [&kept.id],
                    |r| r.get(0),
                )?;
                let (bytes, _) =
                    live::open_owned_value(&self.key, &kept.id, &name, kept.version, &blob)
                        .ok_or_else(|| rusqlite_err("could not open live sync candidate"))?;
                bytes
            };

            let renewed = if let Some(members) =
                super::secret_members::SecretMembers::renew_for_ownership(tx, &name, &kept.value)?
            {
                let mut value = serde_json::from_slice(&bytes)
                    .map_err(|_| rusqlite_err("could not read chosen secret value"))?;
                members.insert_into(&mut value);
                let chosen = kept.with_value(live::decode_value(&name, &value));
                let bytes = Zeroizing::new(
                    serde_json::to_vec(&value)
                        .map_err(|_| rusqlite_err("could not encode renewed secret value"))?,
                );
                Some((chosen, bytes))
            } else {
                None
            };
            let (kept, bytes) = renewed
                .as_ref()
                .map_or((kept, &bytes), |(kept, bytes)| (kept, bytes));
            live::rebuild_live_peer_refs(tx, name.as_name(), live::live_peers(candidates))?;
            // Materializing sets the edit's backing to the kept item. The local
            // write can then raise the kept item's version only if this vault
            // owns it, and writes replacement notes for the peer-owned items.
            let changed = self.sync_materialize_name_tx(
                tx,
                &name,
                Some(kept),
                &current,
                ApplyRow {
                    can_remove: false,
                    writer_box: None,
                    now: now_ms(),
                },
            )?;
            sync_local::local_change_tx(tx, &self.key, name.as_name(), &current, Some(bytes))?;
            super::secret_members::record_owned_backing(tx, name.as_name())?;
            append_audit_tx(
                tx,
                &self.audit_key,
                &AuditRecord {
                    op: AuditOp::SyncResolve,
                    credential_id: Some(pick.id.clone()),
                    actor: format!("{actor}; kept_item_id={}", pick.keep),
                    payload_hash: None,
                    alarm: Some(AlarmReason::AdminWrite),
                },
            )?;
            Ok(Ok(changed))
        })??;
        if changed && matches!(name, SyncName::Credential(_)) {
            self.prune_token_key_runtime(id);
        }
        Ok(())
    }
}
