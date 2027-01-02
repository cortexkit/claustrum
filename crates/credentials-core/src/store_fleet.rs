//! Fleet state transitions serialize authorization snapshots with key custody.
use super::*;
use crate::fleet::*;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use std::collections::{BTreeMap, BTreeSet};

#[path = "store_fleet_begin.rs"]
mod begin;
#[cfg(test)]
#[path = "store_fleet_begin_tests.rs"]
mod begin_tests;

#[derive(serde::Serialize)]
pub struct BusHubTlsRotation {
    pub public_key: String,
    pub key_id: String,
    pub record_version: u64,
}

fn bus_hub_tls_public(record: &VaultRecord) -> Result<[u8; 32], StoreOpError> {
    if record.kind != CredentialKind::SigningKey {
        return Err(StoreOpError::NotSigningKey);
    }
    std::str::from_utf8(record.payload.expose())
        .ok()
        .and_then(|pem| crate::signing::ed25519_public_bytes(pem).ok())
        .ok_or_else(|| StoreOpError::Corrupt("unusable Ed25519 signing key".into()))
}

struct EpochRow {
    epoch: u32,
    blob: Vec<u8>,
    minter: String,
    members: Vec<String>,
    mint_id: Option<String>,
    state: String,
}
redacted_debug!(EpochRow);

pub(super) const CURRENT_FLEET_SETTING: &str = "fleet.current";
const UNNAMED_NAMED_SETTING: &str = "fleet.unnamed_named";
// THRESHOLD: Connected Devices' last confirmed account id is an opaque wire value.
const MAX_CONFIRMED_ACCOUNT_ID_BYTES: usize = 128;

fn confirmed_account_setting(fleet: &str) -> String {
    format!("fleet.confirmed_account_id.{fleet}")
}

fn read_fleet_setting(
    conn: &rusqlite::Connection,
    name: &str,
) -> Result<Option<String>, FleetError> {
    Ok(conn
        .query_row("SELECT value FROM settings WHERE name = ?1", [name], |r| {
            r.get(0)
        })
        .optional()?)
}

fn current_fleet(conn: &rusqlite::Connection) -> Result<String, FleetError> {
    Ok(read_fleet_setting(conn, CURRENT_FLEET_SETTING)?.unwrap_or_default())
}

/// Whether the current group key went to this computer alone, as on a person's first one.
/// `false` also when that isn't known, for example before the first key or with a damaged list.
pub fn is_alone_read_only(conn: &rusqlite::Connection) -> bool {
    let holders = || -> Result<String, FleetError> {
        Ok(conn.query_row(
            "SELECT members_json FROM fleet_epochs WHERE fleet = ?1 AND state = 'current'",
            [current_fleet(conn)?],
            |r| r.get(0),
        )?)
    };
    holders()
        .ok()
        .and_then(|stored| serde_json::from_str::<BTreeSet<String>>(&stored).ok())
        .is_some_and(|holders| holders.len() == 1)
}

fn fleet_has_rows(conn: &rusqlite::Connection, fleet: &str) -> Result<bool, FleetError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_epochs WHERE fleet = ?1)
             OR EXISTS(SELECT 1 FROM fleet_removals WHERE fleet = ?1)",
        [fleet],
        |r| r.get(0),
    )?)
}

fn has_pending(conn: &rusqlite::Connection, fleet: &str) -> Result<bool, FleetError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_epochs WHERE fleet = ?1 AND state = 'pending')",
        [fleet],
        |r| r.get(0),
    )?)
}

fn held_fleet(conn: &rusqlite::Connection, current: &str) -> Result<Option<String>, FleetError> {
    Ok(conn
        .query_row(
            "SELECT fleet FROM fleet_epochs WHERE fleet < ?1 OR fleet > ?1
             UNION ALL
             SELECT fleet FROM fleet_removals WHERE fleet < ?1 OR fleet > ?1
             LIMIT 1",
            [current],
            |r| r.get(0),
        )
        .optional()?)
}

fn fleet_list_entry(
    conn: &rusqlite::Connection,
    fleet: String,
) -> Result<FleetListEntry, FleetError> {
    let mut stmt = conn.prepare(
        "SELECT epoch, state = 'current' FROM fleet_epochs
         WHERE fleet = ?1 AND state != 'pending' ORDER BY epoch",
    )?;
    let mut current_epoch = None;
    let mut epochs = Vec::new();
    for row in stmt.query_map([&fleet], |r| Ok((r.get(0)?, r.get::<_, bool>(1)?)))? {
        let (epoch, is_current) = row?;
        if is_current {
            current_epoch = Some(epoch);
        }
        epochs.push(epoch);
    }
    Ok(FleetListEntry {
        fleet: (!fleet.is_empty()).then_some(fleet),
        current_epoch,
        epochs,
    })
}

fn check_fleet_id(fleet: &str) -> Result<(), FleetError> {
    if valid_fleet_id(fleet) {
        Ok(())
    } else {
        Err(FleetError::InvalidParams)
    }
}

fn resolve_held_fleet(
    conn: &rusqlite::Connection,
    selector: Option<&str>,
) -> Result<String, FleetError> {
    let current = current_fleet(conn)?;
    let Some(fleet) = selector else {
        return Ok(current);
    };
    check_fleet_id(fleet)?;
    if fleet == current || fleet_has_rows(conn, fleet)? {
        Ok(fleet.to_owned())
    } else {
        Err(FleetError::NotHeld)
    }
}

fn resolve_import_fleet(
    conn: &rusqlite::Connection,
    selector: Option<&str>,
) -> Result<String, FleetError> {
    let current = current_fleet(conn)?;
    let Some(fleet) = selector else {
        return Ok(current);
    };
    check_fleet_id(fleet)?;
    if fleet == current {
        return Ok(current);
    }
    if current.is_empty() {
        return Err(FleetError::Unnamed);
    }
    if !fleet_has_rows(conn, fleet)? && held_fleet(conn, &current)?.is_some() {
        return Err(FleetError::EpochCapacity);
    }
    Ok(fleet.to_owned())
}

fn rows(conn: &rusqlite::Connection, fleet: &str) -> Result<Vec<EpochRow>, FleetError> {
    rows_where(conn, "", [fleet])
}

/// Hot reads (seal and open) select only the row they use, so their cost does
/// not grow with the retained epoch history.
fn epoch_row(
    conn: &rusqlite::Connection,
    fleet: &str,
    epoch: u32,
) -> Result<Option<EpochRow>, FleetError> {
    Ok(rows_where(conn, "AND epoch = ?2", rusqlite::params![fleet, epoch])?.pop())
}

fn current_row(conn: &rusqlite::Connection, fleet: &str) -> Result<Option<EpochRow>, FleetError> {
    Ok(rows_where(conn, "AND state = 'current'", [fleet])?.pop())
}

fn rows_where<P: rusqlite::Params>(
    conn: &rusqlite::Connection,
    filter: &str,
    params: P,
) -> Result<Vec<EpochRow>, FleetError> {
    let mut stmt = conn.prepare(&format!(
        "SELECT epoch, key, minter, members_json, mint_id, state FROM fleet_epochs WHERE fleet = ?1 {filter} ORDER BY epoch"
    ))?;
    let raw = stmt
        .query_map(params, |r| {
            Ok((
                r.get::<_, u32>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    #[cfg(test)]
    EPOCH_ROWS_READ.with(|count| count.set(count.get() + raw.len()));
    raw.into_iter()
        .map(|(epoch, blob, minter, members, mint_id, state)| {
            let members = serde_json::from_str::<Vec<String>>(&members)
                .map_err(|_| FleetError::Corrupt { epoch })?;
            if epoch == 0
                || !valid_members(&members)
                || !crate::federation::valid_member_id(&minter)
            {
                return Err(FleetError::Corrupt { epoch });
            }
            Ok(EpochRow {
                epoch,
                blob,
                minter,
                members,
                mint_id,
                state,
            })
        })
        .collect()
}

fn self_member(conn: &rusqlite::Connection) -> Result<String, FleetError> {
    conn.query_row(
        "SELECT value FROM settings WHERE name = ?1",
        [crate::federation::SELF_MEMBER_SETTING],
        |r| r.get::<_, String>(0),
    )
    .optional()?
    .filter(|id| crate::federation::valid_member_id(id))
    .ok_or(FleetError::EpochUnavailable)
}

/// Name this computer among the holders of its group's current key. Without it, a computer
/// whose id changed could no longer seal with the key that it still holds, and nothing would
/// ask for a new one. The earlier id stays listed: a copy of this computer may still hold the
/// key under it. Retired keys keep the holders they had, and a group that this computer has
/// not joined takes it in under its new id only from a member.
pub(super) fn list_as_holder_tx(
    tx: &rusqlite::Transaction<'_>,
    member: &str,
) -> rusqlite::Result<()> {
    let Ok(fleet) = current_fleet(tx) else {
        return Ok(());
    };
    let current: Option<(u32, String)> = tx
        .query_row(
            "SELECT epoch, members_json FROM fleet_epochs WHERE fleet = ?1 AND state = 'current'",
            [&fleet],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    // A damaged list is reported where the key is used, and must not keep the vault from
    // learning its id.
    let Some((epoch, Ok(mut members))) =
        current.map(|(epoch, stored)| (epoch, serde_json::from_str::<BTreeSet<String>>(&stored)))
    else {
        return Ok(());
    };
    if members.len() < MAX_HOLDERS && members.insert(member.to_owned()) {
        tx.execute(
            "UPDATE fleet_epochs SET members_json = ?3 WHERE fleet = ?1 AND epoch = ?2",
            rusqlite::params![fleet, epoch, serde_json::json!(members).to_string()],
        )?;
    }
    Ok(())
}

fn removals(conn: &rusqlite::Connection, fleet: &str) -> Result<BTreeSet<String>, FleetError> {
    let mut stmt = conn.prepare(
        "SELECT DISTINCT member_id FROM fleet_removals WHERE fleet = ?1 ORDER BY member_id",
    )?;
    let result: BTreeSet<String> = stmt
        .query_map([fleet], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    #[cfg(test)]
    REMOVAL_SCANS.with(|count| count.set(count.get() + 1));
    Ok(result)
}

fn has_removal_receipt(
    conn: &rusqlite::Connection,
    item: &FleetRemoval,
) -> Result<bool, FleetError> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_removal_receipts WHERE member_id = ?1 AND removal_id = ?2)",
        [&item.member_id, &item.removal_id],
        |r| r.get(0),
    )?)
}

/// The recorded removals of `fleet` that end with `returned`.
fn ended_removals(
    conn: &rusqlite::Connection,
    fleet: &str,
    returned: &FleetRemoval,
) -> Result<Vec<FleetRemoval>, FleetError> {
    let mut stmt = conn.prepare_cached(
        "SELECT member_id, removal_id FROM fleet_removals WHERE fleet = ?1 AND member_id = ?2",
    )?;
    let mut recorded: Vec<FleetRemoval> = stmt
        .query_map([fleet, &returned.member_id], |r| {
            Ok(FleetRemoval {
                member_id: r.get(0)?,
                removal_id: r.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    recorded.retain(|item| returned.covers(item));
    Ok(recorded)
}

/// Whether any of `members` has a recorded removal, probed per member so the
/// cost follows the holder list rather than the append-only removal history.
fn any_removed(
    conn: &rusqlite::Connection,
    fleet: &str,
    members: &[String],
) -> Result<bool, FleetError> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM fleet_removals WHERE fleet = ?1 AND member_id = ?2)",
    )?;
    for member in members {
        if stmt.query_row([fleet, member], |r| r.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn peers_map(peers: &[FleetPeer]) -> Result<BTreeMap<&str, &[u8; 32]>, FleetError> {
    let mut result = BTreeMap::new();
    for peer in peers {
        if result.insert(peer.member_id(), peer.public_key()).is_some() {
            return Err(FleetError::PeerKeysUnavailable);
        }
    }
    Ok(result)
}

fn binding_id(fleet: &str, epoch: u32) -> String {
    if fleet.is_empty() {
        format!("{STORE_DOMAIN}:{epoch}")
    } else {
        format!("{STORE_DOMAIN}:{fleet}:{epoch}")
    }
}
fn seal_epoch(
    key: &MasterKey,
    fleet: &str,
    epoch: u32,
    secret: &[u8],
) -> Result<Vec<u8>, FleetError> {
    envelope::seal(
        key,
        secret,
        &RecordBinding {
            credential_id: &binding_id(fleet, epoch),
            record_version: u64::from(epoch),
        },
    )
    .map_err(|_| FleetError::StoreError)
}
fn open_epoch(
    key: &MasterKey,
    fleet: &str,
    row: &EpochRow,
) -> Result<Zeroizing<Vec<u8>>, FleetError> {
    #[cfg(test)]
    EPOCH_OPENS.with(|count| count.set(count.get() + 1));
    let bytes = envelope::open(
        key,
        &row.blob,
        &RecordBinding {
            credential_id: &binding_id(fleet, row.epoch),
            record_version: u64::from(row.epoch),
        },
    )
    .map_err(|_| FleetError::Corrupt { epoch: row.epoch })?;
    if bytes.len() != 32 {
        return Err(FleetError::Corrupt { epoch: row.epoch });
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

#[cfg(test)]
thread_local! {
    static EPOCH_OPENS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static EPOCH_ROWS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REMOVAL_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn open_record_key(
    master_key: &MasterKey,
    conn: &rusqlite::Connection,
    fleet: &str,
    epoch: u32,
) -> Result<Zeroizing<Vec<u8>>, FleetError> {
    let row = epoch_row(conn, fleet, epoch)?
        .filter(|r| r.state != "pending")
        .ok_or(FleetError::EpochUnavailable)?;
    open_epoch(master_key, fleet, &row)
}

pub(super) fn current_agent_move_epoch(
    master_key: &MasterKey,
    conn: &rusqlite::Connection,
) -> Result<(String, u32, Zeroizing<Vec<u8>>), FleetError> {
    let fleet = current_fleet(conn)?;
    let myself = self_member(conn)?;
    let row = current_row(conn, &fleet)?
        .filter(|row| row.members.contains(&myself))
        .ok_or(FleetError::EpochUnavailable)?;
    if any_removed(conn, &fleet, &row.members)? {
        return Err(FleetError::EpochUnavailable);
    }
    Ok((
        fleet.clone(),
        row.epoch,
        open_epoch(master_key, &fleet, &row)?,
    ))
}

pub(super) fn held_agent_move_epoch(
    master_key: &MasterKey,
    conn: &rusqlite::Connection,
    fleet: &str,
    epoch: u32,
) -> Result<Zeroizing<Vec<u8>>, FleetError> {
    // Existing archives keep the original fleet selector in authenticated metadata.
    // A rename rewraps the same epoch keys under the saved name, not a new fleet.
    let alias = if fleet.is_empty() {
        read_fleet_setting(conn, UNNAMED_NAMED_SETTING)?
    } else {
        check_fleet_id(fleet)?;
        None
    };
    let fleet = alias.as_deref().unwrap_or(fleet);
    let row = epoch_row(conn, fleet, epoch)?.ok_or(FleetError::EpochUnavailable)?;
    if row.state == "pending" {
        return Err(FleetError::EpochPending);
    }
    open_epoch(master_key, fleet, &row)
}

fn open_record(key: &[u8], sealer: FleetSealer, item: &FleetOpenInput<'_>) -> FleetOpenResult {
    XChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| FleetError::StoreError)?
        .decrypt(
            XNonce::from_slice(item.nonce),
            Payload {
                msg: item.ciphertext,
                aad: &record_aad(sealer, item.epoch, item.aad),
            },
        )
        .map(crate::secret::Secret::new)
        .map_err(|_| FleetError::EpochOpenFailed)
}

fn audit_fleet(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    op: AuditOp,
) -> Result<(), FleetError> {
    append_audit_tx(
        tx,
        key,
        &AuditRecord {
            op,
            credential_id: None,
            payload_hash: None,
            actor: "reserved:entorhinal".into(),
            alarm: None,
        },
    )?;
    Ok(())
}

fn usable_current<'a>(
    rows: &'a [EpochRow],
    myself: &str,
    removed: &BTreeSet<String>,
) -> Result<&'a EpochRow, FleetError> {
    rows.iter()
        .find(|r| r.state == "current")
        .filter(|r| {
            r.members.iter().any(|id| id == myself)
                && !r.members.iter().any(|id| removed.contains(id))
        })
        .ok_or(FleetError::EpochUnavailable)
}

impl EncryptedStore {
    #[cfg(any(test, feature = "test-support"))]
    pub fn seed_agent_move_epoch_for_tests(&self, member: &str) -> Result<(), FleetError> {
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            let blob = seal_epoch(&self.key, &fleet, 1, &[42; 32])?;
            tx.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms)
                 VALUES (?1, 1, ?2, ?3, ?4, 'current', 1)",
                rusqlite::params![fleet, blob, member, serde_json::json!([member]).to_string()])?;
            federation_store::write_setting_tx(tx, crate::federation::SELF_MEMBER_SETTING, member)?;
            Ok(())
        })
    }

    // Returning a typed refusal through a SQL error rolls back writes that preceded
    // it. An Ok(Err(...)) would commit those writes before reporting the refusal.
    fn fleet_write<T>(
        &self,
        f: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<T, FleetError>,
    ) -> Result<T, FleetError> {
        let mut refusal = None;
        self.fenced_write(|tx| {
            f(tx).map_err(|error| {
                refusal = Some(error);
                rusqlite_err("fleet transaction refused")
            })
        })
        .map_err(|_| refusal.unwrap_or(FleetError::StoreError))
    }

    fn fleet_read<T>(
        &self,
        f: impl FnOnce(&rusqlite::Connection) -> Result<T, FleetError>,
    ) -> Result<T, FleetError> {
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let result = f(&tx);
                tx.commit()?;
                Ok(result)
            })
            .map_err(|_| FleetError::StoreError)?
    }

    fn fleet_write_current(
        &self,
        fleet: &str,
        change: impl FnOnce(&rusqlite::Transaction<'_>) -> Result<bool, FleetError>,
    ) -> Result<bool, FleetError> {
        let mut refusal = None;
        let projection = std::cell::RefCell::new(None);
        self.fenced_write_after_commit(
            |tx| {
                let changed = change(tx).map_err(|error| {
                    refusal = Some(error);
                    rusqlite_err("fleet transaction refused")
                })?;
                if changed {
                    tx.execute(
                        "DELETE FROM fleet_pending_shown_revokes WHERE fleet_id != ?1",
                        [fleet],
                    )?;
                    // Acquire the projection lock while the SQL transaction is open and
                    // prune only after commit. This keeps another fleet change or ingest
                    // from passing between commit and pruning.
                    *projection.borrow_mut() = Some(self.lock_shown());
                }
                Ok(changed)
            },
            |changed| {
                if *changed {
                    self.fleet_guard_gate.fleet_changed(fleet);
                    self.local_fleet_revoke_ready.notify_one();
                }
                if let Some(mut locked) = projection.borrow_mut().take() {
                    locked.retain_fleet(fleet);
                }
            },
        )
        .map_err(|_| refusal.unwrap_or(FleetError::StoreError))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fleet_name_current(&self, fleet: &str) -> Result<FleetNameCurrent, FleetError> {
        self.fleet_name_current_on(fleet, None, now_ms())
            .map(|(named, _)| named)
    }

    /// Name the unnamed fleet. On a person's first computer nothing counted before. After
    /// `fleet_begin` the permissions of the fleet that was set aside did, so the same
    /// transaction writes them down for the card that asks to keep them, as at a join.
    /// Returns how many it wrote down.
    pub fn fleet_name_current_on(
        &self,
        fleet: &str,
        machine: Option<&str>,
        now_ms: i64,
    ) -> Result<(FleetNameCurrent, fleet_records::JoinCounts), FleetError> {
        check_fleet_id(fleet)?;
        let now = u64::try_from(now_ms).map_err(|_| FleetError::StoreError)?;
        let mut kept = fleet_records::JoinCounts::default();
        let named = self.fleet_write_current(fleet, |tx| {
            let current = current_fleet(tx)?;
            if current == fleet {
                return Ok(false);
            }
            if !current.is_empty() || fleet_has_rows(tx, fleet)? {
                return Err(FleetError::NameConflict);
            }

            // Re-encrypt the same epoch key for the new fleet id so old records still open.
            for row in rows(tx, &current)? {
                let key = open_epoch(&self.key, &current, &row)?;
                let blob = seal_epoch(&self.key, fleet, row.epoch, &key)?;
                tx.execute(
                    "UPDATE fleet_epochs SET fleet = ?1, key = ?2 WHERE fleet = '' AND epoch = ?3",
                    rusqlite::params![fleet, blob, row.epoch],
                )?;
            }
            tx.execute(
                "UPDATE fleet_removals SET fleet = ?1 WHERE fleet = ''",
                [fleet],
            )?;
            federation_store::write_setting_tx(tx, CURRENT_FLEET_SETTING, fleet)?;
            if super::read_schema_version(tx)? >= super::FLEET_GUARD_STATE_SCHEMA_VERSION {
                super::fleet_guard_state::retire_question(tx)?;
            }
            tx.execute(
                "INSERT INTO settings (name, value, updated_at_ms) VALUES (?1, ?2, ?3)",
                rusqlite::params![UNNAMED_NAMED_SETTING, fleet, now_ms],
            )?;
            if let Some(former) = begin::set_aside_for_unnamed(tx, &current)? {
                kept =
                    crate::fleet_record_guard::note_join(self, tx, machine, &former, fleet, now)?;
            }
            audit_fleet(tx, &self.audit_key, AuditOp::FleetNameCurrent)?;
            Ok(true)
        })?;
        if named {
            self.grant_revoke_finalization_ready.notify_one();
        }
        let named = FleetNameCurrent {
            fleet: fleet.into(),
            named,
        };
        Ok((named, kept))
    }

    pub fn fleet_list(&self) -> Result<FleetList, FleetError> {
        self.fleet_list_with_account(false).map(|(list, _)| list)
    }

    /// Read the list and the current group's account in one snapshot, for Connected Devices.
    pub fn fleet_list_for_callosum(&self) -> Result<(FleetList, Option<String>), FleetError> {
        self.fleet_list_with_account(true)
    }

    fn fleet_list_with_account(
        &self,
        include_account: bool,
    ) -> Result<(FleetList, Option<String>), FleetError> {
        self.fleet_read(|conn| {
            let current = current_fleet(conn)?;
            let held = held_fleet(conn, &current)?;
            let account = if include_account && !current.is_empty() {
                read_fleet_setting(conn, &confirmed_account_setting(&current))?
            } else {
                None
            };
            let mut fleets = vec![fleet_list_entry(conn, current)?];
            let current = fleets[0].fleet.clone();
            if let Some(held) = held {
                fleets.push(fleet_list_entry(conn, held)?);
            }
            Ok((FleetList { current, fleets }, account))
        })
    }

    /// Remember valid observations for a named fleet. A malformed member never clears the copy.
    pub fn record_confirmed_account(&self, account: &str) -> Result<(), FleetError> {
        if account.is_empty()
            || account.len() > MAX_CONFIRMED_ACCOUNT_ID_BYTES
            || !account.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Ok(());
        }
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            if fleet.is_empty() {
                return Ok(());
            }
            let setting = confirmed_account_setting(&fleet);
            if read_fleet_setting(tx, &setting)?.as_deref() != Some(account) {
                federation_store::write_setting_tx(tx, &setting, account)?;
            }
            Ok(())
        })
    }

    /// Returns the stored current fleet id (`""` for the unnamed fleet) for
    /// callers capturing the fleet of a removal observation.
    pub fn fleet_current_id(&self) -> Result<String, FleetError> {
        self.fleet_read(current_fleet)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn fleet_adopt(&self, fleet: &str) -> Result<FleetAdopt, FleetError> {
        self.fleet_adopt_on(fleet, None, now_ms())
            .map(|(adopted, _)| adopted)
    }

    /// Make a held fleet the current one. The permissions in effect on this computer until
    /// now are signed for the former fleet and stop counting, so the same transaction writes
    /// them down for the card that asks to keep them. Returns how many it wrote down.
    pub fn fleet_adopt_on(
        &self,
        fleet: &str,
        machine: Option<&str>,
        now_ms: i64,
    ) -> Result<(FleetAdopt, fleet_records::JoinCounts), FleetError> {
        check_fleet_id(fleet)?;
        let now = u64::try_from(now_ms).map_err(|_| FleetError::StoreError)?;
        let mut kept = fleet_records::JoinCounts::default();
        let adopted = self.fleet_write_current(fleet, |tx| {
            let current = current_fleet(tx)?;
            let set_aside = begin::set_aside_for_unnamed(tx, &current)?;
            if current.is_empty() && set_aside.as_deref() != Some(fleet) {
                return Err(FleetError::Unnamed);
            }
            if current == fleet {
                return Ok(false);
            }
            if !fleet_has_rows(tx, fleet)? {
                return Err(FleetError::NotHeld);
            }
            // An unnamed fleet's prepared key goes with the fleet. Whoever undoes a restore
            // has the former data back and doesn't know that key.
            if set_aside.is_none() && has_pending(tx, &current)? {
                return Err(FleetError::EpochPending);
            }

            let myself = self_member(tx).map_err(|error| match error {
                FleetError::EpochUnavailable => FleetError::MembersMismatch,
                _ => error,
            })?;
            let row = current_row(tx, fleet)?
                .filter(|row| row.members.contains(&myself))
                .ok_or(FleetError::MembersMismatch)?;
            if any_removed(tx, fleet, &row.members)? {
                return Err(FleetError::MembersMismatch);
            }

            kept = crate::fleet_record_guard::note_join(self, tx, machine, &current, fleet, now)?;
            fleet_records::pause_adopted_fleet(tx, &current, fleet)?;
            begin::return_to_former(tx, fleet)?;
            // An empty former fleet isn't held after adoption and cannot come back.
            if !fleet_has_rows(tx, &current)? {
                tx.execute(
                    "DELETE FROM settings WHERE name = ?1",
                    [confirmed_account_setting(&current)],
                )?;
            }
            federation_store::write_setting_tx(tx, CURRENT_FLEET_SETTING, fleet)?;
            audit_fleet(tx, &self.audit_key, AuditOp::FleetAdopt)?;
            Ok(true)
        })?;
        if adopted {
            self.grant_revoke_finalization_ready.notify_one();
        }
        let adopted = FleetAdopt {
            fleet: fleet.into(),
            adopted,
        };
        Ok((adopted, kept))
    }

    pub fn fleet_drop(&self, fleet: &str) -> Result<FleetDrop, FleetError> {
        check_fleet_id(fleet)?;
        let dropped = self.fleet_write(|tx| {
            if current_fleet(tx)? == fleet {
                return Err(FleetError::IsCurrent);
            }
            if !fleet_has_rows(tx, fleet)? {
                return Ok(false);
            }

            tx.execute("DELETE FROM fleet_epochs WHERE fleet = ?1", [fleet])?;
            tx.execute("DELETE FROM fleet_removals WHERE fleet = ?1", [fleet])?;
            tx.execute(
                "DELETE FROM settings WHERE name = ?1",
                [confirmed_account_setting(fleet)],
            )?;
            audit_fleet(tx, &self.audit_key, AuditOp::FleetDrop)?;
            Ok(true)
        })?;
        Ok(FleetDrop {
            fleet: fleet.into(),
            dropped,
        })
    }

    /// Create missing purpose keys only; damaged or operator-rotated keys are never
    /// replaced by startup. Each created credential has its own birth audit row.
    pub fn ensure_fleet_keys(&self, now_ms: i64) -> Result<(), StoreError> {
        self.fenced_write(|tx| {
            let key_error = |_| rusqlite_err("cannot prepare fleet key");
            for id in [RECORD_KEY_ID, WRAP_KEY_ID, BUS_KEY_ID]
                .into_iter()
                .chain(crate::signing::BUS_SIGNING_KEY_IDS)
            {
                let exists: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1)", [id], |r| r.get(0))?;
                if exists { continue; }
                let (kind, pem) = if id.starts_with("signing:") {
                    (CredentialKind::SigningKey, generate_record_key().map_err(key_error)?)
                } else {
                    (CredentialKind::KemKey, crate::kem::generate_key().map_err(|_| rusqlite_err("cannot prepare fleet key"))?)
                };
                let record = VaultRecord::new_static(kind, "vault", pem.into_bytes(), None);
                let blob = self.seal_record(id, &record).map_err(|_| rusqlite_err("cannot prepare fleet key"))?;
                tx.execute("INSERT INTO credentials (credential_id, record_version, key_id, envelope, state, updated_at_ms, created_at_ms, created_by) VALUES (?1, 1, ?2, ?3, 'active', ?4, ?4, 'vault')",
                    rusqlite::params![id, self.key_id.to_hex(), blob, now_ms])?;
                write_token_end_tx(tx, id, &record)?;
                append_audit_tx(tx, &self.audit_key, &AuditRecord { op: AuditOp::FleetKeyCreate,
                    credential_id: Some(id.into()), payload_hash: None, actor: "vault".into(), alarm: None })?;
            }
            Ok(())
        })
    }

    /// The route must attest `reserved:ckbus`. Evaluate its exact sign grant in
    /// the same transaction as the replacement, before invoking the request parser.
    /// `None` means the authorized caller supplied invalid parameters.
    pub fn rotate_bus_hub_tls(
        &self,
        expected: impl FnOnce() -> Option<[u8; 32]>,
    ) -> Result<Option<BusHubTlsRotation>, StoreOpError> {
        self.rotate_bus_hub_tls_with(expected, || {
            generate_record_key()
                .map_err(|_| StoreOpError::Store("cannot generate hub TLS key".into()))
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn rotate_bus_hub_tls_with_test_key(
        &self,
        expected: impl FnOnce() -> Option<[u8; 32]>,
        pem: &str,
    ) -> Result<Option<BusHubTlsRotation>, StoreOpError> {
        self.rotate_bus_hub_tls_with(expected, || Ok(pem.to_owned()))
    }

    fn rotate_bus_hub_tls_with(
        &self,
        expected: impl FnOnce() -> Option<[u8; 32]>,
        generate: impl FnOnce() -> Result<String, StoreOpError>,
    ) -> Result<Option<BusHubTlsRotation>, StoreOpError> {
        use super::grant_revoke_barrier::{reserved_exact_admission, Admission};
        use crate::signing::{key_id_for_public, BUS_HUB_TLS_KEY_ID as ID};

        self.fenced_write_or_refuse(|tx| {
            match reserved_exact_admission(
                tx,
                self.grant_revoke_barrier().is_closed(),
                "ckbus",
                ID,
                GrantOperation::Sign,
            )? {
                Admission::Absent => return Ok(Err(StoreOpError::NotFound)),
                Admission::Pending => return Ok(Err(StoreOpError::GrantRevocationsPending)),
                Admission::Allowed => {}
            }
            let Some(expected) = expected() else {
                return Ok(Ok(None));
            };
            let pending = github_app_store::install_pending_column(read_schema_version(tx)?);
            let row = tx
                .query_row(
                    &format!(
                        "SELECT record_version, state, envelope FROM credentials \
                         WHERE credential_id = ?1 AND {pending} = 0"
                    ),
                    [ID],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                        ))
                    },
                )
                .optional()?;
            let Some((mut version, state, blob)) = row else {
                return Ok(Err(StoreOpError::NotFound));
            };

            let prepare = || {
                match RecordState::from_str(&state) {
                    RecordState::Active => {}
                    RecordState::Corrupt => return Err(StoreOpError::Quarantined),
                    RecordState::NeedsReauth | RecordState::Retired => {
                        return Err(StoreOpError::NeedsReauth)
                    }
                }
                // Unlike a normal read, rotation never changes the state of a broken row.
                let plaintext =
                    credentials::open_credential_read_only(&self.key, ID, version, &blob)?;
                let mut record = VaultRecord::decode(&plaintext)
                    .map_err(|_| StoreOpError::Corrupt("invalid credential record".into()))?;
                let mut public = bus_hub_tls_public(&record)?;
                let replacement = if public == expected {
                    version = version.checked_add(1).ok_or_else(|| {
                        StoreOpError::Store("hub TLS key version exhausted".into())
                    })?;
                    record.record_version = version as u64;
                    record.payload = generate()?.into_bytes().into();
                    public = bus_hub_tls_public(&record)?;
                    if public == expected {
                        return Err(StoreOpError::Store("hub TLS key did not change".into()));
                    }
                    Some(self.seal_record(ID, &record)?)
                } else {
                    None
                };
                Ok((
                    BusHubTlsRotation {
                        public_key: hex32(&public),
                        key_id: key_id_for_public(&public),
                        record_version: version as u64,
                    },
                    replacement,
                ))
            };
            let (rotation, replacement) = match prepare() {
                Ok(prepared) => prepared,
                Err(error) => return Ok(Err(error)),
            };
            if let Some(envelope) = replacement {
                tx.execute(
                    "UPDATE credentials SET record_version = ?2, envelope = ?3, updated_at_ms = ?4 \
                     WHERE credential_id = ?1",
                    rusqlite::params![ID, rotation.record_version as i64, envelope, now_ms()],
                )?;
                append_audit_tx(
                    tx,
                    &self.audit_key,
                    &AuditRecord {
                        op: AuditOp::Overwrite,
                        credential_id: Some(ID.into()),
                        payload_hash: None,
                        actor: "reserved:ckbus".into(),
                        alarm: None,
                    },
                )?;
            }
            Ok(Ok(Some(rotation)))
        })
    }

    fn fleet_wrap_record(&self, conn: &rusqlite::Connection) -> Result<VaultRecord, FleetError> {
        let (state, version, blob): (String, u64, Vec<u8>) = conn.query_row(
            "SELECT state, record_version, envelope FROM credentials WHERE credential_id = ?1",
            [WRAP_KEY_ID],
            |r| Ok((r.get(0)?, super::get_sql_uint(r, 1)?, r.get(2)?)),
        )?;
        if state != "active" {
            return Err(FleetError::EpochUnavailable);
        }
        let bytes = envelope::open(
            &self.key,
            &blob,
            &RecordBinding {
                credential_id: WRAP_KEY_ID,
                record_version: version,
            },
        )
        .map_err(|_| FleetError::EpochUnavailable)?;
        let record = VaultRecord::decode(&bytes).map_err(|_| FleetError::EpochUnavailable)?;
        if record.kind != CredentialKind::KemKey {
            return Err(FleetError::EpochUnavailable);
        }
        Ok(record)
    }

    pub fn fleet_epoch_status(&self) -> Result<FleetStatus, FleetError> {
        self.fleet_epoch_status_in(None)
    }

    pub fn fleet_epoch_status_in(&self, fleet: Option<&str>) -> Result<FleetStatus, FleetError> {
        self.fleet_read(|conn| {
            let fleet = resolve_held_fleet(conn, fleet)?;
            let rows = rows(conn, &fleet)?;
            let removed = removals(conn, &fleet)?;
            let current = rows.iter().find(|r| r.state == "current");
            Ok(FleetStatus {
                current: current.map(|r| r.epoch),
                held: rows
                    .iter()
                    .filter(|r| r.state != "pending")
                    .map(|r| r.epoch)
                    .collect(),
                pending: rows
                    .iter()
                    .find(|r| r.state == "pending")
                    .map(|r| FleetPending {
                        epoch: r.epoch,
                        mint_id: r.mint_id.clone().unwrap_or_default(),
                    }),
                sealing_blocked_by: current
                    .map(|r| {
                        r.members
                            .iter()
                            .filter(|id| removed.contains(*id))
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
    }

    pub fn fleet_epoch_seal(
        &self,
        sealer: FleetSealer,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<FleetSealed, FleetError> {
        self.fleet_epoch_seal_batch(sealer, &[FleetSealInput { aad, plaintext }])?
            .pop()
            .ok_or(FleetError::StoreError)
    }

    /// One read snapshot fixes the fleet, current epoch and removals for every item.
    /// No result escapes if any encryption or store operation refuses the batch.
    pub fn fleet_epoch_seal_batch(
        &self,
        sealer: FleetSealer,
        items: &[FleetSealInput<'_>],
    ) -> Result<Vec<FleetSealed>, FleetError> {
        validate_batch(items.len(), items.iter().map(FleetSealInput::validate))?;
        self.fleet_read(|conn| {
            let fleet = current_fleet(conn)?;
            let myself = self_member(conn)?;
            let row = current_row(conn, &fleet)?
                .filter(|r| r.members.contains(&myself))
                .ok_or(FleetError::EpochUnavailable)?;
            if any_removed(conn, &fleet, &row.members)? {
                return Err(FleetError::EpochUnavailable);
            }
            let key = open_epoch(&self.key, &fleet, &row)?;
            let cipher =
                XChaCha20Poly1305::new_from_slice(&key).map_err(|_| FleetError::StoreError)?;
            items
                .iter()
                .map(|item| {
                    let mut nonce = [0u8; 24];
                    getrandom::getrandom(&mut nonce).map_err(|_| FleetError::StoreError)?;
                    let ciphertext = cipher
                        .encrypt(
                            XNonce::from_slice(&nonce),
                            Payload {
                                msg: item.plaintext,
                                aad: &record_aad(sealer, row.epoch, item.aad),
                            },
                        )
                        .map_err(|_| FleetError::StoreError)?;
                    Ok(FleetSealed {
                        epoch: row.epoch,
                        nonce: encode(&nonce),
                        ciphertext: encode(&ciphertext),
                    })
                })
                .collect()
        })
    }

    pub fn fleet_epoch_open(
        &self,
        sealer: FleetSealer,
        epoch: u32,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<crate::secret::Secret<Vec<u8>>, FleetError> {
        self.fleet_epoch_open_in(None, sealer, epoch, nonce, ciphertext, aad)
    }

    pub fn fleet_epoch_open_in(
        &self,
        fleet: Option<&str>,
        sealer: FleetSealer,
        epoch: u32,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<crate::secret::Secret<Vec<u8>>, FleetError> {
        let item = FleetOpenInput {
            epoch,
            nonce,
            ciphertext,
            aad,
        };
        item.validate()?;
        self.fleet_read(|conn| {
            let fleet = resolve_held_fleet(conn, fleet)?;
            self_member(conn)?;
            let key = open_record_key(&self.key, conn, &fleet, item.epoch)?;
            open_record(&key, sealer, &item)
        })
    }

    pub fn fleet_epoch_open_batch(
        &self,
        sealer: FleetSealer,
        items: &[FleetOpenInput<'_>],
    ) -> Result<Vec<FleetOpenResult>, FleetError> {
        self.fleet_epoch_open_batch_in(None, sealer, items)
    }

    pub fn fleet_epoch_open_batch_in(
        &self,
        fleet: Option<&str>,
        sealer: FleetSealer,
        items: &[FleetOpenInput<'_>],
    ) -> Result<Vec<FleetOpenResult>, FleetError> {
        validate_batch(items.len(), items.iter().map(FleetOpenInput::validate))?;
        self.fleet_read(|conn| {
            let fleet = resolve_held_fleet(conn, fleet)?;
            self_member(conn)?;
            let mut keys = BTreeMap::new();
            items
                .iter()
                .map(|item| {
                    let result = keys
                        .entry(item.epoch)
                        .or_insert_with(|| open_record_key(&self.key, conn, &fleet, item.epoch))
                        .as_ref()
                        .map_err(|error| *error)
                        .and_then(|key| open_record(key, sealer, item));
                    // A storage failure invalidates the shared read, not just one item.
                    if matches!(result, Err(FleetError::StoreError)) {
                        Err(FleetError::StoreError)
                    } else {
                        Ok(result)
                    }
                })
                .collect()
        })
    }

    pub fn fleet_epoch_mint(
        &self,
        members: &[String],
        peers: &[FleetPeer],
    ) -> Result<FleetMint, FleetError> {
        self.fleet_epoch_mint_with_exclusions(members, &[], peers)
    }

    pub fn fleet_epoch_mint_with_exclusions(
        &self,
        members: &[String],
        excluded: &[String],
        peers: &[FleetPeer],
    ) -> Result<FleetMint, FleetError> {
        let peers = peers_map(peers)?;
        let supplied: BTreeSet<_> = members.iter().cloned().collect();
        let omitted: BTreeSet<_> = excluded.iter().cloned().collect();
        if supplied.len() != members.len()
            || omitted.len() != excluded.len()
            || members
                .iter()
                .chain(excluded)
                .any(|id| !crate::federation::valid_member_id(id))
        {
            return Err(FleetError::InvalidParams);
        }
        if members.len() > MAX_HOLDERS || excluded.len() > MAX_HOLDERS {
            return Err(FleetError::EpochCapacity);
        }
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            let rows = rows(tx, &fleet)?;
            let has_keys = rows.iter().any(|r| r.state != "pending");
            if fleet_records::computer_was_removed(tx)?
                || !self.fleet_guard_gate.allows_epoch_mint(
                    &fleet,
                    has_keys,
                    begin::set_aside_for_unnamed(tx, &fleet)?.as_deref(),
                )
            {
                return Err(FleetError::EpochUnavailable);
            }
            let myself = self_member(tx)?;
            let removed = removals(tx, &fleet)?;
            if rows.iter().any(|r| r.state == "pending") { return Err(FleetError::EpochPending); }
            let mut live: BTreeSet<String> = peers.keys().copied().chain(std::iter::once(myself.as_str()))
                .filter(|id| !removed.contains(*id)).map(str::to_owned).collect();
            if live.len() > MAX_HOLDERS || rows.len() >= MAX_EPOCHS { return Err(FleetError::EpochCapacity); }
            if omitted.contains(&myself) || !omitted.is_subset(&live) {
                return Err(FleetError::MembersMismatch);
            }
            live.retain(|id| !omitted.contains(id));
            if supplied != live || !supplied.contains(&myself) { return Err(FleetError::MembersMismatch); }
            let epoch = rows.last().map_or(Some(1), |r| r.epoch.checked_add(1)).ok_or(FleetError::EpochCapacity)?;
            let members: Vec<String> = supplied.into_iter().collect();
            let mut key = Zeroizing::new([0u8; 32]);
            let mut mint_id = [0u8; 16];
            getrandom::getrandom(key.as_mut()).map_err(|_| FleetError::StoreError)?;
            getrandom::getrandom(&mut mint_id).map_err(|_| FleetError::StoreError)?;
            let mint_id = encode(&mint_id);
            let plaintext = WrapPlaintext { keys: vec![WrapKey { epoch, key: encode(key.as_ref()),
                members: members.clone(), minter: myself.clone() }], kind: "rotation".into(), v: WRAP_DOMAIN.into() };
            let record = self.fleet_wrap_record(tx)?;
            let mut wraps = Vec::new();
            for member_id in members.iter().filter(|id| **id != myself) {
                let public = peers.get(member_id.as_str()).ok_or(FleetError::MembersMismatch)?;
                wraps.push(FleetMemberWrap { member_id: member_id.clone(),
                    wrap: make_wrap(&record, &myself, member_id, public.as_slice(), &plaintext)? });
            }
            let blob = seal_epoch(&self.key, &fleet, epoch, key.as_ref())?;
            tx.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, mint_id, state, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7)",
                rusqlite::params![fleet, epoch, blob, myself, serde_json::to_string(&members).map_err(|_| FleetError::StoreError)?, mint_id, now_ms()])?;
            audit_fleet(tx, &self.audit_key, AuditOp::FleetEpochMint)?;
            Ok(FleetMint { epoch, mint_id, wraps })
        })
    }

    pub fn fleet_epoch_commit(
        &self,
        epoch: u32,
        mint_id: &str,
    ) -> Result<FleetTransition, FleetError> {
        check_mint_id(epoch, mint_id)?;
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            let myself = self_member(tx)?;
            let removed = removals(tx, &fleet)?;
            let rows = rows(tx, &fleet)?;
            let row = rows
                .iter()
                .find(|r| r.epoch == epoch && r.mint_id.as_deref() == Some(mint_id))
                .ok_or(FleetError::EpochNotPending)?;
            let result = FleetTransition {
                epoch,
                state: "current",
            };
            // A committed mint stays an idempotent success even after it retires.
            if row.state != "pending" {
                return Ok(result);
            }
            if !row.members.contains(&myself) || row.members.iter().any(|id| removed.contains(id)) {
                return Err(FleetError::MembersMismatch);
            }
            open_epoch(&self.key, &fleet, row)?;
            tx.execute(
                "UPDATE fleet_epochs SET state = 'retired' WHERE fleet = ?1 AND state = 'current'",
                [&fleet],
            )?;
            tx.execute(
                "UPDATE fleet_epochs SET state = 'current' WHERE fleet = ?1 AND epoch = ?2",
                rusqlite::params![fleet, epoch],
            )?;
            audit_fleet(tx, &self.audit_key, AuditOp::FleetEpochCommit)?;
            Ok(result)
        })
    }

    pub fn fleet_epoch_discard(
        &self,
        epoch: u32,
        mint_id: &str,
    ) -> Result<FleetTransition, FleetError> {
        check_mint_id(epoch, mint_id)?;
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            self_member(tx)?;
            removals(tx, &fleet)?;
            let result = FleetTransition {
                epoch,
                state: "discarded",
            };
            let discarded: Option<u32> = tx
                .query_row(
                    "SELECT epoch FROM fleet_discards WHERE mint_id = ?1",
                    [mint_id],
                    |r| r.get(0),
                )
                .optional()?;
            if discarded == Some(epoch) {
                return Ok(result);
            }
            let changed = tx.execute(
                "DELETE FROM fleet_epochs WHERE fleet = ?1 AND epoch = ?2 AND mint_id = ?3 AND state = 'pending'",
                rusqlite::params![fleet, epoch, mint_id],
            )?;
            if changed == 0 {
                return Err(FleetError::EpochNotPending);
            }
            tx.execute(
                "INSERT INTO fleet_discards (mint_id, epoch) VALUES (?1, ?2)",
                rusqlite::params![mint_id, epoch],
            )?;
            audit_fleet(tx, &self.audit_key, AuditOp::FleetEpochDiscard)?;
            Ok(result)
        })
    }

    /// Each newly observed pair gets a global receipt and a removal in the
    /// current fleet, with one audit row. A replay writes nothing.
    pub fn fleet_record_removals(
        &self,
        observations: &[FleetRemoval],
        observed_at_ms: i64,
    ) -> Result<usize, FleetError> {
        self.record_removal_observations(
            observations.iter().map(|item| (None, item)),
            observed_at_ms,
        )
    }

    /// Records Callosum tombstones with the fleet id captured for each pair.
    /// Counts new receipts even if the fleet no longer exists and cannot get a removal row.
    pub fn fleet_record_removals_captured(
        &self,
        observations: &[(&str, &FleetRemoval)],
        observed_at_ms: i64,
    ) -> Result<usize, FleetError> {
        self.record_removal_observations(
            observations
                .iter()
                .map(|&(fleet, item)| (Some(fleet), item)),
            observed_at_ms,
        )
    }

    fn record_removal_observations<'a>(
        &self,
        observations: impl Iterator<Item = (Option<&'a str>, &'a FleetRemoval)> + Clone,
        observed_at_ms: i64,
    ) -> Result<usize, FleetError> {
        if observations.clone().any(|(_, item)| {
            !crate::federation::valid_member_id(&item.member_id) || item.removal_id.is_empty()
        }) {
            return Err(FleetError::InvalidParams);
        }
        // A replay can skip taking the write lock. The receipt insert below
        // rechecks for pairs recorded between this read and the write.
        let all_recorded = self.fleet_read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM fleet_removal_receipts WHERE member_id = ?1 AND removal_id = ?2)",
            )?;
            for (_, item) in observations.clone() {
                if !stmt.query_row([&item.member_id, &item.removal_id], |r| r.get::<_, bool>(0))? {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if all_recorded {
            return Ok(0);
        }
        self.fleet_write(|tx| {
            let current = current_fleet(tx)?;
            let unnamed_named = if observations.clone().any(|(fleet, _)| fleet == Some("")) {
                read_fleet_setting(tx, UNNAMED_NAMED_SETTING)?
            } else {
                None
            };
            let mut count = 0;
            for (captured, item) in observations {
                let changed = tx.execute(
                    "INSERT OR IGNORE INTO fleet_removal_receipts (member_id, removal_id) VALUES (?1, ?2)",
                    rusqlite::params![item.member_id, item.removal_id],
                )?;
                if changed == 0 {
                    continue;
                }
                let fleet = match captured {
                    None => &current,
                    Some("") => unnamed_named.as_deref().unwrap_or(""),
                    Some(fleet) => fleet,
                };
                if fleet == current || fleet_has_rows(tx, fleet)? {
                    tx.execute(
                        "INSERT OR IGNORE INTO fleet_removals (fleet, member_id, removal_id, observed_at_ms) VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![fleet, item.member_id, item.removal_id, observed_at_ms],
                    )?;
                }
                append_audit_tx(tx, &self.audit_key, &AuditRecord {
                    op: AuditOp::FleetRemoval,
                    credential_id: None,
                    payload_hash: None,
                    actor: "vault".into(),
                    alarm: None,
                })?;
                count += 1;
            }
            Ok(count)
        })
    }

    /// End the removals of computers that are back in the account, so that they can hold the
    /// keys of the current fleet again. Each ends the named removal and the older ones of the
    /// same computer. A removal that only this vault knows as a newer one stays.
    ///
    /// The receipts stay and the named removal gets one, so that an old tombstone that
    /// Connected Devices sends again can't remove the computer once more. A held fleet keeps
    /// its removals, because it can belong to another account.
    pub fn fleet_end_removals(&self, returned: &[FleetRemoval]) -> Result<usize, FleetError> {
        if returned.iter().any(|item| {
            !crate::federation::valid_member_id(&item.member_id) || item.removal_id.is_empty()
        }) {
            return Err(FleetError::InvalidParams);
        }
        // Connected Devices repeats the list in every snapshot, so usually there is nothing
        // to write.
        let nothing_to_do = self.fleet_read(|conn| {
            let fleet = current_fleet(conn)?;
            for item in returned {
                if !has_removal_receipt(conn, item)?
                    || !ended_removals(conn, &fleet, item)?.is_empty()
                {
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        if nothing_to_do {
            return Ok(0);
        }
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            let mut count = 0;
            for item in returned {
                tx.execute(
                    "INSERT OR IGNORE INTO fleet_removal_receipts (member_id, removal_id) VALUES (?1, ?2)",
                    [&item.member_id, &item.removal_id],
                )?;
                for ended in ended_removals(tx, &fleet, item)? {
                    tx.execute(
                        "DELETE FROM fleet_removals WHERE fleet = ?1 AND member_id = ?2 AND removal_id = ?3",
                        [&fleet, &ended.member_id, &ended.removal_id],
                    )?;
                    audit_fleet(tx, &self.audit_key, AuditOp::FleetRemovalEnded)?;
                    count += 1;
                }
            }
            Ok(count)
        })
    }

    pub fn fleet_epoch_wrap_for(
        &self,
        member_id: &str,
        peers: &[FleetPeer],
    ) -> Result<FleetWrap, FleetError> {
        let peers = peers_map(peers)?;
        self.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            let myself = self_member(tx)?;
            let removed = removals(tx, &fleet)?;
            if member_id == myself || removed.contains(member_id) {
                return Err(FleetError::MembersMismatch);
            }
            let public = peers.get(member_id).ok_or(FleetError::MembersMismatch)?;
            let rows = rows(tx, &fleet)?;
            usable_current(&rows, &myself, &removed)?;
            let held: Vec<_> = rows.iter().filter(|r| r.state != "pending").collect();
            let mut keys = Vec::new();
            for row in &held {
                let mut members: BTreeSet<_> = row.members.iter().cloned().collect();
                members.insert(member_id.to_owned());
                if members.len() > MAX_HOLDERS {
                    return Err(FleetError::EpochCapacity);
                }
                keys.push(WrapKey {
                    epoch: row.epoch,
                    key: encode(&open_epoch(&self.key, &fleet, row)?),
                    members: members.into_iter().collect(),
                    minter: row.minter.clone(),
                });
            }
            let plaintext = WrapPlaintext {
                keys,
                kind: "join".into(),
                v: WRAP_DOMAIN.into(),
            };
            let record = self.fleet_wrap_record(tx)?;
            let wrap = make_wrap(&record, &myself, member_id, public.as_slice(), &plaintext)?;
            for key in &plaintext.keys {
                tx.execute(
                    "UPDATE fleet_epochs SET members_json = ?3 WHERE fleet = ?1 AND epoch = ?2",
                    rusqlite::params![
                        fleet,
                        key.epoch,
                        serde_json::to_string(&key.members).map_err(|_| FleetError::StoreError)?
                    ],
                )?;
            }
            audit_fleet(tx, &self.audit_key, AuditOp::FleetEpochWrapFor)?;
            Ok(wrap)
        })
    }

    pub fn fleet_epoch_import(
        &self,
        wrap: &FleetWrap,
        peers: &[FleetPeer],
    ) -> Result<FleetImport, FleetError> {
        self.fleet_epoch_import_in(None, wrap, peers)
    }

    pub fn fleet_epoch_import_in(
        &self,
        fleet: Option<&str>,
        wrap: &FleetWrap,
        peers: &[FleetPeer],
    ) -> Result<FleetImport, FleetError> {
        let peers = peers_map(peers)?;
        let enc = decode(&wrap.enc, 32)?;
        let ct = decode(&wrap.ct, MAX_BYTES + 16)?;
        if enc.len() != 32 {
            return Err(FleetError::InvalidParams);
        }
        self.fleet_write(|tx| {
            let fleet = resolve_import_fleet(tx, fleet)?;
            let myself = self_member(tx)?;
            let removed = removals(tx, &fleet)?;
            let rows = rows(tx, &fleet)?;
            if rows.iter().any(|r| r.state == "pending") { return Err(FleetError::EpochPending); }
            if wrap.to != myself || removed.contains(&wrap.from) || wrap.v != WRAP_DOMAIN
                || !crate::federation::valid_member_id(&wrap.from) {
                return Err(FleetError::WrapRefused);
            }
            let public = peers.get(wrap.from.as_str()).ok_or(FleetError::WrapRefused)?;
            let record = self.fleet_wrap_record(tx)?;
            let pem = std::str::from_utf8(record.payload.expose()).map_err(|_| FleetError::EpochUnavailable)?;
            let plaintext = Zeroizing::new(crate::kem::open_auth(pem, public.as_slice(), &enc, &ct,
                &wrap_info(&wrap.from, &wrap.to), b"").map_err(|_| FleetError::WrapRefused)?);
            if plaintext.len() > MAX_BYTES { return Err(FleetError::WrapRefused); }
            let body: WrapPlaintext = serde_json::from_slice(&plaintext).map_err(|_| FleetError::WrapRefused)?;
            validate_wrap(&body, &wrap.from, &myself)?;
            let highest = body.keys.last().ok_or(FleetError::WrapRefused)?.epoch;
            if body.keys.last().expect("validated nonempty").members.iter().any(|id| removed.contains(id)) {
                return Err(FleetError::WrapRefused);
            }
            let previous_highest = rows.last().map_or(0, |r| r.epoch);
            if body.kind == "rotation" && highest <= previous_highest && !rows.iter().any(|r| r.epoch == highest) {
                return Err(FleetError::WrapRefused);
            }
            let mut new_epochs = Vec::new();
            let mut updates = Vec::new();
            for key in &body.keys {
                let secret = decode(&key.key, 32).map_err(|_| FleetError::WrapRefused)?;
                if let Some(row) = rows.iter().find(|r| r.epoch == key.epoch) {
                    use subtle::ConstantTimeEq;
                    if !bool::from(open_epoch(&self.key, &fleet, row)?.as_slice().ct_eq(secret.as_slice())) {
                        return Err(FleetError::WrapRefused);
                    }
                    let members: BTreeSet<_> = row.members.iter().chain(key.members.iter()).cloned().collect();
                    if members.len() > MAX_HOLDERS { return Err(FleetError::WrapRefused); }
                    let members: Vec<_> = members.into_iter().collect();
                    if members != row.members { updates.push((key.epoch, members)); }
                } else {
                    new_epochs.push(key.epoch);
                }
            }
            if rows.len() + new_epochs.len() > MAX_EPOCHS { return Err(FleetError::WrapRefused); }
            if new_epochs.is_empty() && updates.is_empty() {
                return Ok(FleetImport { epochs: new_epochs, already_held: true });
            }
            for key in &body.keys {
                if new_epochs.contains(&key.epoch) {
                    let secret = decode(&key.key, 32).map_err(|_| FleetError::WrapRefused)?;
                    let blob = seal_epoch(&self.key, &fleet, key.epoch, &secret)?;
                    tx.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, mint_id, state, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'retired', ?6)",
                        rusqlite::params![fleet, key.epoch, blob, key.minter, serde_json::to_string(&key.members).map_err(|_| FleetError::StoreError)?, now_ms()])?;
                }
            }
            for (epoch, members) in updates {
                tx.execute("UPDATE fleet_epochs SET members_json = ?3 WHERE fleet = ?1 AND epoch = ?2", rusqlite::params![fleet, epoch,
                    serde_json::to_string(&members).map_err(|_| FleetError::StoreError)?])?;
            }
            if highest > previous_highest {
                tx.execute("UPDATE fleet_epochs SET state = 'retired' WHERE fleet = ?1 AND state = 'current'", [&fleet])?;
                tx.execute("UPDATE fleet_epochs SET state = 'current' WHERE fleet = ?1 AND epoch = ?2", rusqlite::params![fleet, highest])?;
            }
            audit_fleet(tx, &self.audit_key, AuditOp::FleetEpochImport)?;
            Ok(FleetImport { already_held: new_epochs.is_empty(), epochs: new_epochs })
        })
    }
}

fn check_mint_id(epoch: u32, mint_id: &str) -> Result<(), FleetError> {
    if epoch == 0 || decode(mint_id, 16)?.len() != 16 {
        return Err(FleetError::InvalidParams);
    }
    Ok(())
}

fn generate_record_key() -> Result<String, FleetError> {
    use base64::Engine;
    let der = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| FleetError::StoreError)?;
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der.as_ref()));
    Ok(format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        encoded.as_str()
    ))
}

fn make_wrap(
    record: &VaultRecord,
    from: &str,
    to: &str,
    public: &[u8],
    body: &WrapPlaintext,
) -> Result<FleetWrap, FleetError> {
    let pem =
        std::str::from_utf8(record.payload.expose()).map_err(|_| FleetError::EpochUnavailable)?;
    let plaintext = Zeroizing::new(serde_json::to_vec(body).map_err(|_| FleetError::StoreError)?);
    let (enc, ct) = crate::kem::seal_fleet_auth(pem, public, &plaintext, &wrap_info(from, to))
        .map_err(|_| FleetError::StoreError)?;
    Ok(FleetWrap {
        ct: encode(&ct),
        enc: encode(&enc),
        from: from.into(),
        to: to.into(),
        v: WRAP_DOMAIN.into(),
    })
}

fn validate_wrap(body: &WrapPlaintext, from: &str, myself: &str) -> Result<(), FleetError> {
    if body.v != WRAP_DOMAIN
        || !matches!(body.kind.as_str(), "rotation" | "join")
        || body.keys.is_empty()
        || body.keys.len() > MAX_EPOCHS
        || body
            .keys
            .windows(2)
            .any(|pair| pair[0].epoch >= pair[1].epoch)
        || (body.kind == "rotation"
            && (body.keys.len() != 1
                || body.keys[0].minter != from
                || !body.keys[0].members.contains(&body.keys[0].minter)))
    {
        return Err(FleetError::WrapRefused);
    }
    for key in &body.keys {
        if key.epoch == 0
            || !valid_members(&key.members)
            || !key.members.iter().any(|id| id == myself)
            || !crate::federation::valid_member_id(&key.minter)
            || decode(&key.key, 32)
                .map_err(|_| FleetError::WrapRefused)?
                .len()
                != 32
        {
            return Err(FleetError::WrapRefused);
        }
    }
    Ok(())
}

pub(super) fn rotate_fleet_epochs_tx(
    tx: &rusqlite::Transaction<'_>,
    old_key: &MasterKey,
    new_key: &MasterKey,
) -> rusqlite::Result<()> {
    // Holders are historical facts. Re-sealing neither checks nor adds the vault's
    // current member id.
    let fleets = tx
        .prepare("SELECT DISTINCT fleet FROM fleet_epochs ORDER BY fleet")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for fleet in fleets {
        for row in
            rows(tx, &fleet).map_err(|e| rusqlite_err(&format!("fleet row metadata: {e:?}")))?
        {
            let secret = open_epoch(old_key, &fleet, &row)
                .map_err(|_| rusqlite_err(&format!("corrupt fleet epoch {}", row.epoch)))?;
            let blob = seal_epoch(new_key, &fleet, row.epoch, &secret)
                .map_err(|_| rusqlite_err("fleet re-seal failed"))?;
            tx.execute(
                "UPDATE fleet_epochs SET key = ?3 WHERE fleet = ?1 AND epoch = ?2",
                rusqlite::params![fleet, row.epoch, blob],
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;

    pub(super) fn id(n: usize) -> String {
        format!("fed-computer:{n:032x}")
    }

    pub(super) const FLEET_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    pub(super) const FLEET_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    pub(super) const FLEET_C: &str = "cccccccccccccccccccccccccccccccc";

    fn select_fleet(store: &EncryptedStore, fleet: &str) {
        store
            .fenced_write(|tx| federation_store::write_setting_tx(tx, CURRENT_FLEET_SETTING, fleet))
            .unwrap();
    }

    pub(super) fn set_self(store: &EncryptedStore, n: usize) {
        store
            .set_federation_self_member_audited(&id(n), AuditCtx::admin(AuditOp::FederationSelfSet))
            .unwrap();
    }
    pub(super) fn rig(label: &str, n: u8) -> (TestTempDir, EncryptedStore) {
        let (root, store) = taxonomy_tests::rig(label, n);
        set_self(&store, usize::from(n));
        store.ensure_fleet_keys(1).unwrap();
        (root, store)
    }
    fn peer(store: &EncryptedStore, n: usize) -> FleetPeer {
        let record = store
            .fleet_read(|conn| store.fleet_wrap_record(conn))
            .unwrap();
        let (public, _) =
            crate::kem::public_half(std::str::from_utf8(record.payload.expose()).unwrap()).unwrap();
        FleetPeer::new(id(n), public.try_into().unwrap()).unwrap()
    }
    pub(super) fn commit(
        store: &EncryptedStore,
        members: &[String],
        peers: &[FleetPeer],
    ) -> FleetMint {
        let mint = store.fleet_epoch_mint(members, peers).unwrap();
        store.fleet_epoch_commit(mint.epoch, &mint.mint_id).unwrap();
        mint
    }
    pub(super) fn opened(
        store: &EncryptedStore,
        sealed: &FleetSealed,
    ) -> Result<crate::secret::Secret<Vec<u8>>, FleetError> {
        store.fleet_epoch_open(
            FleetSealer::Entorhinal,
            sealed.epoch,
            &decode(&sealed.nonce, 24).unwrap(),
            &decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap(),
            b"context",
        )
    }
    pub(super) fn audit_len(store: &EncryptedStore) -> usize {
        store.read_audit(None).unwrap().len()
    }
    fn blobs(store: &EncryptedStore) -> Vec<(u32, Vec<u8>, Vec<String>)> {
        store
            .fleet_read(|conn| {
                Ok(rows(conn, &current_fleet(conn)?)?
                    .into_iter()
                    .map(|r| (r.epoch, r.blob, r.members))
                    .collect())
            })
            .unwrap()
    }
    fn seed(store: &EncryptedStore, epochs: usize, members: &[String]) {
        store.fleet_write(|tx| {
            let fleet = current_fleet(tx)?;
            for epoch in 1..=epochs as u32 {
                tx.execute("INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1)",
                    rusqlite::params![fleet, epoch, seal_epoch(&store.key, &fleet, epoch, &[42; 32])?, id(1),
                        serde_json::to_string(members).unwrap(), if epoch == epochs as u32 { "current" } else { "retired" }])?;
            }
            Ok(())
        }).unwrap();
    }

    pub(super) fn seed_held(
        store: &EncryptedStore,
        fleet: &str,
        epochs: usize,
        members: &[String],
    ) {
        let current = store.fleet_read(current_fleet).unwrap();
        assert_ne!(fleet, current);
        select_fleet(store, fleet);
        seed(store, epochs, members);
        select_fleet(store, &current);
    }

    pub(super) fn fleet_setting(store: &EncryptedStore, name: &str) -> Option<(String, i64)> {
        store
            .with_raw_conn(|conn| {
                conn.query_row(
                    "SELECT value, updated_at_ms FROM settings WHERE name = ?1",
                    [name],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
            })
            .unwrap()
    }

    #[test]
    fn confirmed_account_follows_only_named_groups_through_adoption_and_drop() {
        let (_root, store) = rig("confirmed-account-fleet", 1);
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let account = || store.fleet_list_for_callosum().unwrap().1;

        store.record_confirmed_account("fixture-account-a").unwrap();
        assert_eq!(account(), None, "an unnamed fleet doesn't keep a copy");
        commit(&store, &[id(1)], &[]);
        store.fleet_name_current(&a).unwrap();
        assert_eq!(account(), None);
        store.record_confirmed_account("fixture-account-a").unwrap();
        assert_eq!(account().as_deref(), Some("fixture-account-a"));

        seed_held(&store, &b, 1, &[id(1)]);
        assert!(store.fleet_adopt(&b).unwrap().adopted);
        assert_eq!(account(), None, "a different fleet starts without a copy");
        store.record_confirmed_account("fixture-account-b").unwrap();
        assert!(store.fleet_adopt(&a).unwrap().adopted);
        assert_eq!(account().as_deref(), Some("fixture-account-a"));

        assert!(store.fleet_drop(&b).unwrap().dropped);
        seed_held(&store, &b, 1, &[id(1)]);
        assert!(store.fleet_adopt(&b).unwrap().adopted);
        assert_eq!(account(), None, "reimport cannot recover a dropped copy");
    }

    pub(super) fn assert_no_fleet_write<T: std::fmt::Debug + PartialEq>(
        store: &EncryptedStore,
        expected: Result<T, FleetError>,
        action: impl FnOnce() -> Result<T, FleetError>,
    ) {
        let writes = store.subscribe_writes();
        let changes = || {
            store
                .with_raw_writer_mut(|conn| Ok(conn.total_changes()))
                .unwrap()
        };
        let before = changes();
        let audit = audit_len(store);
        assert_eq!(action(), expected);
        assert_eq!(changes(), before);
        assert_eq!(audit_len(store), audit);
        assert!(!writes.has_changed().unwrap());
    }

    pub(super) fn assert_fleet_audit(store: &EncryptedStore, before: usize, op: &str) {
        let audit = store.read_audit(None).unwrap();
        assert_eq!(audit.len(), before + 1);
        let entry = &audit[before];
        assert_eq!(entry.op, op);
        assert_eq!(entry.actor, "reserved:entorhinal");
        assert!(entry.credential_id.is_none());
        assert!(entry.payload_hash.is_none());
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    type StoredEpoch = (u32, Vec<u8>, String, String, Option<String>, String, i64);

    fn stored_epochs(store: &EncryptedStore, fleet: &str) -> Vec<StoredEpoch> {
        store
            .fleet_read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT epoch, key, minter, members_json, mint_id, state, created_at_ms
                     FROM fleet_epochs WHERE fleet = ?1 ORDER BY epoch",
                )?;
                let rows = stmt.query_map([fleet], |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                })?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .unwrap()
    }

    fn opened_in(store: &EncryptedStore, fleet: &str, record: &FleetSealed) -> FleetOpenResult {
        store.fleet_epoch_open_in(
            Some(fleet),
            FleetSealer::Entorhinal,
            record.epoch,
            &decode(&record.nonce, 24).unwrap(),
            &decode(&record.ciphertext, MAX_BYTES + 16).unwrap(),
            b"context",
        )
    }

    #[test]
    fn fleet_scoped_import_open_and_wrap_isolate_held_rows() {
        let (_a, a) = rig("fleet-scoped-a", 1);
        let (_b, b) = rig("fleet-scoped-b", 2);
        let (_c, c) = rig("fleet-scoped-c", 3);
        a.fleet_name_current(FLEET_A).unwrap();
        b.fleet_name_current(FLEET_B).unwrap();
        c.fleet_name_current(FLEET_B).unwrap();
        let to_b = [peer(&b, 2)];
        let from_a = [peer(&a, 1)];
        let to_c = [peer(&c, 3)];

        commit(&a, &[id(1)], &[]);
        commit(&b, &[id(2)], &[]);
        let seal = |store: &EncryptedStore, text: &[u8]| {
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", text)
                .unwrap()
        };
        let a1 = seal(&a, b"first from A");
        let b1 = seal(&b, b"first from B");
        let first = a.fleet_epoch_wrap_for(&id(2), &to_b).unwrap();
        let b_before = stored_epochs(&b, FLEET_B);
        assert_eq!(
            b.fleet_epoch_import_in(Some(FLEET_A), &first, &from_a)
                .unwrap()
                .epochs,
            [1]
        );
        assert!(stored_epochs(&b, FLEET_B) == b_before);

        let a_mint = commit(&a, &[id(1), id(2)], &to_b);
        let second = &a_mint.wraps[0].wrap;
        let b_pending = b.fleet_epoch_mint(&[id(2)], &[]).unwrap();
        let b_with_pending = stored_epochs(&b, FLEET_B);
        for fleet in [None, Some(FLEET_B)] {
            assert_no_fleet_write(&b, Err(FleetError::EpochPending), || {
                b.fleet_epoch_import_in(fleet, second, &from_a)
            });
        }
        assert_eq!(
            b.fleet_epoch_import_in(Some(FLEET_A), second, &from_a)
                .unwrap()
                .epochs,
            [2]
        );
        assert!(stored_epochs(&b, FLEET_B) == b_with_pending);
        b.fleet_epoch_discard(b_pending.epoch, &b_pending.mint_id)
            .unwrap();
        let a2 = seal(&a, b"second from A");
        let current = b.fleet_epoch_status().unwrap();
        assert_eq!(current.current, Some(1));
        assert_eq!(b.fleet_epoch_status_in(Some(FLEET_B)).unwrap(), current);
        let held = b.fleet_epoch_status_in(Some(FLEET_A)).unwrap();
        assert_eq!(held.current, Some(2));
        assert_eq!(held.held, [1, 2]);
        assert!(held.pending.is_none());

        assert_eq!(opened(&b, &b1).unwrap().expose(), b"first from B");
        assert_eq!(
            opened_in(&b, FLEET_B, &b1).unwrap().expose(),
            b"first from B"
        );
        assert_eq!(opened(&b, &a1).unwrap_err(), FleetError::EpochOpenFailed);
        assert_eq!(opened(&b, &a2).unwrap_err(), FleetError::EpochUnavailable);
        assert_eq!(
            opened_in(&b, FLEET_A, &a1).unwrap().expose(),
            b"first from A"
        );

        let records = [&a1, &a2];
        let parts = records.map(|r| {
            (
                decode(&r.nonce, 24).unwrap(),
                decode(&r.ciphertext, MAX_BYTES + 16).unwrap(),
            )
        });
        let items: Vec<_> = records
            .iter()
            .zip(&parts)
            .map(|(record, (nonce, ciphertext))| FleetOpenInput {
                epoch: record.epoch,
                nonce,
                ciphertext,
                aad: b"context",
            })
            .collect();
        let results = b
            .fleet_epoch_open_batch_in(Some(FLEET_A), FleetSealer::Entorhinal, &items)
            .unwrap();
        for (result, expected) in results
            .into_iter()
            .zip([b"first from A".as_slice(), b"second from A"])
        {
            assert_eq!(result.unwrap().expose(), expected);
        }

        let a_before = stored_epochs(&b, FLEET_A);
        let exported = b.fleet_epoch_wrap_for(&id(3), &to_c).unwrap();
        assert!(stored_epochs(&b, FLEET_A) == a_before);
        let from_b = [peer(&b, 2)];
        assert_eq!(
            c.fleet_epoch_import_in(Some(FLEET_B), &exported, &from_b)
                .unwrap()
                .epochs,
            [1]
        );
        assert_no_fleet_write(
            &c,
            Ok(FleetImport {
                already_held: true,
                epochs: vec![],
            }),
            || c.fleet_epoch_import(&exported, &from_b),
        );
        assert_eq!(opened(&c, &b1).unwrap().expose(), b"first from B");
        assert_eq!(opened(&c, &a1).unwrap_err(), FleetError::EpochOpenFailed);
        assert_eq!(opened(&c, &a2).unwrap_err(), FleetError::EpochUnavailable);

        a.fleet_epoch_wrap_for(&id(3), &to_c).unwrap();
        let added_member = a.fleet_epoch_wrap_for(&id(2), &to_b).unwrap();
        let before = audit_len(&b);
        let b_before = stored_epochs(&b, FLEET_B);
        let expected = FleetImport {
            already_held: true,
            epochs: vec![],
        };
        assert_eq!(
            b.fleet_epoch_import_in(Some(FLEET_A), &added_member, &from_a)
                .unwrap(),
            expected
        );
        assert_fleet_audit(&b, before, "fleet_epoch_import");
        let all_members = serde_json::to_string(&[id(1), id(2), id(3)]).unwrap();
        let a_after = stored_epochs(&b, FLEET_A);
        assert_eq!(a_after.len(), 2);
        assert!(a_after.iter().all(|epoch| epoch.3 == all_members));
        assert!(stored_epochs(&b, FLEET_B) == b_before);
        assert_no_fleet_write(&b, Ok(expected), || {
            b.fleet_epoch_import_in(Some(FLEET_A), &added_member, &from_a)
        });

        assert!(b.fleet_adopt(FLEET_A).unwrap().adopted);
        assert_eq!(opened(&b, &b1).unwrap_err(), FleetError::EpochOpenFailed);
        assert_eq!(
            opened_in(&b, FLEET_B, &b1).unwrap().expose(),
            b"first from B"
        );
    }

    #[test]
    fn fleet_scoped_refusals_precede_self_and_wrap_authentication() {
        let (_a, a) = rig("fleet-scoped-refusal-a", 1);
        let (_b, b) = taxonomy_tests::rig("fleet-scoped-refusal-b", 2);
        b.ensure_fleet_keys(1).unwrap();
        let from_a = [peer(&a, 1)];
        let first = id(1);
        let second = id(2);
        let b_public = peer(&b, 2);
        let (enc, ct) = crate::kem::seal_base(
            b_public.public_key(),
            b"unauthenticated",
            &wrap_info(&first, &second),
            b"",
        )
        .unwrap();
        let unauthentic = FleetWrap {
            from: first,
            to: second,
            enc: encode(&enc),
            ct: encode(&ct),
            v: WRAP_DOMAIN.into(),
        };
        assert_no_fleet_write(&b, Err(FleetError::Unnamed), || {
            b.fleet_epoch_import_in(Some(FLEET_A), &unauthentic, &from_a)
        });
        b.fleet_name_current(FLEET_B).unwrap();
        seed_held(&b, FLEET_A, 1, &[id(2)]);
        let item = FleetOpenInput {
            epoch: 1,
            nonce: &[0; 24],
            ciphertext: &[0; 16],
            aad: b"",
        };
        let sealer = FleetSealer::Entorhinal;
        assert_eq!(
            b.fleet_epoch_status_in(Some(FLEET_C)),
            Err(FleetError::NotHeld)
        );
        assert_eq!(
            b.fleet_epoch_status_in(Some(FLEET_A)).unwrap().current,
            Some(1)
        );
        for (fleet, expected) in [
            (Some(FLEET_C), FleetError::NotHeld),
            (Some(FLEET_A), FleetError::EpochUnavailable),
        ] {
            assert_eq!(
                b.fleet_epoch_open_in(
                    fleet,
                    sealer,
                    item.epoch,
                    item.nonce,
                    item.ciphertext,
                    item.aad
                )
                .unwrap_err(),
                expected
            );
            assert_eq!(
                b.fleet_epoch_open_batch_in(fleet, sealer, std::slice::from_ref(&item))
                    .unwrap_err(),
                expected
            );
        }
        assert_no_fleet_write(&b, Err(FleetError::EpochCapacity), || {
            b.fleet_epoch_import_in(Some(FLEET_C), &unauthentic, &from_a)
        });
        set_self(&b, 2);
        for (fleet, expected) in [
            (FLEET_C, FleetError::EpochCapacity),
            (FLEET_A, FleetError::WrapRefused),
        ] {
            assert_no_fleet_write(&b, Err(expected), || {
                b.fleet_epoch_import_in(Some(fleet), &unauthentic, &from_a)
            });
        }
        let mut malformed = unauthentic;
        malformed.enc.clear();
        assert_no_fleet_write(&b, Err(FleetError::InvalidParams), || {
            b.fleet_epoch_import_in(Some(FLEET_C), &malformed, &from_a)
        });
    }

    fn tombstone(member: usize, event: &str) -> FleetRemoval {
        FleetRemoval {
            member_id: id(member),
            removal_id: event.into(),
        }
    }

    fn stored_removals(store: &EncryptedStore, fleet: &str) -> Vec<(String, String, i64)> {
        store
            .fleet_read(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT member_id, removal_id, observed_at_ms FROM fleet_removals
                 WHERE fleet = ?1 ORDER BY member_id, removal_id",
                )?;
                let rows = stmt.query_map([fleet], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .unwrap()
    }

    fn assert_removal_audits(store: &EncryptedStore, before: usize, added: usize) {
        let audit = store.read_audit(None).unwrap();
        assert_eq!(audit.len(), before + added);
        for entry in &audit[before..] {
            assert_eq!(entry.op, "fleet_removal");
            assert_eq!(entry.actor, "vault");
            assert!(entry.credential_id.is_none());
            assert!(entry.payload_hash.is_none());
        }
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    /// Computer 2 leaves the account and comes back. Computer 1 rotated the key meanwhile.
    #[test]
    fn fleet_ended_removal_lets_the_computer_hold_the_current_key_again() {
        let (_a, a) = rig("fleet-return-a", 1);
        let (_b, b) = rig("fleet-return-b", 2);
        for store in [&a, &b] {
            store.fleet_name_current(FLEET_A).unwrap();
        }
        seed(&a, 1, &[id(1)]);
        let (to_b, from_a) = ([peer(&b, 2)], [peer(&a, 1)]);
        let wrap = a.fleet_epoch_wrap_for(&id(2), &to_b).unwrap();
        b.fleet_epoch_import(&wrap, &from_a).unwrap();
        a.fleet_record_removals(&[tombstone(2, "200:2:1")], 5)
            .unwrap();
        let minted = a.fleet_epoch_mint(&[id(1)], &to_b).unwrap();
        a.fleet_epoch_commit(minted.epoch, &minted.mint_id).unwrap();
        let sealed = a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .unwrap();
        assert_eq!(
            a.fleet_epoch_wrap_for(&id(2), &to_b).unwrap_err(),
            FleetError::MembersMismatch
        );

        let before = audit_len(&a);
        assert_eq!(a.fleet_end_removals(&[tombstone(2, "200:2:1")]), Ok(1));
        let audit = a.read_audit(None).unwrap();
        assert_eq!(audit.len(), before + 1);
        assert_eq!(audit[before].op, "fleet_removal_ended");
        assert_eq!(a.verify_audit_chain().unwrap(), None);
        let wrap = a.fleet_epoch_wrap_for(&id(2), &to_b).unwrap();
        assert_eq!(b.fleet_epoch_import(&wrap, &from_a).unwrap().epochs, [2]);
        let opened = b.fleet_epoch_open(
            FleetSealer::Entorhinal,
            sealed.epoch,
            &decode(&sealed.nonce, 24).unwrap(),
            &decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap(),
            b"context",
        );
        assert_eq!(opened.unwrap().expose().as_slice(), b"record");
    }

    #[test]
    fn fleet_end_removals_covers_older_ones_and_keeps_newer_foreign_and_held_ones() {
        let (_b, b) = rig("fleet-return-scope", 1);
        b.fleet_name_current(FLEET_A).unwrap();
        seed(&b, 1, &[id(1)]);
        seed_held(&b, FLEET_B, 1, &[id(1)]);
        let held = tombstone(3, "100:1:1");
        b.fleet_record_removals_captured(&[(FLEET_B, &held)], 1)
            .unwrap();
        b.fleet_record_removals(
            &[
                tombstone(3, "110:1:1"),
                tombstone(3, "120:2:1"),
                tombstone(3, "130:3:1"),
                tombstone(3, "opaque"),
                tombstone(4, "90:1:1"),
            ],
            2,
        )
        .unwrap();
        // The vault never saw 125. Numbers are compared, not text: 1000 is later than 125.
        b.fleet_record_removals(&[tombstone(3, "1000:4:1")], 3)
            .unwrap();
        let returned = [tombstone(3, "125:2:2")];
        assert_eq!(b.fleet_end_removals(&returned), Ok(2));
        let left = |fleet| -> Vec<_> {
            stored_removals(&b, fleet)
                .into_iter()
                .map(|(_, removal_id, _)| removal_id)
                .collect()
        };
        assert_eq!(left(FLEET_A), ["1000:4:1", "130:3:1", "opaque", "90:1:1"]);
        assert_eq!(left(FLEET_B), ["100:1:1"]);

        assert_no_fleet_write(&b, Ok(0), || b.fleet_end_removals(&returned));
        // Neither an ended removal nor the one that the vault never saw comes back.
        for repeated in ["120:2:1", "125:2:2"] {
            assert_no_fleet_write(&b, Ok(0), || {
                b.fleet_record_removals(&[tombstone(3, repeated)], 4)
            });
        }
        assert_eq!(b.fleet_end_removals(&[tombstone(3, "opaque")]), Ok(1));
        assert_eq!(
            b.fleet_record_removals(&[tombstone(3, "2000:5:1")], 5),
            Ok(1)
        );
        assert_no_fleet_write(&b, Err(FleetError::InvalidParams), || {
            b.fleet_end_removals(&[tombstone(3, "")])
        });
    }

    #[test]
    fn fleet_scoped_removal_replay_stays_recorded_after_adopt_drop_and_reimport() {
        let (_source, source) = rig("fleet-reimport-source", 1);
        let (_b, b) = rig("fleet-reimport-recipient", 2);
        source.fleet_name_current(FLEET_B).unwrap();
        seed(&source, 1, &[id(1), id(3)]);
        let from_source = [peer(&source, 1)];
        let wrap = source.fleet_epoch_wrap_for(&id(2), &[peer(&b, 2)]).unwrap();
        b.fleet_name_current(FLEET_B).unwrap();
        b.fleet_epoch_import(&wrap, &from_source).unwrap();
        seed_held(&b, FLEET_A, 1, &[id(2), id(3), id(4)]);
        let c = tombstone(3, "removed-c");
        let d = tombstone(4, "removed-d");
        let before = audit_len(&b);
        assert_eq!(
            b.fleet_record_removals_captured(&[(FLEET_B, &c)], 17),
            Ok(1)
        );
        assert_removal_audits(&b, before, 1);
        assert!(b.fleet_adopt(FLEET_A).unwrap().adopted);
        assert_eq!(
            b.fleet_epoch_status_in(Some(FLEET_B))
                .unwrap()
                .sealing_blocked_by,
            [id(3)]
        );
        assert!(b
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .is_ok());
        assert_no_fleet_write(&b, Err(FleetError::WrapRefused), || {
            b.fleet_epoch_import_in(Some(FLEET_B), &wrap, &from_source)
        });

        let snapshot = [(FLEET_A, &c), (FLEET_A, &d)];
        let before = audit_len(&b);
        assert_eq!(b.fleet_record_removals_captured(&snapshot, 19), Ok(1));
        assert_removal_audits(&b, before, 1);
        assert_eq!(
            stored_removals(&b, FLEET_A),
            [(id(4), "removed-d".into(), 19)]
        );
        assert_eq!(
            stored_removals(&b, FLEET_B),
            [(id(3), "removed-c".into(), 17)]
        );
        assert_eq!(b.fleet_epoch_status().unwrap().sealing_blocked_by, [id(4)]);
        assert_eq!(
            b.fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_no_fleet_write(&b, Ok(0), || {
            b.fleet_record_removals_captured(&snapshot, 21)
        });

        assert!(b.fleet_drop(FLEET_B).unwrap().dropped);
        assert_no_fleet_write(&b, Ok(0), || {
            b.fleet_record_removals_captured(&snapshot, 23)
        });
        assert_eq!(
            b.fleet_epoch_import_in(Some(FLEET_B), &wrap, &from_source)
                .unwrap()
                .epochs,
            [1]
        );
        assert_no_fleet_write(&b, Ok(0), || {
            b.fleet_record_removals_captured(&[(FLEET_B, &c)], 25)
        });
        assert!(stored_removals(&b, FLEET_B).is_empty());
        assert!(b
            .fleet_epoch_status_in(Some(FLEET_B))
            .unwrap()
            .sealing_blocked_by
            .is_empty());
    }

    #[test]
    fn fleet_scoped_removal_snapshot_is_atomic_across_captured_fleets() {
        let (_b, b) = rig("fleet-removal-batch", 2);
        b.fleet_name_current(FLEET_B).unwrap();
        commit(&b, &[id(2)], &[]);
        seed_held(&b, FLEET_A, 1, &[id(2)]);
        let c = tombstone(3, "captured-before-adopt");
        let d = tombstone(4, "captured-after-adopt");
        let earlier = b.fleet_current_id().unwrap();
        assert_eq!(earlier, FLEET_B);
        fails_atomically(&b, || {
            b.fleet_record_removals_captured(&[(&earlier, &c)], 1)
        });
        assert!(b.fleet_adopt(FLEET_A).unwrap().adopted);
        let later = b.fleet_current_id().unwrap();
        assert_eq!(later, FLEET_A);
        let snapshot = [(earlier.as_str(), &c), (later.as_str(), &d)];

        b.fenced_write(|tx| tx.execute_batch(
            "CREATE TRIGGER fail_second_removal_audit BEFORE INSERT ON audit_log
             WHEN NEW.op = 'fleet_removal' AND (SELECT count(*) FROM audit_log WHERE op = 'fleet_removal') = 1
             BEGIN SELECT RAISE(ABORT, 'second removal audit fault'); END;",
        )).unwrap();
        let writes = b.subscribe_writes();
        let before = b.read_audit(None).unwrap();
        assert_eq!(
            b.fleet_record_removals_captured(&snapshot, 2),
            Err(FleetError::StoreError)
        );
        assert!(!writes.has_changed().unwrap());
        assert!(stored_removals(&b, FLEET_A).is_empty());
        assert!(stored_removals(&b, FLEET_B).is_empty());
        assert_eq!(b.read_audit(None).unwrap(), before);
        b.fleet_read(|conn| {
            assert_eq!(
                conn.query_row("SELECT count(*) FROM fleet_removal_receipts", [], |r| r
                    .get::<_, i64>(0))?,
                0
            );
            Ok(())
        })
        .unwrap();
        b.fenced_write(|tx| tx.execute_batch("DROP TRIGGER fail_second_removal_audit;"))
            .unwrap();

        assert_eq!(b.fleet_record_removals_captured(&snapshot, 3), Ok(2));
        assert_eq!(
            stored_removals(&b, FLEET_B),
            [(id(3), "captured-before-adopt".into(), 3)]
        );
        assert_eq!(
            stored_removals(&b, FLEET_A),
            [(id(4), "captured-after-adopt".into(), 3)]
        );
        assert_removal_audits(&b, before.len(), 2);
        assert_no_fleet_write(&b, Ok(0), || b.fleet_record_removals_captured(&snapshot, 4));
    }

    #[test]
    fn fleet_scoped_removal_captured_unnamed_follows_naming_but_not_adopt_or_drop() {
        let (_b, b) = rig("fleet-removal-unnamed", 2);
        let captured = b.fleet_current_id().unwrap();
        assert!(captured.is_empty());
        b.fleet_name_current(FLEET_B).unwrap();
        let c = tombstone(3, "preserve-time");
        b.fenced_write(|tx| tx.execute(
            "INSERT INTO fleet_removals (fleet, member_id, removal_id, observed_at_ms) VALUES (?1, ?2, ?3, 5)",
            rusqlite::params![FLEET_B, c.member_id, c.removal_id],
        )).unwrap();
        let before = audit_len(&b);
        assert_eq!(
            b.fleet_record_removals_captured(&[(&captured, &c)], 10),
            Ok(1)
        );
        assert_eq!(
            stored_removals(&b, FLEET_B),
            [(id(3), "preserve-time".into(), 5)]
        );
        assert!(stored_removals(&b, "").is_empty());
        assert_removal_audits(&b, before, 1);

        seed_held(&b, FLEET_A, 1, &[id(2)]);
        assert!(b.fleet_adopt(FLEET_A).unwrap().adopted);
        let d = tombstone(4, "before-naming-and-adopt");
        let before = audit_len(&b);
        assert_eq!(
            b.fleet_record_removals_captured(&[(&captured, &d)], 12),
            Ok(1)
        );
        assert_eq!(
            stored_removals(&b, FLEET_B),
            [
                (id(3), "preserve-time".into(), 5),
                (id(4), "before-naming-and-adopt".into(), 12),
            ]
        );
        assert!(stored_removals(&b, FLEET_A).is_empty());
        assert_removal_audits(&b, before, 1);

        assert!(b.fleet_drop(FLEET_B).unwrap().dropped);
        let e = tombstone(5, "before-naming-and-drop");
        let before = audit_len(&b);
        assert_eq!(
            b.fleet_record_removals_captured(&[(&captured, &e)], 14),
            Ok(1)
        );
        assert_removal_audits(&b, before, 1);
        for fleet in ["", FLEET_A, FLEET_B] {
            assert!(stored_removals(&b, fleet).is_empty());
        }
        assert_eq!(b.fleet_list().unwrap().fleets.len(), 1);
        assert_no_fleet_write(&b, Ok(0), || {
            b.fleet_record_removals_captured(&[(FLEET_A, &e)], 15)
        });
    }

    #[test]
    fn fleet_lifecycle_naming_preserves_history_and_pending_mints() {
        let (_root, store) = rig("fleet-name-history", 1);
        let members = [id(1)];
        commit(&store, &members, &[]);
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"pre-name")
            .unwrap();
        commit(&store, &members, &[]);
        let pending = store.fleet_epoch_mint(&members, &[]).unwrap();
        let list = store.fleet_list().unwrap();
        assert_eq!(list.current, None);
        assert_eq!(
            list.fleets,
            [FleetListEntry {
                fleet: None,
                current_epoch: Some(2),
                epochs: vec![1, 2]
            }]
        );

        let before = audit_len(&store);
        let writes = store.subscribe_writes();
        assert_eq!(
            store.fleet_name_current(FLEET_B),
            Ok(FleetNameCurrent {
                fleet: FLEET_B.into(),
                named: true
            })
        );
        assert!(writes.has_changed().unwrap());
        assert_fleet_audit(&store, before, "fleet_name_current");
        assert_eq!(opened(&store, &sealed).unwrap().expose(), b"pre-name");

        let named = fleet_setting(&store, UNNAMED_NAMED_SETTING);
        assert_eq!(
            named.as_ref().map(|(value, _)| value.as_str()),
            Some(FLEET_B)
        );
        assert_no_fleet_write(
            &store,
            Ok(FleetNameCurrent {
                fleet: FLEET_B.into(),
                named: false,
            }),
            || store.fleet_name_current(FLEET_B),
        );
        assert_eq!(fleet_setting(&store, UNNAMED_NAMED_SETTING), named);
        assert_no_fleet_write(&store, Err(FleetError::NameConflict), || {
            store.fleet_name_current(FLEET_A)
        });
        assert_eq!(fleet_setting(&store, UNNAMED_NAMED_SETTING), named);

        store
            .fleet_epoch_commit(pending.epoch, &pending.mint_id)
            .unwrap();
        let discarded = store.fleet_epoch_mint(&members, &[]).unwrap();
        store
            .fleet_epoch_discard(discarded.epoch, &discarded.mint_id)
            .unwrap();
        assert_eq!(
            store.fleet_list().unwrap(),
            FleetList {
                current: Some(FLEET_B.into()),
                fleets: vec![FleetListEntry {
                    fleet: Some(FLEET_B.into()),
                    current_epoch: Some(3),
                    epochs: vec![1, 2, 3]
                }],
            }
        );
    }

    #[test]
    fn fleet_lifecycle_names_an_empty_or_removal_only_vault_without_self() {
        let (_root, store) = taxonomy_tests::rig("fleet-name-empty", 1);
        let empty = |fleet| serde_json::json!({"current": fleet, "fleets": [{"fleet": fleet, "current_epoch": null, "epochs": []}]});
        assert_eq!(
            serde_json::to_value(store.fleet_list().unwrap()).unwrap(),
            empty(None)
        );
        assert!(store.fleet_name_current(FLEET_A).unwrap().named);
        assert_eq!(
            serde_json::to_value(store.fleet_list().unwrap()).unwrap(),
            empty(Some(FLEET_A))
        );

        let (_root, store) = taxonomy_tests::rig("fleet-name-removals", 1);
        let removals = [FleetRemoval {
            member_id: id(2),
            removal_id: "old-removal".into(),
        }];
        assert_eq!(store.fleet_record_removals(&removals, 42).unwrap(), 1);
        assert!(store.fleet_name_current(FLEET_B).unwrap().named);
        assert_eq!(
            serde_json::to_value(store.fleet_list().unwrap()).unwrap(),
            empty(Some(FLEET_B))
        );
        assert_no_fleet_write(&store, Ok(0), || store.fleet_record_removals(&removals, 43));
        let (fleet, observed_at) = store.with_raw_conn(|conn| conn.query_row(
            "SELECT fleet, observed_at_ms FROM fleet_removals WHERE member_id = ?1 AND removal_id = ?2",
            [&removals[0].member_id, &removals[0].removal_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )).unwrap();
        assert_eq!((fleet.as_str(), observed_at), (FLEET_B, 42));
    }

    #[test]
    fn fleet_lifecycle_ignored_receipt_insert_replay_changes_no_rows() {
        let (_root, store) = rig("fleet-ignored-receipt", 1);
        let removal = FleetRemoval {
            member_id: id(2),
            removal_id: "receipt".into(),
        };
        assert_eq!(
            store
                .fleet_record_removals(std::slice::from_ref(&removal), 1)
                .unwrap(),
            1
        );
        // Exercise the write path as if a receipt appeared after the replay's read check.
        assert_no_fleet_write(&store, Ok(0), || {
            store.fleet_write(|tx| {
                Ok(tx.execute(
            "INSERT OR IGNORE INTO fleet_removal_receipts (member_id, removal_id) VALUES (?1, ?2)",
            [&removal.member_id, &removal.removal_id],
        )?)
            })
        });
    }

    #[test]
    fn fleet_lifecycle_adopt_guards_are_ordered_before_self_and_membership() {
        let (_root, store) = rig("fleet-adopt-guards", 1);
        seed_held(&store, FLEET_A, 1, &[id(2)]);
        assert_no_fleet_write(&store, Err(FleetError::Unnamed), || {
            store.fleet_adopt(FLEET_A)
        });
        assert_no_fleet_write(&store, Err(FleetError::NameConflict), || {
            store.fleet_name_current(FLEET_A)
        });
        assert_eq!(fleet_setting(&store, UNNAMED_NAMED_SETTING), None);

        assert!(store.fleet_name_current(FLEET_B).unwrap().named);
        let pending = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        assert_no_fleet_write(&store, Err(FleetError::NotHeld), || {
            store.fleet_adopt(FLEET_C)
        });
        assert_no_fleet_write(&store, Err(FleetError::EpochPending), || {
            store.fleet_adopt(FLEET_A)
        });
        store
            .fleet_epoch_discard(pending.epoch, &pending.mint_id)
            .unwrap();

        assert_no_fleet_write(&store, Err(FleetError::MembersMismatch), || {
            store.fleet_adopt(FLEET_A)
        });
        let members = serde_json::to_string(&[id(1), id(2)]).unwrap();
        store
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE fleet_epochs SET members_json = ?1 WHERE fleet = ?2",
                    [&members, FLEET_A],
                )
            })
            .unwrap();
        store
            .fenced_write(|tx| {
                tx.execute(
                    "DELETE FROM settings WHERE name = ?1",
                    [crate::federation::SELF_MEMBER_SETTING],
                )
            })
            .unwrap();
        assert_no_fleet_write(&store, Err(FleetError::MembersMismatch), || {
            store.fleet_adopt(FLEET_A)
        });
        assert_no_fleet_write(
            &store,
            Ok(FleetAdopt {
                fleet: FLEET_B.into(),
                adopted: false,
            }),
            || store.fleet_adopt(FLEET_B),
        );

        set_self(&store, 1);
        select_fleet(&store, FLEET_A);
        store
            .fleet_record_removals(
                &[FleetRemoval {
                    member_id: id(2),
                    removal_id: "target-removed".into(),
                }],
                1,
            )
            .unwrap();
        select_fleet(&store, FLEET_B);
        assert_no_fleet_write(&store, Err(FleetError::MembersMismatch), || {
            store.fleet_adopt(FLEET_A)
        });
    }

    #[test]
    fn fleet_adoption_pauses_new_fleet_and_refuses_only_previous_open_intents() {
        let (_root, store) = rig("fleet-adopt-local-revokes", 1);
        assert!(store.fleet_name_current(FLEET_B).unwrap().named);
        seed(&store, 1, &[id(1)]);
        seed_held(&store, FLEET_A, 1, &[id(1)]);
        for (record_id, fleet, grant_id, state) in [
            ("unbuilt", FLEET_B, "grant-unbuilt", "unbuilt"),
            ("unsent", FLEET_B, "grant-unsent", "unsent"),
            ("accepted", FLEET_B, "grant-accepted", "accepted"),
            ("signed", FLEET_B, "grant-signed", "signed"),
            ("refused", FLEET_B, "grant-refused", "refused"),
            ("new-fleet", FLEET_A, "grant-new", "unsent"),
        ] {
            let built = matches!(state, "unsent" | "accepted" | "signed");
            store
                .fenced_write(|tx| {
                    tx.execute(
                        "INSERT INTO fleet_local_revoke_intents \
                         (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest) \
                         VALUES (?1, ?2, 'row', ?3, ?4, 1, ?5, ?6, ?7)",
                        rusqlite::params![
                            record_id,
                            grant_id,
                            fleet,
                            built.then_some("machine"),
                            state,
                            built.then_some(vec![1_u8]),
                            built.then_some("digest")
                        ],
                    )
                })
                .unwrap();
        }
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO fleet_local_removals (grant_id, row_key) \
                     VALUES ('grant-unbuilt', 'row')",
                    [],
                )
            })
            .unwrap();
        let state = |record_id: &str| {
            store
                .with_raw_conn(|conn| {
                    conn.query_row(
                        "SELECT state FROM fleet_local_revoke_intents WHERE record_id = ?1",
                        [record_id],
                        |row| row.get::<_, String>(0),
                    )
                })
                .unwrap()
        };
        let paused = || {
            store
                .with_raw_conn(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT fleet_id FROM fleet_paused_fleets \
                         WHERE paused = 1 ORDER BY fleet_id",
                    )?;
                    let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                    rows.collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };

        assert_no_fleet_write(
            &store,
            Ok(FleetAdopt {
                fleet: FLEET_B.into(),
                adopted: false,
            }),
            || store.fleet_adopt(FLEET_B),
        );
        assert_eq!(state("unbuilt"), "unbuilt");
        assert!(paused().is_empty());

        assert!(store.fleet_adopt(FLEET_A).unwrap().adopted);
        for record_id in ["unbuilt", "unsent", "accepted"] {
            assert_eq!(state(record_id), "refused");
        }
        assert_eq!(state("signed"), "signed");
        assert_eq!(state("refused"), "refused");
        assert_eq!(state("new-fleet"), "unsent");
        assert_eq!(paused(), [FLEET_A]);

        assert!(store.fleet_drop(FLEET_B).unwrap().dropped);
        seed_held(&store, FLEET_B, 1, &[id(1)]);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO fleet_local_revoke_intents \
                     (record_id, grant_id, row_key, fleet_id, machine_id, issued_at_ms, state, record, record_digest) \
                     VALUES ('re-adopt', 'grant-re-adopt', 'row', ?1, 'machine', 2, 'unsent', X'01', 'digest')",
                    [FLEET_A],
                )
            })
            .unwrap();
        assert!(store.fleet_adopt(FLEET_B).unwrap().adopted);
        assert_eq!(state("new-fleet"), "refused");
        assert_eq!(state("re-adopt"), "refused");
        assert_eq!(paused(), [FLEET_A, FLEET_B]);
        let removals = store
            .with_raw_conn(|conn| {
                conn.query_row("SELECT count(*) FROM fleet_local_removals", [], |row| {
                    row.get::<_, i64>(0)
                })
            })
            .unwrap();
        assert_eq!(removals, 1, "adoption must keep every local removal");
    }

    #[test]
    fn fleet_lifecycle_seal_batches_follow_adopt_and_retry_ignores_pending_mint() {
        let (_root, store) = rig("fleet-adopt-seal", 1);
        assert!(store.fleet_name_current(FLEET_B).unwrap().named);
        commit(&store, &[id(1)], &[]);
        seed_held(&store, FLEET_A, 2, &[id(1)]);
        let removals = [FleetRemoval {
            member_id: id(2),
            removal_id: "old-fleet-removal".into(),
        }];
        store.fleet_record_removals(&removals, 1).unwrap();
        let list = store.fleet_list().unwrap();
        assert_eq!(list.current.as_deref(), Some(FLEET_B));
        assert_eq!(
            list.fleets,
            [
                FleetListEntry {
                    fleet: Some(FLEET_B.into()),
                    current_epoch: Some(1),
                    epochs: vec![1]
                },
                FleetListEntry {
                    fleet: Some(FLEET_A.into()),
                    current_epoch: Some(2),
                    epochs: vec![1, 2]
                },
            ]
        );

        let batch = |epoch: u32| {
            let items =
                [b"first".as_slice(), b"second".as_slice()].map(|plaintext| FleetSealInput {
                    aad: b"context",
                    plaintext,
                });
            let sealed = store
                .fleet_epoch_seal_batch(FleetSealer::Entorhinal, &items)
                .unwrap();
            assert_eq!(sealed.len(), items.len());
            for (record, input) in sealed.iter().zip(items) {
                assert_eq!(record.epoch, epoch);
                assert_eq!(opened(&store, record).unwrap().expose(), input.plaintext);
            }
        };
        batch(1);
        let before = audit_len(&store);
        let named = fleet_setting(&store, UNNAMED_NAMED_SETTING);
        assert_eq!(
            store.fleet_adopt(FLEET_A),
            Ok(FleetAdopt {
                fleet: FLEET_A.into(),
                adopted: true
            })
        );
        assert_fleet_audit(&store, before, "fleet_adopt");
        assert_eq!(fleet_setting(&store, UNNAMED_NAMED_SETTING), named);
        batch(2);

        let pending = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        assert_no_fleet_write(
            &store,
            Ok(FleetAdopt {
                fleet: FLEET_A.into(),
                adopted: false,
            }),
            || store.fleet_adopt(FLEET_A),
        );
        assert_eq!(
            store.fleet_epoch_status().unwrap().pending.unwrap().mint_id,
            pending.mint_id
        );
        assert_no_fleet_write(&store, Err(FleetError::IsCurrent), || {
            store.fleet_drop(FLEET_A)
        });
        let before = audit_len(&store);
        assert_eq!(
            store.fleet_drop(FLEET_B),
            Ok(FleetDrop {
                fleet: FLEET_B.into(),
                dropped: true
            })
        );
        assert_fleet_audit(&store, before, "fleet_drop");
        assert_eq!(
            store.fleet_list().unwrap().fleets,
            [FleetListEntry {
                fleet: Some(FLEET_A.into()),
                current_epoch: Some(2),
                epochs: vec![1, 2]
            },]
        );
        assert_no_fleet_write(&store, Ok(0), || store.fleet_record_removals(&removals, 2));
    }

    #[test]
    fn fleet_lifecycle_drop_distinguishes_empty_and_removal_only_former_fleets() {
        for has_removal in [false, true] {
            let (_root, store) = rig("fleet-drop-former", 1);
            assert!(store.fleet_name_current(FLEET_B).unwrap().named);
            if has_removal {
                store
                    .fleet_record_removals(
                        &[FleetRemoval {
                            member_id: id(2),
                            removal_id: "only-row".into(),
                        }],
                        1,
                    )
                    .unwrap();
            }
            seed_held(&store, FLEET_A, 1, &[id(1)]);
            assert!(store.fleet_adopt(FLEET_A).unwrap().adopted);
            let refusal = if has_removal {
                FleetError::MembersMismatch
            } else {
                FleetError::NotHeld
            };
            assert_no_fleet_write(&store, Err(refusal), || store.fleet_adopt(FLEET_B));
            store
                .fenced_write(|tx| {
                    tx.execute(
                        "DELETE FROM settings WHERE name = ?1",
                        [crate::federation::SELF_MEMBER_SETTING],
                    )
                })
                .unwrap();
            let list = store.fleet_list().unwrap();
            assert_eq!(list.current.as_deref(), Some(FLEET_A));
            assert_eq!(list.fleets.len(), if has_removal { 2 } else { 1 });
            if has_removal {
                assert_eq!(
                    list.fleets[1],
                    FleetListEntry {
                        fleet: Some(FLEET_B.into()),
                        current_epoch: None,
                        epochs: vec![]
                    }
                );
                let before = audit_len(&store);
                assert!(store.fleet_drop(FLEET_B).unwrap().dropped);
                assert_fleet_audit(&store, before, "fleet_drop");
            }
            assert_no_fleet_write(
                &store,
                Ok(FleetDrop {
                    fleet: FLEET_B.into(),
                    dropped: false,
                }),
                || store.fleet_drop(FLEET_B),
            );
            assert_eq!(store.fleet_list().unwrap().fleets.len(), 1);
        }
    }

    #[test]
    fn fleet_lifecycle_retained_epoch_capacity_is_per_fleet() {
        let (_root, store) = rig("fleet-lifecycle-capacity", 1);
        assert!(store.fleet_name_current(FLEET_B).unwrap().named);
        seed_held(&store, FLEET_A, MAX_EPOCHS, &[id(1)]);
        assert_eq!(commit(&store, &[id(1)], &[]).epoch, 1);
        assert!(store.fleet_adopt(FLEET_A).unwrap().adopted);
        assert_no_fleet_write(&store, Err(FleetError::EpochCapacity), || {
            store.fleet_epoch_mint(&[id(1)], &[]).map(|_| ())
        });
        assert_eq!(store.fleet_list().unwrap().fleets.len(), 2);
    }

    #[test]
    fn fleet_startup_is_create_only_and_audited_once_per_key() {
        let (_root, store) = rig("fleet-startup", 1);
        let before = store.list_meta().unwrap();
        let bus_before: Vec<_> = crate::signing::BUS_SIGNING_KEY_IDS
            .into_iter()
            .map(|id| {
                let record = store.get(id).unwrap();
                assert_eq!(record.kind, CredentialKind::SigningKey);
                assert!(!record.audit_each_signature);
                assert!(!record.operator_sign);
                crate::signing::public_key_ed25519(
                    std::str::from_utf8(record.payload.expose()).unwrap(),
                )
                .unwrap()
            })
            .collect();
        let count = audit_len(&store);
        store.ensure_fleet_keys(2).unwrap();
        assert_eq!(store.list_meta().unwrap(), before);
        assert_eq!(audit_len(&store), count);
        let audit = store.read_audit(None).unwrap();
        assert_eq!(
            audit.iter().filter(|a| a.op == "fleet_key_create").count(),
            8
        );
        for (id, public) in crate::signing::BUS_SIGNING_KEY_IDS
            .into_iter()
            .zip(bus_before)
        {
            let record = store.get(id).unwrap();
            assert_eq!(
                crate::signing::public_key_ed25519(
                    std::str::from_utf8(record.payload.expose()).unwrap()
                )
                .unwrap(),
                public
            );
            assert_eq!(audit.iter().filter(|a| a.op == "fleet_key_create" && a.credential_id.as_deref() == Some(id)).count(), 1);
        }
        assert!(audit
            .iter()
            .filter(|a| a.op == "fleet_key_create")
            .all(|a| a.actor == "vault" && a.payload_hash.is_none()));
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn fleet_removal_without_self_is_durable_and_still_blocks_later_use() {
        let (_root, store) = taxonomy_tests::rig("fleet-removal-no-self", 1);
        store.ensure_fleet_keys(1).unwrap();
        let observations = [FleetRemoval {
            member_id: id(2),
            removal_id: "opaque-removal".into(),
        }];
        let before = audit_len(&store);
        assert_eq!(store.fleet_record_removals(&observations, 1).unwrap(), 1);
        assert_eq!(store.fleet_record_removals(&observations, 2).unwrap(), 0);
        assert_eq!(audit_len(&store), before + 1);
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"x")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_eq!(
            store.fleet_epoch_mint(&[id(1)], &[]).unwrap_err(),
            FleetError::EpochUnavailable
        );
        set_self(&store, 1);
        seed(&store, 1, &[id(1), id(2)]);
        assert_eq!(
            store.fleet_epoch_status().unwrap().sealing_blocked_by,
            vec![id(2)]
        );
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"x")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        let (_other_root, other) = rig("fleet-removal-no-self-peer", 2);
        assert_eq!(
            store
                .fleet_epoch_mint(&[id(1), id(2)], &[peer(&other, 2)])
                .unwrap_err(),
            FleetError::MembersMismatch
        );
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn fleet_epoch_binding_and_partial_indexes_refuse_copied_rows() {
        let (_root, store) = rig("fleet-binding", 1);
        commit(&store, &[id(1)], &[]);
        store.fleet_write(|tx| {
            tx.execute("INSERT INTO fleet_epochs SELECT fleet, 2, key, minter, members_json, NULL, 'retired', created_at_ms FROM fleet_epochs WHERE fleet = '' AND epoch = 1", [])?;
            Ok(())
        }).unwrap();
        assert_eq!(
            store
                .fleet_epoch_open(FleetSealer::Entorhinal, 2, &[0; 24], &[0; 16], b"")
                .unwrap_err(),
            FleetError::Corrupt { epoch: 2 }
        );
        assert!(store
            .fenced_write(|tx| tx.execute(
                "UPDATE fleet_epochs SET state = 'current' WHERE fleet = '' AND epoch = 2",
                []
            ))
            .is_err());
        store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        assert!(store.fenced_write(|tx| tx.execute("INSERT INTO fleet_epochs SELECT fleet, 4, key, minter, members_json, mint_id, 'pending', created_at_ms FROM fleet_epochs WHERE fleet = '' AND epoch = 1", [])).is_err());
        assert!(store
            .fenced_write(|tx| tx.execute("UPDATE fleet_epochs SET state = 'held'", []))
            .is_err());

        select_fleet(&store, FLEET_A);
        commit(&store, &[id(1)], &[]);
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"fleet A")
            .unwrap();
        assert_eq!(opened(&store, &sealed).unwrap().expose(), b"fleet A");
        store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        store.fleet_write(|tx| {
            // Both current and pending may coexist with the same epochs in another fleet.
            assert_eq!(tx.execute("INSERT INTO fleet_epochs SELECT ?1, epoch, key, minter, members_json, mint_id, state, created_at_ms FROM fleet_epochs WHERE fleet = ?2", [FLEET_B, FLEET_A])?, 2);
            for sql in [
                "INSERT INTO fleet_epochs (epoch, key, minter, members_json, state, created_at_ms) VALUES (9, x'00', '', '[]', 'retired', 1)",
                "INSERT INTO fleet_epochs (fleet, epoch, key, minter, members_json, state, created_at_ms) VALUES ('', NULL, x'00', '', '[]', 'retired', 1)",
            ] {
                let err = tx.execute(sql, []).unwrap_err();
                assert!(matches!(err, rusqlite::Error::SqliteFailure(code, _) if code.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL), "{err}");
            }
            Ok(())
        }).unwrap();
        select_fleet(&store, FLEET_B);
        assert_eq!(
            opened(&store, &sealed).unwrap_err(),
            FleetError::Corrupt { epoch: 1 }
        );
        select_fleet(&store, "");
        assert_eq!(store.fleet_epoch_status().unwrap().current, Some(1));
    }

    #[test]
    fn fleet_scope_migration_preserves_legacy_rows_keys_and_removal_receipts() {
        let (_root, sqlite) = taxonomy_tests::sqlite("fleet-scope-migrate", 1);
        migrate_through_for_test(&sqlite, REPEATED_AUTH_EVENTS_SCHEMA_VERSION).unwrap();
        let store = EncryptedStore::open(sqlite, MasterKey::from_bytes([1; 32])).unwrap();
        let legacy_key = [42; 32];
        let long_removal = "legacy".repeat(200);
        store.fenced_write(|tx| {
            federation_store::write_setting_tx(tx, crate::federation::SELF_MEMBER_SETTING, &id(1))?;
            for epoch in 1..=3u32 {
                let blob = envelope::seal(&store.key, &legacy_key, &RecordBinding {
                    credential_id: &format!("{STORE_DOMAIN}:{epoch}"),
                    record_version: u64::from(epoch),
                }).unwrap();
                tx.execute("INSERT INTO fleet_epochs (epoch, key, minter, members_json, mint_id, state, created_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![epoch, blob, id(1), format!("[ \"{}\" ]", id(1)),
                        (epoch == 1).then_some("old-mint"), if epoch == 3 { "current" } else { "retired" }, 100 + epoch])?;
            }
            tx.execute("INSERT INTO fleet_removals VALUES (?1, ?2, 61), (?1, 'short', 62), (?3, 'short', 63)",
                rusqlite::params![id(2), long_removal, id(3)])?;
            tx.execute("INSERT INTO fleet_discards VALUES ('discarded-mint', 4)", [])?;
            Ok(())
        }).unwrap();

        let snapshot = |sql: &str| {
            store
                .store
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(sql)?;
                    let count = stmt.column_count();
                    let rows = stmt
                        .query_map([], |row| {
                            (0..count)
                                .map(|i| row.get::<_, rusqlite::types::Value>(i))
                                .collect::<rusqlite::Result<Vec<_>>>()
                        })?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(rows)
                })
                .unwrap()
        };
        let epochs = "SELECT epoch, key, minter, members_json, mint_id, state, created_at_ms FROM fleet_epochs ORDER BY epoch";
        let removals = "SELECT member_id, removal_id, observed_at_ms FROM fleet_removals ORDER BY member_id, removal_id";
        let discards = "SELECT * FROM fleet_discards";
        let before = (snapshot(epochs), snapshot(removals), snapshot(discards));
        let legacy_records: Vec<_> = (1..=3)
            .map(|epoch| {
                let nonce = [epoch as u8; 24];
                let ciphertext = XChaCha20Poly1305::new_from_slice(&legacy_key)
                    .unwrap()
                    .encrypt(
                        XNonce::from_slice(&nonce),
                        Payload {
                            msg: b"legacy record",
                            aad: &record_aad(FleetSealer::Entorhinal, epoch, b"context"),
                        },
                    )
                    .unwrap();
                FleetSealed {
                    epoch,
                    nonce: encode(&nonce),
                    ciphertext: encode(&ciphertext),
                }
            })
            .collect();

        EncryptedStore::migrate(&store.store).unwrap();
        assert!(
            before == (snapshot(epochs), snapshot(removals), snapshot(discards)),
            "migration changed legacy columns"
        );
        let receipts = snapshot("SELECT member_id, removal_id FROM fleet_removal_receipts ORDER BY member_id, removal_id");
        assert_eq!(
            receipts,
            before
                .1
                .iter()
                .map(|row| row[..2].to_vec())
                .collect::<Vec<_>>()
        );
        assert!(snapshot("SELECT fleet FROM fleet_epochs WHERE fleet != '' UNION ALL SELECT fleet FROM fleet_removals WHERE fleet != ''").is_empty());
        let status = store.fleet_epoch_status().unwrap();
        assert_eq!(status.current, Some(3));
        assert_eq!(status.held, [1, 2, 3]);
        for record in legacy_records {
            assert_eq!(opened(&store, &record).unwrap().expose(), b"legacy record");
        }
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"new record")
            .unwrap();
        assert_eq!(sealed.epoch, 3);
        let ciphertext = decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap();
        let nonce = decode(&sealed.nonce, 24).unwrap();
        let plaintext = XChaCha20Poly1305::new_from_slice(&legacy_key)
            .unwrap()
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &record_aad(FleetSealer::Entorhinal, 3, b"context"),
                },
            )
            .unwrap();
        assert_eq!(plaintext, b"new record");
    }

    #[test]
    fn fleet_receipt_replay_does_not_remove_a_member_from_the_new_current_fleet() {
        let (_root, store) = rig("fleet-receipt-scope", 1);
        select_fleet(&store, FLEET_A);
        commit(&store, &[id(1)], &[]);
        let removal = FleetRemoval {
            member_id: id(1),
            removal_id: "old-removal".into(),
        };
        assert_eq!(
            store
                .fleet_record_removals(&[removal.clone(), removal.clone()], 1)
                .unwrap(),
            1
        );
        assert_eq!(
            store.fleet_epoch_status().unwrap().sealing_blocked_by,
            [id(1)]
        );
        select_fleet(&store, FLEET_B);
        commit(&store, &[id(1)], &[]);
        let mut writes = store.subscribe_writes();
        writes.borrow_and_update();
        let before = audit_len(&store);
        assert_eq!(store.fleet_record_removals(&[removal], 2).unwrap(), 0);
        assert!(!writes.has_changed().unwrap());
        assert_eq!(audit_len(&store), before);
        assert!(store
            .fleet_epoch_status()
            .unwrap()
            .sealing_blocked_by
            .is_empty());
        assert!(store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .is_ok());
    }

    #[test]
    fn fleet_hot_reads_select_one_epoch_and_removal_replays_write_nothing() {
        let (_root, store) = rig("fleet-hot-reads", 1);
        seed(&store, 200, &[id(1), id(2)]);
        let history: Vec<_> = (0..200)
            .map(|n| FleetRemoval {
                member_id: id(100 + n),
                removal_id: format!("removal-{n}"),
            })
            .collect();
        assert_eq!(store.fleet_record_removals(&history, 1).unwrap(), 200);
        let rows_read = || EPOCH_ROWS_READ.with(|count| count.get());
        let scans = || REMOVAL_SCANS.with(|count| count.get());
        let (rows_before, scans_before) = (rows_read(), scans());
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .unwrap();
        assert_eq!(rows_read() - rows_before, 1);
        let rows_before = rows_read();
        assert_eq!(opened(&store, &sealed).unwrap().expose(), b"record");
        assert_eq!(rows_read() - rows_before, 1);
        assert_eq!(scans(), scans_before);

        // Replaying recorded removals neither commits nor wakes subscribers.
        let mut writes = store.subscribe_writes();
        writes.borrow_and_update();
        let audit = audit_len(&store);
        assert_eq!(store.fleet_record_removals(&history, 2).unwrap(), 0);
        assert!(!writes.has_changed().unwrap());
        assert_eq!(scans(), scans_before);
        assert_eq!(audit_len(&store), audit);

        // Removing a current holder still blocks sealing; opening still works.
        store
            .fleet_record_removals(
                &[FleetRemoval {
                    member_id: id(2),
                    removal_id: "removal-holder".into(),
                }],
                3,
            )
            .unwrap();
        assert!(writes.has_changed().unwrap());
        assert_eq!(audit_len(&store), audit + 1);
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"x")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_eq!(opened(&store, &sealed).unwrap().expose(), b"record");
        assert_eq!(
            store.fleet_epoch_status().unwrap().sealing_blocked_by,
            vec![id(2)]
        );
    }

    #[test]
    fn fleet_open_distinguishes_an_absent_epoch_from_a_bad_tag() {
        let (_root, store) = rig("fleet-open-absent", 1);
        let mint = commit(&store, &[id(1)], &[]);
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .unwrap();
        let nonce = decode(&sealed.nonce, 24).unwrap();
        let ciphertext = decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap();
        let mut bad_tag = ciphertext.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        assert_eq!(
            store
                .fleet_epoch_open(
                    FleetSealer::Entorhinal,
                    mint.epoch,
                    &nonce,
                    &bad_tag,
                    b"context"
                )
                .unwrap_err(),
            FleetError::EpochOpenFailed
        );
        assert_eq!(
            store
                .fleet_epoch_open(
                    FleetSealer::Entorhinal,
                    mint.epoch + 1,
                    &nonce,
                    &ciphertext,
                    b"context"
                )
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
    }

    #[test]
    fn fleet_open_batch_unwraps_each_requested_epoch_once() {
        let (_root, store) = rig("fleet-open-batch-unwraps", 1);
        let mut records = Vec::new();
        for plaintext in [b"first", b"later"] {
            let epoch = commit(&store, &[id(1)], &[]).epoch;
            let record = store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", plaintext)
                .unwrap();
            records.push((
                epoch,
                decode(&record.nonce, 24).unwrap(),
                decode(&record.ciphertext, MAX_BYTES + 16).unwrap(),
            ));
        }
        let mut bad_tag = records[0].2.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        let item = |index: usize, bad| {
            let (epoch, nonce, ciphertext) = &records[index];
            FleetOpenInput {
                epoch: *epoch,
                nonce,
                ciphertext: if bad { &bad_tag } else { ciphertext },
                aad: b"",
            }
        };
        let before = EPOCH_OPENS.with(|count| count.get());
        let results = store
            .fleet_epoch_open_batch(
                FleetSealer::Entorhinal,
                &[
                    item(0, true),
                    item(1, false),
                    item(0, false),
                    item(1, false),
                ],
            )
            .unwrap();
        assert_eq!(EPOCH_OPENS.with(|count| count.get()) - before, 2);
        assert_eq!(
            results[0].as_ref().unwrap_err(),
            &FleetError::EpochOpenFailed
        );
        assert_eq!(results[1].as_ref().unwrap().expose(), b"later");
        assert_eq!(results[2].as_ref().unwrap().expose(), b"first");
        assert_eq!(results[3].as_ref().unwrap().expose(), b"later");
    }

    #[test]
    fn fleet_open_batch_reports_absent_and_pending_epochs_per_item() {
        let (_root, store) = rig("fleet-open-batch-mixed", 1);
        let held = commit(&store, &[id(1)], &[]);
        let pending = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"record")
            .unwrap();
        let nonce = decode(&sealed.nonce, 24).unwrap();
        let ciphertext = decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap();
        let mut bad_tag = ciphertext.clone();
        *bad_tag.last_mut().unwrap() ^= 1;
        let item = |epoch, ciphertext| FleetOpenInput {
            epoch,
            nonce: &nonce,
            ciphertext,
            aad: b"context",
        };
        let results = store
            .fleet_epoch_open_batch(
                FleetSealer::Entorhinal,
                &[
                    item(held.epoch, &bad_tag),
                    item(pending.epoch + 1, &ciphertext),
                    item(pending.epoch, &ciphertext),
                    item(held.epoch, &ciphertext),
                ],
            )
            .unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[3].as_ref().unwrap().expose(), b"record");
        let errors: Vec<_> = results[..3]
            .iter()
            .map(|result| *result.as_ref().unwrap_err())
            .collect();
        assert_eq!(
            errors,
            [
                FleetError::EpochOpenFailed,
                FleetError::EpochUnavailable,
                FleetError::EpochUnavailable
            ]
        );
    }

    #[test]
    fn fleet_open_batch_on_empty_epoch_table_refuses_each_item_once_self_is_set() {
        let (_root, store) = taxonomy_tests::rig("fleet-open-batch-empty", 1);
        let item = |epoch| FleetOpenInput {
            epoch,
            nonce: &[0; 24],
            ciphertext: &[0; 16],
            aad: b"",
        };
        let open = || store.fleet_epoch_open_batch(FleetSealer::Entorhinal, &[item(1), item(2)]);
        assert_eq!(open().unwrap_err(), FleetError::EpochUnavailable);
        set_self(&store, 1);
        assert_eq!(
            open()
                .unwrap()
                .into_iter()
                .map(Result::unwrap_err)
                .collect::<Vec<_>>(),
            [FleetError::EpochUnavailable; 2]
        );
    }

    #[test]
    fn fleet_mint_receipts_survive_restart_and_delayed_retries() {
        let (root, store) = rig("fleet-receipts", 1);
        let mint = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"pending")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_eq!(
            store
                .fleet_epoch_open(FleetSealer::Entorhinal, 1, &[0; 24], &[0; 16], b"")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        let count = audit_len(&store);
        drop(store);
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let store = EncryptedStore::open(
            cortexkit_store::open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([1; 32]),
        )
        .unwrap();
        assert_eq!(
            store.fleet_epoch_status().unwrap().pending.unwrap().mint_id,
            mint.mint_id
        );
        store.fleet_epoch_discard(1, &mint.mint_id).unwrap();
        store.fleet_epoch_discard(1, &mint.mint_id).unwrap();
        assert_eq!(audit_len(&store), count + 1);
        let later = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        assert_eq!(later.epoch, 1);
        assert_ne!(later.mint_id, mint.mint_id);
        store.fleet_epoch_discard(1, &mint.mint_id).unwrap();
        assert_eq!(
            store.fleet_epoch_commit(1, &mint.mint_id).unwrap_err(),
            FleetError::EpochNotPending
        );
        store.fleet_epoch_commit(1, &later.mint_id).unwrap();
        let count = audit_len(&store);
        store.fleet_epoch_commit(1, &later.mint_id).unwrap();
        assert_eq!(audit_len(&store), count);
        commit(&store, &[id(1)], &[]);
        let count = audit_len(&store);
        store.fleet_epoch_commit(1, &later.mint_id).unwrap();
        assert_eq!(audit_len(&store), count);
        assert_eq!(store.fleet_epoch_status().unwrap().current, Some(2));
    }

    #[test]
    fn a_computer_with_a_new_id_keeps_its_keys_and_gets_the_next_ones() {
        let member_of = |store: &EncryptedStore| store.federation_self_member().unwrap();
        let (_a, a) = rig("fleet-new-id-a", 1);
        let (_b, b) = rig("fleet-new-id-b", 2);
        let mint = commit(&a, &[id(1), id(2)], &[peer(&b, 2)]);
        b.fleet_epoch_import(&mint.wraps[0].wrap, &[peer(&a, 1)])
            .unwrap();
        let seal = |store: &EncryptedStore| {
            store.fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"kept")
        };
        let earlier = seal(&b).unwrap();
        let addressed = |to: usize| a.fleet_epoch_wrap_for(&id(to), &[peer(&b, to)]).unwrap();
        assert_eq!(
            b.fleet_epoch_import(&addressed(3), &[peer(&a, 1)])
                .unwrap_err(),
            FleetError::WrapRefused
        );

        let before = audit_len(&b);
        assert!(b.learn_federation_self_member(&id(3)).unwrap() == LearnSelfMemberOutcome::Changed);
        assert_eq!(member_of(&b), Some(id(3)));
        assert_eq!(audit_len(&b), before + 1);
        // Alone, before anybody has sent it a key: what it holds still works.
        let sealed = seal(&b).unwrap();
        assert_eq!(opened(&b, &earlier).unwrap().expose(), b"kept");
        assert_eq!(opened(&a, &sealed).unwrap().expose(), b"kept");
        let holders = serde_json::to_string(&[id(1), id(2), id(3)]).unwrap();
        let fleet = b.fleet_current_id().unwrap();
        for epoch in stored_epochs(&b, &fleet) {
            assert_eq!(epoch.3, holders);
        }

        b.fleet_epoch_import(&addressed(3), &[peer(&a, 1)]).unwrap();
        assert_eq!(
            b.fleet_epoch_import(&addressed(2), &[peer(&a, 1)])
                .unwrap_err(),
            FleetError::WrapRefused
        );

        // Back to the earlier id, as after its key was put back.
        assert!(b.learn_federation_self_member(&id(2)).unwrap() == LearnSelfMemberOutcome::Changed);
        assert!(
            b.learn_federation_self_member(&id(2)).unwrap() == LearnSelfMemberOutcome::AlreadySet
        );
        seal(&b).unwrap();
        b.fleet_epoch_import(&addressed(2), &[peer(&a, 1)]).unwrap();
    }

    #[test]
    fn a_new_id_joins_no_key_that_is_not_committed_and_survives_a_damaged_list() {
        let (_a, a) = rig("fleet-new-id-pending", 1);
        let (_b, b) = rig("fleet-new-id-other", 2);
        commit(&a, &[id(1), id(2)], &[peer(&b, 2)]);
        let mint = a.fleet_epoch_mint(&[id(1), id(2)], &[peer(&b, 2)]).unwrap();
        let fleet = a.fleet_current_id().unwrap();
        a.fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_epochs SET members_json = 'damaged' WHERE epoch = 1",
                [],
            )
        })
        .unwrap();
        a.learn_federation_self_member(&id(3)).unwrap();
        let lists: Vec<_> = stored_epochs(&a, &fleet).into_iter().map(|e| e.3).collect();
        assert_eq!(
            lists,
            [
                "damaged".to_owned(),
                serde_json::to_string(&[id(1), id(2)]).unwrap()
            ]
        );
        a.fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_epochs SET members_json = ?1 WHERE epoch = 1",
                [&lists[1]],
            )
        })
        .unwrap();
        // The computers it was made for know its maker by the earlier id.
        assert_eq!(
            a.fleet_epoch_commit(mint.epoch, &mint.mint_id),
            Err(FleetError::MembersMismatch)
        );
        a.fleet_epoch_discard(mint.epoch, &mint.mint_id).unwrap();
    }

    #[test]
    fn fleet_two_vault_authentication_and_idempotent_import() {
        let (_a, a) = rig("fleet-auth-a", 1);
        let (_b, b) = rig("fleet-auth-b", 2);
        let peers_a = [peer(&b, 2)];
        let peers_b = [peer(&a, 1)];
        let mint = commit(&a, &[id(1), id(2)], &peers_a);
        let wrap = &mint.wraps[0].wrap;
        assert_eq!(b.fleet_epoch_import(wrap, &peers_b).unwrap().epochs, [1]);
        let count = audit_len(&b);
        assert!(b.fleet_epoch_import(wrap, &peers_b).unwrap().already_held);
        assert_eq!(audit_len(&b), count);
        let from_a = a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"alpha")
            .unwrap();
        let from_b = b
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"beta")
            .unwrap();
        assert_eq!(opened(&a, &from_b).unwrap().expose(), b"beta");
        assert_eq!(opened(&b, &from_a).unwrap().expose(), b"alpha");
        let bad_sender = crate::kem::generate_key().unwrap();
        let (public, _) = crate::kem::public_half(&bad_sender).unwrap();
        let impostor = [FleetPeer::new(id(1), public.try_into().unwrap()).unwrap()];
        assert_eq!(
            b.fleet_epoch_import(wrap, &impostor).unwrap_err(),
            FleetError::WrapRefused
        );
        let mut forged = wrap.clone();
        let b_public = peer(&b, 2);
        let (enc, ct) = crate::kem::seal_base(
            b_public.public_key(),
            b"forgery",
            &wrap_info(&id(1), &id(2)),
            b"",
        )
        .unwrap();
        forged.enc = encode(&enc);
        forged.ct = encode(&ct);
        assert_eq!(
            b.fleet_epoch_import(&forged, &peers_b).unwrap_err(),
            FleetError::WrapRefused
        );
        assert_eq!(audit_len(&b), count);
        assert_eq!(
            a.fleet_epoch_mint(&[id(1), id(2)], &[peers_a[0].clone(), peers_a[0].clone()])
                .unwrap_err(),
            FleetError::PeerKeysUnavailable
        );
    }

    #[test]
    fn fleet_removal_rotate_join_preserves_open_only_history() {
        let (_a, a) = rig("fleet-remove-a", 1);
        let (_b, b) = rig("fleet-remove-b", 2);
        let (_d, d) = rig("fleet-remove-d", 4);
        commit(&a, &[id(1), id(2)], &[peer(&b, 2)]);
        let old = a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"history")
            .unwrap();
        let count = audit_len(&a);
        assert_eq!(
            a.fleet_record_removals(
                &[FleetRemoval {
                    member_id: id(2),
                    removal_id: "opaque:removal".into()
                }],
                10
            )
            .unwrap(),
            1
        );
        assert_eq!(
            a.fleet_record_removals(
                &[FleetRemoval {
                    member_id: id(2),
                    removal_id: "opaque:removal".into()
                }],
                11
            )
            .unwrap(),
            0
        );
        assert_eq!(audit_len(&a), count + 1);
        assert_eq!(
            a.fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"no")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_eq!(a.fleet_epoch_status().unwrap().sealing_blocked_by, [id(2)]);
        commit(&a, &[id(1), id(4)], &[peer(&b, 2), peer(&d, 4)]);
        let wrap = a.fleet_epoch_wrap_for(&id(4), &[peer(&d, 4)]).unwrap();
        d.fleet_record_removals(
            &[FleetRemoval {
                member_id: id(2),
                removal_id: "opaque:removal".into(),
            }],
            10,
        )
        .unwrap();
        assert_eq!(
            d.fleet_epoch_import(&wrap, &[peer(&a, 1)]).unwrap().epochs,
            [1, 2]
        );
        assert_eq!(opened(&d, &old).unwrap().expose(), b"history");
        assert_eq!(
            d.fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"new")
                .unwrap()
                .epoch,
            2
        );
        let count = audit_len(&a);
        a.fleet_epoch_wrap_for(&id(4), &[peer(&d, 4)]).unwrap();
        assert_eq!(audit_len(&a), count + 1, "even a repeated export audits");
        assert_eq!(
            a.fleet_epoch_wrap_for(&id(2), &[peer(&b, 2)]).unwrap_err(),
            FleetError::MembersMismatch
        );
    }

    #[test]
    fn fleet_holder_merges_propagate_a_join_then_removal() {
        let (_a, a) = rig("fleet-merge-a", 1);
        let (_b, b) = rig("fleet-merge-b", 2);
        let (_d, d) = rig("fleet-merge-d", 4);
        let mint = commit(&a, &[id(1), id(2)], &[peer(&b, 2)]);
        b.fleet_epoch_import(&mint.wraps[0].wrap, &[peer(&a, 1)])
            .unwrap();
        a.fleet_epoch_wrap_for(&id(4), &[peer(&d, 4)]).unwrap();
        let later = a.fleet_epoch_wrap_for(&id(2), &[peer(&b, 2)]).unwrap();
        let count = audit_len(&b);
        let result = b.fleet_epoch_import(&later, &[peer(&a, 1)]).unwrap();
        assert!(result.already_held);
        assert_eq!(
            audit_len(&b),
            count + 1,
            "holder union is an audited state change"
        );
        b.fleet_record_removals(
            &[FleetRemoval {
                member_id: id(4),
                removal_id: "removed".into(),
            }],
            20,
        )
        .unwrap();
        assert_eq!(
            b.fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"no")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert!(a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"still unobserved")
            .is_ok());
    }

    #[test]
    fn fleet_self_change_names_the_new_id_only_on_the_current_key() {
        let (root, a) = rig("fleet-self", 1);
        let (_d, d) = rig("fleet-self-d", 4);
        let pending = a.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        set_self(&a, 3);
        assert_eq!(
            a.fleet_epoch_commit(1, &pending.mint_id).unwrap_err(),
            FleetError::MembersMismatch
        );
        a.fleet_epoch_discard(1, &pending.mint_id).unwrap();
        set_self(&a, 1);
        commit(&a, &[id(1)], &[]);
        let old = a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"former self")
            .unwrap();
        commit(&a, &[id(1)], &[]);
        set_self(&a, 3);
        let held_before = blobs(&a);
        assert_eq!(held_before[0].2, [id(1)]);
        assert_eq!(held_before[1].2, [id(1), id(3)]);
        drop(a);
        let descriptor = cortexkit_store::StorageDescriptor {
            module_id: crate::contract::MODULE_ID.into(),
            storage_namespace: crate::contract::STORAGE_NAMESPACE.into(),
            isolation: cortexkit_store::Isolation::Module,
            backend: cortexkit_store::StorageBackend::Sqlite {
                path: root.join("store.db").to_string_lossy().into_owned(),
            },
        };
        let a = EncryptedStore::open(
            cortexkit_store::open_sqlite(&descriptor).unwrap(),
            MasterKey::from_bytes([1; 32]),
        )
        .unwrap();
        a.fleet_epoch_seal(FleetSealer::Entorhinal, b"", b"the current key still seals")
            .unwrap();
        assert_eq!(opened(&a, &old).unwrap().expose(), b"former self");
        commit(&a, &[id(3)], &[]);
        assert_eq!(
            &blobs(&a)[..2],
            held_before,
            "retiring an old current never grows holders"
        );
        let wrap = a.fleet_epoch_wrap_for(&id(4), &[peer(&d, 4)]).unwrap();
        d.fleet_epoch_import(&wrap, &[peer(&a, 3)]).unwrap();
        assert_eq!(opened(&d, &old).unwrap().expose(), b"former self");
        assert_eq!(blobs(&a)[0].2, [id(1), id(4)]);
        assert_eq!(blobs(&a)[1].2, [id(1), id(3), id(4)]);
        assert_eq!(blobs(&a)[2].2, [id(3), id(4)]);
    }

    #[test]
    fn fleet_master_rotation_reseals_all_states_without_growing_holders() {
        let (_root, mut store) = rig("fleet-rotation", 1);
        assert_eq!(store.fleet_read(current_fleet).unwrap(), "");
        commit(&store, &[id(1)], &[]);
        let old = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"retired history")
            .unwrap();
        commit(&store, &[id(1)], &[]);
        let pending = store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        set_self(&store, 7);
        let before = blobs(&store);
        let count = audit_len(&store);
        assert!(store
            .rotate_master_key(MasterKey::from_bytes([99; 32]))
            .unwrap()
            .is_empty());
        assert_eq!(audit_len(&store), count + 1);
        let after = blobs(&store);
        assert_eq!(after.len(), 3);
        for (old, new) in before.iter().zip(after) {
            assert_eq!(old.0, new.0);
            assert_ne!(old.1, new.1);
            assert_eq!(old.2, new.2);
        }
        assert_eq!(opened(&store, &old).unwrap().expose(), b"retired history");
        set_self(&store, 1);
        let current = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"current")
            .unwrap();
        assert_eq!(opened(&store, &current).unwrap().expose(), b"current");
        store
            .fleet_epoch_commit(pending.epoch, &pending.mint_id)
            .unwrap();
        let after = store
            .fleet_epoch_seal(
                FleetSealer::Entorhinal,
                b"context",
                b"pending became current",
            )
            .unwrap();
        assert_eq!(after.epoch, 3);
        assert_eq!(
            opened(&store, &after).unwrap().expose(),
            b"pending became current"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    fn envelope_snapshot(store: &EncryptedStore) -> Vec<(String, String, Vec<u8>)> {
        store.store.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT credential_id, key_id, envelope FROM credentials UNION ALL SELECT name, key_id, envelope FROM vault_secrets ORDER BY 1")?;
            let result = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect();
            result
        }).unwrap()
    }

    #[test]
    fn fleet_corrupt_retired_epoch_aborts_master_rotation_atomically() {
        let (_root, mut store) = rig("fleet-corrupt-rotate", 1);
        store
            .create("apikey:rotation-control", &taxonomy_tests::api_record())
            .unwrap();
        commit(&store, &[id(1)], &[]);
        commit(&store, &[id(1)], &[]);
        store.fleet_epoch_mint(&[id(1)], &[]).unwrap();
        let current = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"healthy current")
            .unwrap();
        store
            .fenced_write(|tx| {
                tx.execute("UPDATE fleet_epochs SET key = x'00' WHERE epoch = 1", [])
            })
            .unwrap();
        let before = blobs(&store);
        let envelopes = envelope_snapshot(&store);
        let fingerprint = store.key_id.to_hex();
        let audit = store.read_audit(None).unwrap();
        let error = store
            .rotate_master_key(MasterKey::from_bytes([99; 32]))
            .unwrap_err();
        assert!(
            error.to_string().contains("corrupt fleet epoch 1"),
            "{error}"
        );
        assert_eq!(blobs(&store), before);
        assert_eq!(envelope_snapshot(&store), envelopes);
        assert_eq!(store.key_id.to_hex(), fingerprint);
        assert_eq!(
            store.key.key_id().to_hex(),
            fingerprint,
            "in-memory key never swaps on rollback"
        );
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert_eq!(
            opened(&store, &current).unwrap().expose(),
            b"healthy current"
        );
        assert_eq!(store.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn fleet_holder_cap_checks_unions_and_wraps_before_writing() {
        let (_a, a) = rig("fleet-cap-a", 1);
        let (_b, b) = rig("fleet-cap-b", 2);
        let (_d, d) = rig("fleet-cap-d", 100);
        let members: Vec<_> = (1..=63).map(id).collect();
        seed(&a, 1, &members);
        let wrap = a.fleet_epoch_wrap_for(&id(100), &[peer(&d, 100)]).unwrap();
        assert_eq!(blobs(&a)[0].2.len(), 64);
        d.fleet_epoch_import(&wrap, &[peer(&a, 1)]).unwrap();
        let before = blobs(&a);
        let count = audit_len(&a);
        let (_new, new) = rig("fleet-cap-new", 101);
        assert_eq!(
            a.fleet_epoch_wrap_for(&id(101), &[peer(&new, 101)])
                .unwrap_err(),
            FleetError::EpochCapacity
        );
        assert_eq!(blobs(&a), before);
        assert_eq!(audit_len(&a), count);
        let mut b_members = members;
        b_members.push(id(101));
        seed(&b, 1, &b_members);
        let join = a.fleet_epoch_wrap_for(&id(2), &[peer(&b, 2)]).unwrap();
        let before = blobs(&b);
        let count = audit_len(&b);
        assert_eq!(
            b.fleet_epoch_import(&join, &[peer(&a, 1)]).unwrap_err(),
            FleetError::WrapRefused
        );
        assert_eq!(blobs(&b), before);
        assert_eq!(audit_len(&b), count);
    }

    #[test]
    fn fleet_history_cap_and_full_join_round_trip() {
        let (_a, a) = rig("fleet-history-a", 1);
        let (_b, b) = rig("fleet-history-b", 64);
        seed(&a, 255, &(1..=63).map(id).collect::<Vec<_>>());
        // With 255 held epochs a mint is allowed; after commit there is no room
        // for another key even though the live fleet is just this vault.
        commit(&a, &[id(1)], &[]);
        let before = blobs(&a);
        let count = audit_len(&a);
        assert_eq!(
            a.fleet_epoch_mint(&[id(1)], &[]).unwrap_err(),
            FleetError::EpochCapacity
        );
        assert_eq!(blobs(&a), before);
        assert_eq!(audit_len(&a), count);
        // Give the final row the same 63 holders, so all 256 exported keys
        // carry exactly 64 holders after the recipient is added.
        a.fenced_write(|tx| {
            tx.execute(
                "UPDATE fleet_epochs SET members_json = ?1 WHERE epoch = 256",
                [serde_json::to_string(&(1..=63).map(id).collect::<Vec<_>>()).unwrap()],
            )
        })
        .unwrap();
        let wrap = a.fleet_epoch_wrap_for(&id(64), &[peer(&b, 64)]).unwrap();
        assert!(decode(&wrap.ct, MAX_BYTES + 16).unwrap().len() > crate::kem::MAX_SEAL_PLAINTEXT);
        assert_eq!(
            b.fleet_epoch_import(&wrap, &[peer(&a, 1)])
                .unwrap()
                .epochs
                .len(),
            256
        );
        assert!(blobs(&b).iter().all(|r| r.2.len() == 64));
        let sealed = a
            .fleet_epoch_seal(FleetSealer::Entorhinal, b"context", b"full join")
            .unwrap();
        assert_eq!(opened(&b, &sealed).unwrap().expose(), b"full join");
        let record = a.fleet_read(|conn| a.fleet_wrap_record(conn)).unwrap();
        let pem = std::str::from_utf8(record.payload.expose()).unwrap();
        let public = peer(&b, 64);
        let body = Zeroizing::new(
            crate::kem::open_auth(
                std::str::from_utf8(
                    b.fleet_read(|conn| b.fleet_wrap_record(conn))
                        .unwrap()
                        .payload
                        .expose(),
                )
                .unwrap(),
                peer(&a, 1).public_key(),
                &decode(&wrap.enc, 32).unwrap(),
                &decode(&wrap.ct, MAX_BYTES + 16).unwrap(),
                &wrap_info(&id(1), &id(64)),
                b"",
            )
            .unwrap(),
        );
        assert_eq!(
            crate::kem::seal_auth(pem, public.public_key(), &body, b"", b"").unwrap_err(),
            crate::kem::SealError::TooLarge
        );
        let overflow = WrapPlaintext {
            keys: vec![WrapKey {
                epoch: 257,
                key: encode(&[42; 32]),
                members: vec![id(1), id(64)],
                minter: id(1),
            }],
            kind: "rotation".into(),
            v: WRAP_DOMAIN.into(),
        };
        let overflow = make_wrap(&record, &id(1), &id(64), public.public_key(), &overflow).unwrap();
        let before = blobs(&b);
        let count = audit_len(&b);
        assert_eq!(
            b.fleet_epoch_import(&overflow, &[peer(&a, 1)]).unwrap_err(),
            FleetError::WrapRefused
        );
        assert_eq!(blobs(&b), before);
        assert_eq!(audit_len(&b), count);
    }

    #[test]
    fn fleet_byte_caps_and_auth_join_boundaries() {
        let (_root, store) = rig("fleet-bytes", 1);
        commit(&store, &[id(1)], &[]);
        let at = vec![5; MAX_BYTES];
        let over = vec![5; MAX_BYTES + 1];
        let sealed = store
            .fleet_epoch_seal(FleetSealer::Entorhinal, &at, &at)
            .unwrap();
        let nonce = decode(&sealed.nonce, 24).unwrap();
        let ct = decode(&sealed.ciphertext, MAX_BYTES + 16).unwrap();
        assert_eq!(
            store
                .fleet_epoch_open(FleetSealer::Entorhinal, 1, &nonce, &ct, &at)
                .unwrap()
                .expose(),
            at.as_slice()
        );
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, b"", &over)
                .unwrap_err(),
            FleetError::InvalidParams
        );
        assert_eq!(
            store
                .fleet_epoch_seal(FleetSealer::Entorhinal, &over, b"")
                .unwrap_err(),
            FleetError::InvalidParams
        );
        assert_eq!(
            store
                .fleet_epoch_open(
                    FleetSealer::Entorhinal,
                    1,
                    &nonce,
                    &vec![0; MAX_BYTES + 17],
                    b""
                )
                .unwrap_err(),
            FleetError::InvalidParams
        );
        let sender = crate::kem::generate_key().unwrap();
        let recipient = crate::kem::generate_key().unwrap();
        let (public, _) = crate::kem::public_half(&recipient).unwrap();
        let (sender_public, _) = crate::kem::public_half(&sender).unwrap();
        let (enc, ct) = crate::kem::seal_fleet_auth(&sender, &public, &at, b"info").unwrap();
        assert_eq!(
            crate::kem::open_auth(&recipient, &sender_public, &enc, &ct, b"info", b"").unwrap(),
            at
        );
        assert_eq!(
            crate::kem::seal_fleet_auth(&sender, &public, &over, b"info").unwrap_err(),
            crate::kem::SealError::TooLarge
        );
    }

    #[test]
    fn fleet_mint_live_members_and_holder_boundaries() {
        let (_a, a) = rig("fleet-live", 1);
        let key = *peer(&a, 1).public_key();
        let peers: Vec<_> = (2..=64)
            .map(|n| FleetPeer::new(id(n), key).unwrap())
            .collect();
        let members: Vec<_> = (1..=64).map(id).collect();
        let mint = a.fleet_epoch_mint(&members, &peers).unwrap();
        assert_eq!(mint.wraps.len(), 63);
        a.fleet_epoch_discard(1, &mint.mint_id).unwrap();
        let count = audit_len(&a);
        let mut oversized = members.clone();
        oversized.push(id(65));
        assert_eq!(
            a.fleet_epoch_mint(&oversized, &peers).unwrap_err(),
            FleetError::EpochCapacity
        );
        let mut duplicates = members.clone();
        duplicates.push(id(1));
        assert_eq!(
            a.fleet_epoch_mint(&duplicates, &peers).unwrap_err(),
            FleetError::InvalidParams
        );
        let mut larger_peers = peers;
        larger_peers.push(FleetPeer::new(id(65), key).unwrap());
        assert_eq!(
            a.fleet_epoch_mint(&members, &larger_peers).unwrap_err(),
            FleetError::EpochCapacity
        );
        assert_eq!(
            a.fleet_epoch_mint(&[id(1)], &larger_peers[..1])
                .unwrap_err(),
            FleetError::MembersMismatch
        );
        assert_eq!(audit_len(&a), count);
    }

    #[test]
    fn fleet_peer_constructor_refuses_low_order_encodings() {
        for hex in [
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ] {
            let bytes: Vec<_> = hex
                .as_bytes()
                .chunks(2)
                .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
                .collect();
            assert_eq!(
                FleetPeer::new(id(1), bytes.try_into().unwrap()).unwrap_err(),
                FleetError::PeerKeysUnavailable
            );
        }
        assert_eq!(
            FleetPeer::new("invalid".into(), [9; 32]).unwrap_err(),
            FleetError::PeerKeysUnavailable
        );
    }

    #[test]
    fn bus_grants_are_exact_ckbus_only_and_handles_are_reserved() {
        let (_root, store) = rig("bus-grant-store", 1);
        for base in crate::signing::BUS_SIGNING_KEY_IDS {
            for generation in ["1", "2", "future"] {
                let key = format!("{}:{generation}", base.rsplit_once(':').unwrap().0);
                for (kind, principal) in [
                    ("reserved", "ckbus"),
                    ("reserved", "callosum"),
                    ("reserved", "entorhinal"),
                    ("reserved", "other"),
                    ("enrolled", "ckbus"),
                    ("direct", "ckbus"),
                ] {
                    for operation in [
                        GrantOperation::Read,
                        GrantOperation::Sign,
                        GrantOperation::Open,
                        GrantOperation::Seal,
                        GrantOperation::List,
                        GrantOperation::Deposit,
                        GrantOperation::AccountToken,
                    ] {
                        let before = audit_len(&store);
                        let result = store.create_read_grant_audited(
                            kind,
                            principal,
                            SelectorKind::Exact,
                            &key,
                            operation,
                            AuditCtx::admin(AuditOp::GrantCreate),
                        );
                        let allowed = kind == "reserved"
                            && principal == "ckbus"
                            && matches!(operation, GrantOperation::Read | GrantOperation::Sign);
                        assert_eq!(
                            result.is_ok(),
                            allowed,
                            "{key} {kind}:{principal} {operation:?}"
                        );
                        if !allowed {
                            assert_eq!(result.unwrap_err().wire_code(), Some("bus_key_reserved"));
                            assert_eq!(audit_len(&store), before);
                        }
                    }
                }
                for selector in [SelectorKind::Category, SelectorKind::Audience] {
                    assert_eq!(
                        store
                            .create_read_grant_audited(
                                "reserved",
                                "ckbus",
                                selector,
                                &key,
                                GrantOperation::Read,
                                AuditCtx::admin(AuditOp::GrantCreate)
                            )
                            .unwrap_err()
                            .wire_code(),
                        Some("bus_key_reserved")
                    );
                }
                assert_eq!(
                    store
                        .put_handle_hash("canary", &key, AuditCtx::admin(AuditOp::MintHandle))
                        .unwrap_err()
                        .wire_code(),
                    Some("bus_key_reserved")
                );
            }
        }
    }

    #[test]
    fn bus_category_grants_cannot_authorize_a_key() {
        use crate::store::{DeclaredGrantSet, SetCategoryMode};
        let (_root, store) = rig("bus-category-store", 1);
        for key in crate::signing::BUS_SIGNING_KEY_IDS {
            store
                .set_categories_audited(
                    key,
                    SetCategoryMode::Add,
                    &["bus-test".into()],
                    AuditCtx::admin(AuditOp::SetCategory),
                )
                .unwrap();
        }
        for op in [GrantOperation::Read, GrantOperation::Sign] {
            store
                .create_read_grant_audited(
                    "reserved",
                    "ckbus",
                    SelectorKind::Category,
                    "bus-test",
                    op,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
                .unwrap();
            for key in crate::signing::BUS_SIGNING_KEY_IDS {
                assert!(!store
                    .read_grant_covers("reserved", "ckbus", key, op, &DeclaredGrantSet::default())
                    .unwrap());
                store
                    .create_read_grant_audited(
                        "reserved",
                        "ckbus",
                        SelectorKind::Exact,
                        key,
                        op,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .unwrap();
                assert!(store
                    .read_grant_covers("reserved", "ckbus", key, op, &DeclaredGrantSet::default())
                    .unwrap());
            }
        }
    }

    #[test]
    fn fleet_grants_and_handles_use_the_typed_reserved_refusal() {
        let (_root, store) = rig("fleet-grant-store", 1);
        let count = audit_len(&store);
        for key in [WRAP_KEY_ID, RECORD_KEY_ID] {
            for operation in [
                GrantOperation::Open,
                GrantOperation::Seal,
                GrantOperation::List,
            ] {
                let error = store
                    .create_read_grant_audited(
                        "reserved",
                        "callosum",
                        SelectorKind::Exact,
                        key,
                        operation,
                        AuditCtx::admin(AuditOp::GrantCreate),
                    )
                    .unwrap_err();
                assert_eq!(error.wire_code(), Some("fleet_key_reserved"));
            }
            let error = store
                .put_handle_hash("canary", key, AuditCtx::admin(AuditOp::MintHandle))
                .unwrap_err();
            assert_eq!(error.wire_code(), Some("fleet_key_reserved"));
        }
        assert_eq!(audit_len(&store), count);
        store
            .create_read_grant_audited(
                "reserved",
                "callosum",
                SelectorKind::Exact,
                WRAP_KEY_ID,
                GrantOperation::Read,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
        store
            .create_read_grant_audited(
                "reserved",
                "entorhinal",
                SelectorKind::Exact,
                RECORD_KEY_ID,
                GrantOperation::Sign,
                AuditCtx::admin(AuditOp::GrantCreate),
            )
            .unwrap();
    }

    #[test]
    fn bus_seal_grants_and_handles_use_the_fleet_fence() {
        let (_root, store) = rig("bus-seal-grant-store", 1);
        for key in [BUS_KEY_ID, "kem:bus-seal:2"] {
            let grant = |kind, principal, operation| {
                store.create_read_grant_audited(
                    kind,
                    principal,
                    SelectorKind::Exact,
                    key,
                    operation,
                    AuditCtx::admin(AuditOp::GrantCreate),
                )
            };
            for (principal, operation) in [
                ("callosum", GrantOperation::Read),
                ("ckbus", GrantOperation::Open),
                ("engram", GrantOperation::Open),
            ] {
                assert!(grant("reserved", principal, operation).is_ok());
            }
            for (kind, principal) in [
                ("reserved", "other"),
                ("enrolled", "ckbus"),
                ("enrolled", "engram"),
                ("enrolled", "callosum"),
                ("reserved", "callosum"),
                ("reserved", "ckbus"),
                ("reserved", "engram"),
            ] {
                for operation in [
                    GrantOperation::Open,
                    GrantOperation::Read,
                    GrantOperation::Sign,
                    GrantOperation::Seal,
                    GrantOperation::List,
                    GrantOperation::Deposit,
                    GrantOperation::AccountToken,
                ] {
                    if matches!(
                        (kind, principal, operation),
                        ("reserved", "callosum", GrantOperation::Read)
                            | ("reserved", "ckbus" | "engram", GrantOperation::Open)
                    ) {
                        continue;
                    }
                    let result = grant(kind, principal, operation);
                    assert_eq!(
                        result.as_ref().err().and_then(|error| error.wire_code()),
                        Some("fleet_key_reserved"),
                        "{key} admitted or misclassified {kind}:{principal} {operation:?}: {result:?}"
                    );
                }
            }
            let error = store
                .put_handle_hash("canary", key, AuditCtx::admin(AuditOp::MintHandle))
                .unwrap_err();
            assert_eq!(error.wire_code(), Some("fleet_key_reserved"));
        }
    }

    #[test]
    fn fleet_epoch_row_debug_is_redacted() {
        let row = EpochRow {
            epoch: 1,
            blob: b"sealed-secret".to_vec(),
            minter: id(1),
            members: vec![id(1)],
            mint_id: None,
            state: "current".into(),
        };
        assert_eq!(format!("{row:?}"), "EpochRow([REDACTED])");
    }

    fn audit_fault(store: &EncryptedStore, enabled: bool) {
        store.fenced_write(|tx| tx.execute_batch(if enabled {
            "CREATE TRIGGER fleet_fail_audit BEFORE INSERT ON audit_log WHEN NEW.op LIKE 'fleet_%' BEGIN SELECT RAISE(ABORT, 'fleet audit fault'); END;"
        } else { "DROP TRIGGER fleet_fail_audit;" })).unwrap();
    }
    fn fails_atomically<T: std::fmt::Debug>(
        store: &EncryptedStore,
        action: impl FnOnce() -> Result<T, FleetError>,
    ) {
        let before = blobs(store);
        let status = store.fleet_epoch_status().unwrap();
        let fleets = store.fleet_list().unwrap();
        let settings = || {
            [CURRENT_FLEET_SETTING, UNNAMED_NAMED_SETTING].map(|name| fleet_setting(store, name))
        };
        let before_settings = settings();
        let audit = store.read_audit(None).unwrap();
        let counters = || {
            store
                .store
                .with_conn(|conn| {
                    Ok((
                        conn.query_row("SELECT count(*) FROM fleet_discards", [], |r| {
                            r.get::<_, i64>(0)
                        })?,
                        conn.query_row("SELECT count(*) FROM fleet_removals", [], |r| {
                            r.get::<_, i64>(0)
                        })?,
                        conn.query_row("SELECT count(*) FROM fleet_removal_receipts", [], |r| {
                            r.get::<_, i64>(0)
                        })?,
                    ))
                })
                .unwrap()
        };
        let counts = counters();
        audit_fault(store, true);
        assert_eq!(action().unwrap_err(), FleetError::StoreError);
        audit_fault(store, false);
        assert_eq!(blobs(store), before);
        assert_eq!(store.fleet_epoch_status().unwrap(), status);
        assert_eq!(store.fleet_list().unwrap(), fleets);
        assert_eq!(settings(), before_settings);
        assert_eq!(store.read_audit(None).unwrap(), audit);
        assert_eq!(counters(), counts);
    }

    #[test]
    fn fleet_mutations_roll_back_when_their_single_audit_row_fails() {
        let (_a, a) = rig("fleet-atomic-a", 1);
        let (_b, b) = rig("fleet-atomic-b", 2);
        let (_d, d) = rig("fleet-atomic-d", 4);
        let ap = [peer(&b, 2)];
        let bp = [peer(&a, 1)];
        fails_atomically(&a, || a.fleet_epoch_mint(&[id(1), id(2)], &ap));
        let mint = a.fleet_epoch_mint(&[id(1), id(2)], &ap).unwrap();
        fails_atomically(&a, || a.fleet_epoch_commit(1, &mint.mint_id));
        fails_atomically(&a, || a.fleet_epoch_discard(1, &mint.mint_id));
        a.fleet_epoch_commit(1, &mint.mint_id).unwrap();
        fails_atomically(&b, || b.fleet_epoch_import(&mint.wraps[0].wrap, &bp));
        b.fleet_epoch_import(&mint.wraps[0].wrap, &bp).unwrap();
        fails_atomically(&a, || a.fleet_epoch_wrap_for(&id(4), &[peer(&d, 4)]));
        let removal = [FleetRemoval {
            member_id: id(2),
            removal_id: "opaque".into(),
        }];
        fails_atomically(&a, || a.fleet_record_removals(&removal, 1));
        let before = audit_len(&a);
        let pending = a.fleet_epoch_mint(&[id(1), id(2)], &ap).unwrap();
        assert_eq!(audit_len(&a), before + 1);
        a.fleet_record_removals(&removal, 1).unwrap();
        assert_eq!(
            a.fleet_epoch_commit(pending.epoch, &pending.mint_id)
                .unwrap_err(),
            FleetError::MembersMismatch
        );
        a.fleet_epoch_discard(pending.epoch, &pending.mint_id)
            .unwrap();
        assert_eq!(audit_len(&a), before + 3);

        fails_atomically(&a, || a.fleet_name_current(FLEET_B));
        assert!(a.fleet_name_current(FLEET_B).unwrap().named);
        seed_held(&a, FLEET_A, 2, &[id(1)]);
        fails_atomically(&a, || a.fleet_adopt(FLEET_A));
        assert!(a.fleet_adopt(FLEET_A).unwrap().adopted);
        fails_atomically(&a, || a.fleet_drop(FLEET_B));
        assert_eq!(a.verify_audit_chain().unwrap(), None);
    }

    #[test]
    fn fleet_import_refuses_conflicts_and_never_moves_current_backwards() {
        let (_a, a) = rig("fleet-order-a", 1);
        let (_b, b) = rig("fleet-order-b", 2);
        seed(&a, 1, &[id(1), id(2)]);
        seed(&b, 3, &[id(1), id(2)]);
        b.fenced_write(|tx| tx.execute("DELETE FROM fleet_epochs WHERE epoch < 3", []))
            .unwrap();
        let wrap = a.fleet_epoch_wrap_for(&id(2), &[peer(&b, 2)]).unwrap();
        assert_eq!(
            b.fleet_epoch_import(&wrap, &[peer(&a, 1)]).unwrap().epochs,
            [1]
        );
        assert_eq!(b.fleet_epoch_status().unwrap().current, Some(3));
        let bad = seal_epoch(&b.key, "", 1, &[99; 32]).unwrap();
        b.fenced_write(|tx| tx.execute("UPDATE fleet_epochs SET key = ?1 WHERE epoch = 1", [&bad]))
            .unwrap();
        let before = blobs(&b);
        let count = audit_len(&b);
        assert_eq!(
            b.fleet_epoch_import(&wrap, &[peer(&a, 1)]).unwrap_err(),
            FleetError::WrapRefused
        );
        assert_eq!(blobs(&b), before);
        assert_eq!(audit_len(&b), count);
        let pending = b.fleet_epoch_mint(&[id(1), id(2)], &[peer(&a, 1)]).unwrap();
        assert_eq!(
            b.fleet_epoch_import(&wrap, &[peer(&a, 1)]).unwrap_err(),
            FleetError::EpochPending
        );
        b.fleet_epoch_discard(pending.epoch, &pending.mint_id)
            .unwrap();
    }

    #[test]
    fn fleet_unset_self_and_wrap_plaintext_validation_fail_closed() {
        let (_root, store) = taxonomy_tests::rig("fleet-unset", 1);
        assert_eq!(store.fleet_epoch_status().unwrap().current, None);
        assert_eq!(
            store.fleet_epoch_mint(&[id(1)], &[]).unwrap_err(),
            FleetError::EpochUnavailable
        );
        assert_eq!(
            store
                .fleet_epoch_open(FleetSealer::Entorhinal, 1, &[0; 24], &[0; 16], b"")
                .unwrap_err(),
            FleetError::EpochUnavailable
        );
        let good = || WrapPlaintext {
            keys: vec![WrapKey {
                epoch: 1,
                key: encode(&[7; 32]),
                members: vec![id(1), id(2)],
                minter: id(1),
            }],
            kind: "rotation".into(),
            v: WRAP_DOMAIN.into(),
        };
        assert!(validate_wrap(&good(), &id(1), &id(2)).is_ok());
        for variation in 0..7 {
            let mut body = good();
            match variation {
                0 => body.keys[0].epoch = 0,
                1 => body.keys[0].members = vec![id(1)],
                2 => body.keys[0].members.reverse(),
                3 => body.keys[0].minter = id(3),
                4 => body.keys[0].key = "invalid=".into(),
                5 => body.keys.push(WrapKey {
                    epoch: 1,
                    key: encode(&[7; 32]),
                    members: vec![id(1), id(2)],
                    minter: id(1),
                }),
                6 => body.kind = "unknown".into(),
                _ => unreachable!(),
            }
            assert_eq!(
                validate_wrap(&body, &id(1), &id(2)).unwrap_err(),
                FleetError::WrapRefused
            );
        }
        let mut json = serde_json::to_value(good()).unwrap();
        json["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<WrapPlaintext>(json).is_err());
        let mut json = serde_json::to_value(good()).unwrap();
        json["keys"][0]["unknown"] = serde_json::json!(true);
        assert!(serde_json::from_value::<WrapPlaintext>(json).is_err());
    }

    #[test]
    fn fleet_removed_sender_is_refused_for_rotation_and_join_without_writing() {
        let (_a, a) = rig("fleet-removed-sender-a", 1);
        let (_b, b) = rig("fleet-removed-sender-b", 2);
        let peers = [peer(&a, 1)];
        let record = a.fleet_read(|conn| a.fleet_wrap_record(conn)).unwrap();
        let public = peer(&b, 2);
        let mut body = WrapPlaintext {
            keys: vec![WrapKey {
                epoch: 1,
                key: encode(&[7; 32]),
                members: vec![id(2)],
                minter: id(1),
            }],
            kind: "join".into(),
            v: WRAP_DOMAIN.into(),
        };
        let join = make_wrap(&record, &id(1), &id(2), public.public_key(), &body).unwrap();
        // A join may carry history whose holders omit the sender. Prove the same
        // authenticated wrap is usable before its sender's removal is observed.
        assert_eq!(b.fleet_epoch_import(&join, &peers).unwrap().epochs, [1]);
        b.fleet_record_removals(
            &[FleetRemoval {
                member_id: id(1),
                removal_id: "removed-sender".into(),
            }],
            10,
        )
        .unwrap();
        body.keys[0].epoch = 2;
        let before = blobs(&b);
        let status = b.fleet_epoch_status().unwrap();
        let envelopes = envelope_snapshot(&b);
        let audit = b.read_audit(None).unwrap();
        for kind in ["rotation", "join"] {
            body.kind = kind.into();
            let wrap = make_wrap(&record, &id(1), &id(2), public.public_key(), &body).unwrap();
            assert_eq!(
                b.fleet_epoch_import(&wrap, &peers).unwrap_err(),
                FleetError::WrapRefused,
                "removed sender still in peer snapshot: {kind}"
            );
            assert_eq!(blobs(&b), before);
            assert_eq!(b.fleet_epoch_status().unwrap(), status);
            assert_eq!(envelope_snapshot(&b), envelopes);
            assert_eq!(b.read_audit(None).unwrap(), audit);
        }
    }

    #[test]
    fn fleet_rotation_omitting_its_minter_is_refused_before_writing() {
        let (_a, a) = rig("fleet-missing-minter-a", 1);
        let (_b, b) = rig("fleet-missing-minter-b", 2);
        let peers = [peer(&a, 1)];
        let record = a.fleet_read(|conn| a.fleet_wrap_record(conn)).unwrap();
        let public = peer(&b, 2);
        let mut body = WrapPlaintext {
            keys: vec![WrapKey {
                epoch: 1,
                key: encode(&[7; 32]),
                members: vec![id(2)],
                minter: id(1),
            }],
            kind: "rotation".into(),
            v: WRAP_DOMAIN.into(),
        };
        let wrap = make_wrap(&record, &id(1), &id(2), public.public_key(), &body).unwrap();
        let before = blobs(&b);
        let status = b.fleet_epoch_status().unwrap();
        let envelopes = envelope_snapshot(&b);
        let audit = b.read_audit(None).unwrap();
        assert_eq!(
            b.fleet_epoch_import(&wrap, &peers).unwrap_err(),
            FleetError::WrapRefused
        );
        assert_eq!(blobs(&b), before);
        assert_eq!(b.fleet_epoch_status().unwrap(), status);
        assert_eq!(envelope_snapshot(&b), envelopes);
        assert_eq!(b.read_audit(None).unwrap(), audit);
        body.keys[0].members.insert(0, id(1));
        let wrap = make_wrap(&record, &id(1), &id(2), public.public_key(), &body).unwrap();
        assert_eq!(b.fleet_epoch_import(&wrap, &peers).unwrap().epochs, [1]);
        assert_eq!(audit_len(&b), audit.len() + 1);
    }
}
