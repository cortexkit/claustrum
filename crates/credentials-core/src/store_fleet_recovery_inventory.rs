//! Read the recovery evidence of a standing hold without granting permission or changing it.

use super::{encode, FleetRecordTransaction, OWN_REMOVAL_UNRESOLVED};
use crate::fleet_record_guard::recovery_evidence;
use crate::store::{
    fleet_guard_mark::{own_field_digest, raw_value},
    fleet_guard_state::StandingHold,
    get_sql_optional_uint, sha256_hex_of_bytes, sql_i64, EncryptedStore,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{fingerprint, Kind, Record};
use rusqlite::{named_params, params, types::ValueRef, Row};
use serde::Serialize;
use sha2::{Digest, Sha256};

const MAX_ENTRIES: usize = 64;
// The delivered frame body budget includes {"result": ...}, not the frame header.
const MAX_WRAPPED_BYTES: usize = 4_194_283;
const OPERATION: &str = "fleet.recovery_inventory";
const EMPTY_SNAPSHOT: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct RecoveryInventoryContinuation<'a> {
    pub snapshot: &'a str,
    pub cursor: &'a str,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct RecoveryInventoryPage {
    pub snapshot: String,
    pub containers_b64url: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
    pub to_sign: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryInventoryError {
    HoldUnknown,
    CursorInvalid,
    SnapshotChanged,
    StoreError,
}

#[derive(Debug)]
struct Cursor<'a> {
    registration: u128,
    snapshot: &'a str,
    offset: u64,
}

fn fixed_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl<'a> Cursor<'a> {
    fn parse(value: &'a str) -> Option<Self> {
        let mut parts = value.split(':');
        let (Some(OPERATION), Some(registration), Some(snapshot), Some(offset), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return None;
        };
        if !fixed_hex(registration, 32) || !fixed_hex(snapshot, 64) || !fixed_hex(offset, 16) {
            return None;
        }
        Some(Self {
            registration: u128::from_str_radix(registration, 16).ok()?,
            snapshot,
            offset: u64::from_str_radix(offset, 16).ok()?,
        })
    }

    fn encode(&self) -> String {
        format!(
            "{OPERATION}:{:032x}:{}:{:016x}",
            self.registration, self.snapshot, self.offset
        )
    }
}

impl EncryptedStore {
    /// The caller supplies a nonce unique to the live registration and rechecks that
    /// registration before sending this result. The nonce never enters the snapshot.
    pub fn fleet_recovery_inventory(
        &self,
        computer: &str,
        fleet: &str,
        hold: &str,
        continuation: Option<RecoveryInventoryContinuation<'_>>,
        registration: u128,
        now_ms: u64,
    ) -> Result<RecoveryInventoryPage, RecoveryInventoryError> {
        self.read_recovery_inventory::<MAX_ENTRIES>(
            computer,
            fleet,
            hold,
            continuation,
            registration,
            now_ms,
        )
    }

    #[cfg(feature = "test-support")]
    pub fn fleet_recovery_inventory_one_entry_for_test(
        &self,
        computer: &str,
        fleet: &str,
        hold: &str,
        continuation: Option<RecoveryInventoryContinuation<'_>>,
        registration: u128,
        now_ms: u64,
    ) -> Result<RecoveryInventoryPage, RecoveryInventoryError> {
        self.read_recovery_inventory::<1>(computer, fleet, hold, continuation, registration, now_ms)
    }

    fn read_recovery_inventory<const ENTRY_LIMIT: usize>(
        &self,
        computer: &str,
        fleet: &str,
        hold: &str,
        continuation: Option<RecoveryInventoryContinuation<'_>>,
        registration: u128,
        now_ms: u64,
    ) -> Result<RecoveryInventoryPage, RecoveryInventoryError> {
        self.with_fleet_record_read(|snapshot| {
            read_inventory::<ENTRY_LIMIT>(
                snapshot,
                computer,
                fleet,
                hold,
                continuation,
                registration,
                now_ms,
            )
        })
        .map_err(|_| RecoveryInventoryError::StoreError)?
    }
}

fn read_inventory<const ENTRY_LIMIT: usize>(
    tx: &FleetRecordTransaction<'_, '_>,
    computer: &str,
    fleet: &str,
    hold: &str,
    continuation: Option<RecoveryInventoryContinuation<'_>>,
    registration: u128,
    now_ms: u64,
) -> rusqlite::Result<Result<RecoveryInventoryPage, RecoveryInventoryError>> {
    use RecoveryInventoryError::*;

    if !StandingHold::read(tx.tx)?
        .is_some_and(|standing| standing.id == hold && standing.fleet.as_deref() == Some(fleet))
    {
        return Ok(Err(HoldUnknown));
    }
    let cursor = if let Some(continuation) = &continuation {
        let Some(cursor) = Cursor::parse(continuation.cursor) else {
            return Ok(Err(CursorInvalid));
        };
        if cursor.registration != registration {
            return Ok(Err(SnapshotChanged));
        }
        Some(cursor)
    } else {
        None
    };

    let mut digest = Sha256::new();
    for field in [OPERATION, computer, fleet, hold] {
        hash_field(&mut digest, field.as_bytes());
    }
    let to_sign = hash_unresolved(tx, fleet, &mut digest)?;
    let mut page = Page::new(cursor.as_ref().map_or(0, |cursor| cursor.offset), to_sign)?;
    scan_evidence(tx, computer, fleet, now_ms, |hash, bytes| {
        digest.update(b"C");
        hash_field(&mut digest, hash.as_bytes());
        hash_field(&mut digest, bytes);
        page.offer::<ENTRY_LIMIT>(bytes);
    })?;
    let snapshot = format!("{:x}", digest.finalize());

    if let Some((sent, cursor)) = continuation.as_ref().zip(cursor) {
        if sent.snapshot != snapshot {
            return Ok(Err(SnapshotChanged));
        }
        if cursor.snapshot != sent.snapshot || cursor.offset == 0 || cursor.offset >= page.seen {
            return Ok(Err(CursorInvalid));
        }
    }
    page.finish(snapshot, registration).map(Ok)
}

fn hash_field(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_be_bytes());
    digest.update(bytes);
}

fn hash_unresolved(
    tx: &FleetRecordTransaction<'_, '_>,
    fleet: &str,
    digest: &mut Sha256,
) -> rusqlite::Result<usize> {
    // Sort only identities, not the record bodies. The row number breaks ties and
    // identifies a malformed ID without interpreting its SQLite value as text.
    let mut identities = tx.tx.prepare(&format!(
        "SELECT record_id, source, intent_rowid FROM (
            SELECT record_id, 0 AS source, rowid AS intent_rowid
              FROM fleet_local_revoke_intents AS i WHERE fleet_id = :fleet AND {OWN_REMOVAL_UNRESOLVED}
            UNION ALL
            SELECT record_id, 1, rowid FROM fleet_secret_off_target_removal_intents AS i
              WHERE fleet_id = :fleet AND {OWN_REMOVAL_UNRESOLVED}
         ) ORDER BY record_id COLLATE BINARY, source, intent_rowid"
    ))?;
    let mut local = tx.tx.prepare(
        "SELECT record_id, fleet_id, grant_id, row_key, action_id, more_grants, issued_at_ms,
                record, record_digest FROM fleet_local_revoke_intents WHERE rowid = ?1",
    )?;
    let mut off_target = tx.tx.prepare(
        "SELECT record_id, fleet_id, record_digest, record, record_digest
         FROM fleet_secret_off_target_removal_intents WHERE rowid = ?1",
    )?;
    let mut rows = identities.query(named_params! {
        ":fleet": fleet, ":revoke_kind": encode(&Kind::Revoke)?,
    })?;
    let mut count = 0;
    let mut last_id = None::<String>;
    while let Some(row) = rows.next()? {
        let value = row.get_ref(0)?;
        let id = value.as_str().ok();
        let source: u8 = row.get(1)?;
        let rowid: i64 = row.get(2)?;
        if id.is_none() || id != last_id.as_deref() {
            count += 1;
            last_id = id.map(str::to_owned);
        }
        digest.update(b"R");
        let mut typed_id = Vec::new();
        raw_value(&mut typed_id, value);
        hash_field(digest, &typed_id);
        if id.is_none() {
            digest.update([source]);
            digest.update(rowid.to_be_bytes());
        }
        let (stmt, columns) = if source == 0 {
            (&mut local, 7)
        } else {
            (&mut off_target, 3)
        };
        stmt.query_row([rowid], |row| {
            if let Some(record_digest) = readable_own_digest(row, columns, fleet, id)? {
                digest.update(b"D");
                hash_field(digest, record_digest.as_bytes());
            } else {
                digest.update(b"F");
                hash_field(digest, &own_field_digest(row, columns)?);
            }
            Ok(())
        })?;
    }
    Ok(count)
}

fn readable_own_digest<'a>(
    row: &'a Row<'_>,
    columns: usize,
    fleet: &str,
    id: Option<&str>,
) -> rusqlite::Result<Option<&'a str>> {
    let (Some(id), ValueRef::Blob(bytes), Ok(stored_digest)) = (
        id,
        row.get_ref(columns)?,
        row.get_ref(columns + 1)?.as_str(),
    ) else {
        return Ok(None);
    };
    Ok(match Record::decode(bytes) {
        Ok(Record::Revoke(revoke))
            if revoke.id == id
                && revoke.fleet_id == fleet
                && fingerprint(bytes) == stored_digest =>
        {
            Some(stored_digest)
        }
        _ => None,
    })
}

fn scan_evidence(
    tx: &FleetRecordTransaction<'_, '_>,
    computer: &str,
    fleet: &str,
    now_ms: u64,
    mut offer: impl FnMut(&str, &[u8]),
) -> rusqlite::Result<()> {
    let until = sql_i64(now_ms)?;
    let revoke = encode(&Kind::Revoke)?;
    let grant = encode(&Kind::Grant)?;
    let unreadable: bool = tx.tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM fleet_held_records h WHERE h.fleet_id = ?1 AND (
            h.kind NOT IN (?2, ?3) OR (h.kind = ?2 AND h.deliver_until_ms IS NOT NULL)
            OR (h.kind = ?3 AND (typeof(h.deliver_until_ms) != 'integer' OR h.deliver_until_ms < 0))
         ))",
        params![fleet, revoke, grant],
        |row| row.get(0),
    )?;
    if unreadable {
        return Err(rusqlite::Error::InvalidQuery);
    }

    // These sources have no common sequence. Scan ordinary removals in delivery
    // order, then signed returns in retention order, then grants in delivery order.
    // Readers can rely on removals preceding grants and a fixed order within a snapshot.
    // CROSS JOIN keeps the scan in container order without sorting the container BLOBs.
    let mut ordinary = tx.tx.prepare(
        "SELECT h.record_id, h.record_digest, h.deliver_until_ms, c.container_hash, c.container
         FROM fleet_record_containers c CROSS JOIN fleet_held_records h USING (record_id, record_digest)
         WHERE h.fleet_id = ?1 AND h.kind = ?2 AND (h.deliver_until_ms IS NULL OR h.deliver_until_ms >= ?3)
         ORDER BY c.delivery_order",
    )?;
    scan_rows(
        ordinary.query(params![fleet, revoke, until])?,
        computer,
        fleet,
        Kind::Revoke,
        false,
        &mut offer,
    )?;
    let mut returned = tx.tx.prepare(
        "SELECT record_id, record_digest, NULL, container_hash, container
         FROM fleet_retained_signed_returns NOT INDEXED WHERE fleet_id = ?1 ORDER BY retention_order",
    )?;
    scan_rows(
        returned.query([fleet])?,
        computer,
        fleet,
        Kind::Revoke,
        true,
        &mut offer,
    )?;
    scan_rows(
        ordinary.query(params![fleet, grant, until])?,
        computer,
        fleet,
        Kind::Grant,
        false,
        &mut offer,
    )?;
    Ok(())
}

fn scan_rows(
    mut rows: rusqlite::Rows<'_>,
    computer: &str,
    fleet: &str,
    kind: Kind,
    returned: bool,
    offer: &mut impl FnMut(&str, &[u8]),
) -> rusqlite::Result<()> {
    while let Some(row) = rows.next()? {
        let id = row.get_ref(0)?.as_str()?;
        let digest = row.get_ref(1)?.as_str()?;
        let deadline: Option<u64> = get_sql_optional_uint(row, 2)?;
        let hash = row.get_ref(3)?.as_str()?;
        let bytes = row.get_ref(4)?.as_blob()?;
        let (record, addressed) =
            recovery_evidence(bytes, computer).ok_or(rusqlite::Error::InvalidQuery)?;
        if record.fleet_id != fleet
            || record.kind != kind
            || record.key.id != id
            || record.key.digest != digest
            || record.deliver_until_ms != deadline
            || sha256_hex_of_bytes(bytes) != hash
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        if returned || addressed {
            offer(hash, bytes);
        }
    }
    Ok(())
}

struct Page {
    offset: u64,
    seen: u64,
    used: usize,
    reply: RecoveryInventoryPage,
}

impl Page {
    fn new(offset: u64, to_sign: usize) -> rusqlite::Result<Self> {
        #[derive(Serialize)]
        struct Wrapped<'a> {
            result: &'a RecoveryInventoryPage,
        }

        let reply = RecoveryInventoryPage {
            snapshot: EMPTY_SNAPSHOT.to_owned(),
            containers_b64url: Vec::new(),
            next_cursor: None,
            to_sign,
        };
        let used = serde_json::to_vec(&Wrapped { result: &reply })
            .map_err(|_| rusqlite::Error::InvalidQuery)?
            .len();
        Ok(Self {
            offset,
            seen: 0,
            used,
            reply,
        })
    }

    fn offer<const ENTRY_LIMIT: usize>(&mut self, bytes: &[u8]) {
        let index = self.seen;
        self.seen += 1;
        let page = &mut self.reply.containers_b64url;
        if index != self.offset + page.len() as u64 || page.len() == ENTRY_LIMIT {
            return;
        }
        // Base64url has no JSON escapes. Only the quotes and optional comma add bytes.
        let cost = (bytes.len() * 4).div_ceil(3) + 2 + usize::from(!page.is_empty());
        if self.used + cost <= MAX_WRAPPED_BYTES {
            page.push(URL_SAFE_NO_PAD.encode(bytes));
            self.used += cost;
        }
    }

    fn finish(
        mut self,
        snapshot: String,
        registration: u128,
    ) -> rusqlite::Result<RecoveryInventoryPage> {
        let page = &mut self.reply.containers_b64url;
        while self.offset + (page.len() as u64) < self.seen {
            let cursor = Cursor {
                registration,
                snapshot: &snapshot,
                offset: self.offset + page.len() as u64,
            }
            .encode();
            // Count the continuation only when there is another page. If it displaces
            // an entry, the next offset points to that entry, not to the subsequent one.
            if !page.is_empty()
                && self.used + ",\"next_cursor\":\"\"".len() + cursor.len() <= MAX_WRAPPED_BYTES
            {
                self.reply.next_cursor = Some(cursor);
                break;
            }
            let popped = page.pop().ok_or(rusqlite::Error::InvalidQuery)?;
            self.used -= popped.len() + 2 + usize::from(!page.is_empty());
        }
        self.reply.snapshot = snapshot;
        Ok(self.reply)
    }
}

#[cfg(test)]
#[path = "store_fleet_recovery_inventory_tests.rs"]
mod tests;
