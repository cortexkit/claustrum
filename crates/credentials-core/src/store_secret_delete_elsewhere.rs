//! Step 1 of `secret.delete` for another computer's local-program password: the v3
//! statement request and the pending-request binding it stores.
//!
//! A v3 request names the target by its listed `fed-computer:` id and by every version in
//! the listed `sync.items`. Its pending row is an ordinary `delete` row with no schema
//! change: `secret_name` holds the plain password name and `incarnation` holds the sync
//! address `<name>@<machine id>`. A row in this vault's own `agent_secrets` has a
//! 32-character lowercase hex incarnation with no `@`, so a local delete never removes
//! or reuses a v3 request row and a v3 request never points at a local row.

use super::*;
use crate::agent_secret::{
    self, ApprovalEnvelope, DeleteStatementV3, DeleteStatementV3Item, SecretError,
};
use crate::federation::{is_lower_hex_16_bytes, valid_member_id, MEMBER_ID_PREFIX};
use crate::store::sync::live;
use crate::store::{local_programs, valid_sync_items, SyncResolveCandidate};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The binding a v3 delete request stores in `secret_pending_requests`.
///
/// Construction and parsing both go through `split_address` and name validation, so a
/// binding always names a plain local-program password name and a canonical
/// `<name>@<machine id>` address whose machine part is 32 lowercase hex digits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::store) struct ElsewhereDeleteBinding {
    name: String,
    address: String,
}

impl ElsewhereDeleteBinding {
    /// Build the binding for `name` on target machine `machine`.
    pub(in crate::store) fn new(name: &str, machine: &str) -> Option<Self> {
        agent_secret::validate_name(name).ok()?;
        if !is_lower_hex_16_bytes(machine) {
            return None;
        }
        Self::from_address(&local_programs::address(name, machine))
    }

    /// Parse a strict `<name>@<machine id>` address.
    pub(in crate::store) fn from_address(address: &str) -> Option<Self> {
        let (name, machine) = local_programs::split_address(address)?;
        agent_secret::validate_name(name).ok()?;
        if local_programs::address(name, machine) != address {
            return None;
        }
        Some(Self {
            name: name.to_owned(),
            address: address.to_owned(),
        })
    }

    pub(in crate::store) fn name(&self) -> &str {
        &self.name
    }

    pub(in crate::store) fn address(&self) -> &str {
        &self.address
    }
}

/// The local collision check, without a roster: whether a machine other than
/// `pinned_machine` also has the `fed-computer:` id's hex part.
///
/// Another machine has that id when any of its live stored pairings (`removed = 0`) has
/// that fingerprint — including a fingerprint that isn't that machine's lowest, and
/// including when `pinned_machine` also has that id — or when it has a password saved
/// here, has no live stored pairing, and its machine id equals that hex part.
/// `machines_with_passwords` comes from backing rows and `Live::update_needed`
/// addresses. Removed pairing rows never count anywhere in this check.
pub(in crate::store) fn has_local_id_collision(
    conn: &rusqlite::Connection,
    pinned_machine: &str,
    target_hex: &str,
    machines_with_passwords: &BTreeSet<String>,
) -> rusqlite::Result<bool> {
    let paired_elsewhere: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_peers WHERE fingerprint=?1 AND box<>?2 AND removed=0)",
        rusqlite::params![target_hex, pinned_machine],
        |r| r.get(0),
    )?;
    if paired_elsewhere {
        return Ok(true);
    }
    if target_hex == pinned_machine || !machines_with_passwords.contains(target_hex) {
        return Ok(false);
    }
    let target_paired: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_peers WHERE box=?1 AND removed=0)",
        [target_hex],
        |r| r.get(0),
    )?;
    Ok(!target_paired)
}

fn computer_hex(computer: &str) -> Option<&str> {
    computer
        .strip_prefix(MEMBER_ID_PREFIX)
        .filter(|_| valid_member_id(computer))
}

/// Whether statement bytes carry the v3 delete tag, before checking expiry, consumption or
/// statement validity. A stored request row with this tag makes its item a v3 item.
pub(in crate::store) fn statement_has_v3_tag(bytes: &[u8]) -> bool {
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .as_ref()
        .and_then(|value| value.get("v"))
        .and_then(Value::as_str)
        == Some(agent_secret::DELETE_STATEMENT_V3)
}

/// Whether the stored request row for `request_id` holds a v3 delete statement. An unknown
/// request id is not a v3 row (it is an unknown request).
pub(in crate::store) fn pending_row_is_v3(
    conn: &rusqlite::Connection,
    request_id: &str,
) -> rusqlite::Result<bool> {
    let bytes: Option<Vec<u8>> = conn
        .query_row(
            "SELECT statement_bytes FROM secret_pending_requests WHERE request_id=?1",
            [request_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(bytes.is_some_and(|bytes| statement_has_v3_tag(&bytes)))
}

/// An envelope with more than one item must refuse every item `approval_invalid` before any
/// per-item sync check when any item's stored request row holds a v3 statement.
pub(in crate::store) fn envelope_has_mixed_or_multiple_v3(
    conn: &rusqlite::Connection,
    envelope: &ApprovalEnvelope,
) -> rusqlite::Result<bool> {
    if envelope.items.len() <= 1 {
        return Ok(false);
    }
    for item in &envelope.items {
        if pending_row_is_v3(conn, &item.request_id)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A v3 delete's pinned target, read back from the checked statement and its pending
/// row's typed address binding.
///
/// `computer` is only the statement's `secret.computer` (`fed-computer:` id), never the
/// serving vault's `member_id`, a sync writer or a caller label. `machine` is the pinned
/// machine id from the address binding and is never recomputed from a roster.
#[derive(Clone, Debug)]
pub(in crate::store) struct ElsewhereDeleteTarget {
    binding: ElsewhereDeleteBinding,
    machine: String,
    computer: String,
    items: Vec<SyncResolveCandidate>,
}

impl ElsewhereDeleteTarget {
    pub(in crate::store) fn from_binding(
        binding: ElsewhereDeleteBinding,
        computer: &str,
        items: &[SyncResolveCandidate],
    ) -> Option<Self> {
        let (_, machine) = local_programs::split_address(binding.address())?;
        computer_hex(computer)?;
        Some(Self {
            machine: machine.to_owned(),
            binding,
            computer: computer.to_owned(),
            items: items.to_vec(),
        })
    }

    pub(in crate::store) fn name(&self) -> &str {
        self.binding.name()
    }

    pub(in crate::store) fn computer(&self) -> &str {
        &self.computer
    }

    pub(in crate::store) fn machine(&self) -> &str {
        &self.machine
    }

    /// Whether both targets name the same pinned address, listed computer and complete
    /// reviewed item set.
    pub(in crate::store) fn same_review(&self, other: &Self) -> bool {
        self.binding.address() == other.binding.address()
            && self.computer == other.computer
            && self.items == other.items
    }
}

/// Domain checks for an already pinned v3 target, shared by the preview and the commit
/// that approves or refuses that preview's request.
///
/// Never queries a roster or recomputes the target machine. Reply precedence is: first
/// own machine or a local row (also one kept from another computer) gives `not_found`,
/// then unreadable data at the exact address gives `sync_update_needed`, then a local id
/// collision gives `not_found`, then a mismatch of the complete readable item set gives
/// `not_found`.
pub(in crate::store) fn check_pinned_elsewhere_domain(
    conn: &rusqlite::Connection,
    key: &MasterKey,
    binding: &ElsewhereDeleteBinding,
    computer: &str,
    reviewed: &[SyncResolveCandidate],
) -> rusqlite::Result<Result<(), SecretError>> {
    let Some(target_hex) = computer_hex(computer) else {
        return Ok(Err(SecretError::NotFound));
    };
    let Some((_, pinned_machine)) = local_programs::split_address(binding.address()) else {
        return Ok(Err(SecretError::NotFound));
    };
    if local_programs::row_name(conn, binding.address())?.is_some() {
        return Ok(Err(SecretError::NotFound));
    }
    let (machines_with_passwords, live_by_address) = live::local_program_live_snapshot(conn, key)?;
    let current = live_by_address.get(binding.address());
    if current.is_some_and(|state| state.needs_update) {
        return Ok(Err(SecretError::SyncUpdateNeeded));
    }
    if has_local_id_collision(conn, pinned_machine, target_hex, &machines_with_passwords)? {
        return Ok(Err(SecretError::NotFound));
    }
    let current_items: &[SyncResolveCandidate] =
        current.map_or(&[], |state| state.items.as_slice());
    if current_items != reviewed {
        return Ok(Err(SecretError::NotFound));
    }
    Ok(Ok(()))
}

/// Select the target machine and address for a well-formed `(name, computer, items)`
/// request, applying rules 1–4 in order and nothing after them.
///
/// The universe of machines for rule 1 is the roster's machines (when a roster was
/// given), machines with a live stored pairing, and machines with a password saved
/// here (from backing rows and `Live::update_needed` addresses). A machine's id in
/// that universe is its roster fingerprint first, then its lowest live stored
/// pairing, then its machine id — the same projection `programs_elsewhere` uses.
fn resolve_elsewhere_target(
    tx: &rusqlite::Transaction<'_>,
    key: &MasterKey,
    name: &str,
    computer: &str,
    reviewed: &[SyncResolveCandidate],
    paired: Option<&BTreeMap<String, String>>,
) -> rusqlite::Result<Result<ElsewhereDeleteBinding, SecretError>> {
    let Some(target_hex) = computer_hex(computer) else {
        return Ok(Err(SecretError::InvalidParams));
    };
    let (machines_with_passwords, live_by_address) = live::local_program_live_snapshot(tx, key)?;

    // Rule 1: the listed id must mean exactly one machine, with no second machine
    // holding that fingerprint in live stored pairings or as an unpaired machine id.
    let mut universe: BTreeSet<String> = machines_with_passwords.clone();
    if let Some(paired) = paired {
        universe.extend(paired.keys().cloned());
    }
    {
        let mut stmt = tx.prepare("SELECT DISTINCT box FROM sync_peers WHERE removed=0")?;
        for machine in stmt.query_map([], |r| r.get::<_, String>(0))? {
            universe.insert(machine?);
        }
    }
    let mut selected = Vec::new();
    for machine in &universe {
        let stored_member = local_programs::member_id(tx, machine)?;
        if local_programs::listed_computer_id(machine, &stored_member, paired) == computer {
            selected.push(machine.as_str());
        }
    }
    if selected.len() != 1 {
        return Ok(Err(SecretError::NotFound));
    }
    let pinned_machine = selected[0];
    if has_local_id_collision(tx, pinned_machine, target_hex, &machines_with_passwords)? {
        return Ok(Err(SecretError::NotFound));
    }

    // Rule 2: the address must belong to another computer and have no local row here.
    let Some(binding) = ElsewhereDeleteBinding::new(name, pinned_machine) else {
        return Ok(Err(SecretError::NotFound));
    };
    if local_programs::row_name(tx, binding.address())?.is_some() {
        return Ok(Err(SecretError::NotFound));
    }

    // Rule 3: unreadable data at the exact address asks for a vault update first, even
    // when no version there is readable or no backing row was ever written.
    let current = live_by_address.get(binding.address());
    if current.is_some_and(|state| state.needs_update) {
        return Ok(Err(SecretError::SyncUpdateNeeded));
    }

    // Rule 4: the reviewed set must be exactly the complete current set of readable
    // live versions. Values may differ: every listed version is named and none is kept.
    let current_items: &[SyncResolveCandidate] =
        current.map_or(&[], |state| state.items.as_slice());
    if current_items != reviewed {
        return Ok(Err(SecretError::NotFound));
    }
    Ok(Ok(binding))
}

impl EncryptedStore {
    /// Store or reuse the v3 delete statement request for one other computer's
    /// local-program password, inside the caller's transaction.
    ///
    /// Reuse is by full canonical statement bytes for the same target address, plain
    /// name, serving member and reviewed versions, so a repeat never extends expiry.
    pub(in crate::store) fn secret_delete_elsewhere_request_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        name: &str,
        computer: &str,
        items: &[SyncResolveCandidate],
        paired: Option<&BTreeMap<String, String>>,
        now: i64,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        let member = match phone::self_member(tx) {
            Ok(member) => member,
            Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
            Err(error) => return Ok(Err(error)),
        };
        if let Err(error) = agent_secret::validate_name(name) {
            return Ok(Err(error.into()));
        }
        let mut reviewed = items.to_vec();
        reviewed.sort_by(|a, b| a.item_id.as_bytes().cmp(b.item_id.as_bytes()));
        if computer_hex(computer).is_none() || !valid_sync_items(&reviewed) {
            return Ok(Err(SecretError::InvalidParams));
        }

        let binding =
            match resolve_elsewhere_target(tx, &self.key, name, computer, &reviewed, paired)? {
                Ok(binding) => binding,
                Err(error) => return Ok(Err(error)),
            };

        // Past this point the request is issued. Keep earlier live statements until
        // expiration, as for local deletes, so a stale answer still finds its row.
        tx.execute(
            "DELETE FROM secret_pending_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2",
            rusqlite::params![now, member],
        )?;
        let v3_items: Vec<DeleteStatementV3Item> = reviewed
            .iter()
            .map(|item| DeleteStatementV3Item {
                item_id: item.item_id.clone(),
                version: item.version,
            })
            .collect();
        let prior = {
            let mut query = tx.prepare(
                "SELECT request_id,statement_bytes,request_expires_at_ms FROM secret_pending_requests \
                 WHERE request_kind='delete' AND incarnation=?1 AND secret_name=?2 AND member_id=?3 \
                 ORDER BY request_expires_at_ms DESC, request_id DESC",
            )?;
            let mut rows = query.query(rusqlite::params![binding.address(), name, member])?;
            let mut found = None;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let bytes: Vec<u8> = row.get(1)?;
                let expiry: i64 = row.get(2)?;
                let same = DeleteStatementV3::new(&id, &member, name, computer, &v3_items, expiry)
                    .and_then(|statement| statement.canonical_bytes())
                    .is_ok_and(|expected| expected == bytes);
                if same {
                    found = Some((id, bytes, expiry));
                    break;
                }
            }
            found
        };
        let (id, bytes, expiry) = match prior {
            Some(prior) => prior,
            None => {
                let id = agent_secret::request_id(now)
                    .map_err(|_| rusqlite_err("request id generation failed"))?;
                let expiry = now + agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS;
                let statement =
                    match DeleteStatementV3::new(&id, &member, name, computer, &v3_items, expiry) {
                        Ok(statement) => statement,
                        Err(error) => return Ok(Err(error)),
                    };
                let bytes = statement
                    .canonical_bytes()
                    .map_err(|_| rusqlite_err("statement encoding failed"))?;
                let digest = phone::hex(&payload_hash(&bytes));
                tx.execute(
                    "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms) VALUES (?1,'delete',?2,?3,?4,?5,?6,?7)",
                    rusqlite::params![
                        id,
                        binding.name(),
                        binding.address(),
                        member,
                        bytes,
                        digest,
                        expiry
                    ],
                )?;
                (id, bytes, expiry)
            }
        };
        Ok(Ok(
            json!({"status":"approval_required","request_id":id,"statement_b64url":URL_SAFE_NO_PAD.encode(bytes),"expires_at_ms":expiry}),
        ))
    }

    /// Step 1 of `secret.delete` for another computer's local-program password on the
    /// trusted desktop route. `paired` is the optional current target roster (machine
    /// id to pairing fingerprint) from the same source a fleet-mode `secret.list` uses;
    /// `None` or a map without the machine falls back to stored pairings.
    pub fn secret_desktop_delete_elsewhere_request(
        &self,
        name: &str,
        computer: &str,
        items: &[SyncResolveCandidate],
        paired: Option<&BTreeMap<String, String>>,
        clock: impl FnOnce() -> i64,
    ) -> Result<Value, SecretError> {
        self.fenced_write(|tx| {
            if let Some(refusal) =
                super::operator::serving_home_role_conn(tx).phone_deposit_refusal()
            {
                return Ok(refusal);
            }
            self.secret_delete_elsewhere_request_tx(tx, name, computer, items, paired, clock())
        })
        .map_err(|_| SecretError::StoreError)?
    }
}

#[cfg(test)]
#[path = "store_secret_delete_elsewhere_tests.rs"]
mod tests;
