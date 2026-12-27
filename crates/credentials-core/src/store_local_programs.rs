//! Which computer a secret for a local program, such as a sudo password, belongs to.
//!
//! A password for a program is good on one computer only, and each computer usually has one
//! of the same name. So such a secret syncs under an address, `<name>@<machine id>`, that no
//! secret name can equal, and only the computer in the address gets a row in
//! `agent_secrets` from it. Every use reads that table, so another computer's vault has
//! nothing to answer with.
//!
//! A vault can also change its computer: it is restored on another one, or the computer gets
//! a new identity. The rows therefore record the machine id they were saved under, and a row
//! of another machine id is not used either.

use super::{
    federation_store::{read_setting, write_setting_tx},
    *,
};
use crate::{
    agent_secret,
    federation::{is_lower_hex_16_bytes, MEMBER_ID_PREFIX, SELF_MEMBER_SETTING},
};
use rusqlite::{Connection, Transaction};

/// The machine id of the computer that this vault last started on. Empty when it last
/// started without learning one; absent when it never learned one.
pub(super) const OWN_COMPUTER: &str = "secret.local_program_computer";
/// `{incarnation: machine id}` for the rows of secrets for local programs.
const ROW_COMPUTERS: &str = "secret.local_program_rows";

pub(super) fn address(name: &str, machine: &str) -> String {
    format!("{name}@{machine}")
}

/// The name and the machine id of an address; `None` for a plain secret name.
pub(super) fn split_address(id: &str) -> Option<(&str, &str)> {
    let (name, machine) = id.split_once('@')?;
    (agent_secret::validate_name(name).is_ok() && is_lower_hex_16_bytes(machine))
        .then_some((name, machine))
}

pub(super) fn recorded_computer(conn: &Connection) -> rusqlite::Result<Option<String>> {
    read_setting(conn, OWN_COMPUTER)
}

/// The machine id of this computer, as the last start recorded it.
pub(super) fn own_computer(conn: &Connection) -> rusqlite::Result<Option<String>> {
    Ok(recorded_computer(conn)?.filter(|machine| is_lower_hex_16_bytes(machine)))
}

pub(super) fn record_computer_tx(tx: &Transaction<'_>, machine: &str) -> rusqlite::Result<()> {
    write_setting_tx(tx, OWN_COMPUTER, machine)
}

pub(super) type RowComputers = BTreeMap<String, String>;

/// A damaged record names no computer, and then no row is used until the next start has
/// written it again.
pub(super) fn row_computers(conn: &Connection) -> rusqlite::Result<RowComputers> {
    Ok(read_setting(conn, ROW_COMPUTERS)?
        .and_then(|stored| serde_json::from_str(&stored).ok())
        .unwrap_or_default())
}

pub(super) struct LocalRow {
    pub(super) name: String,
    pub(super) incarnation: String,
    /// `None` until the vault learns the machine id of its computer.
    pub(super) computer: Option<String>,
}

pub(super) fn rows(conn: &Connection) -> rusqlite::Result<Vec<LocalRow>> {
    let mut stmt = conn.prepare(
        "SELECT name, incarnation FROM agent_secrets WHERE kind = 'local_program' ORDER BY name",
    )?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let mut computers = row_computers(conn)?;
    Ok(rows
        .into_iter()
        .map(|(name, incarnation)| LocalRow {
            computer: computers.remove(&incarnation),
            name,
            incarnation,
        })
        .collect())
}

fn row(conn: &Connection, name: &str) -> rusqlite::Result<Option<LocalRow>> {
    Ok(rows(conn)?.into_iter().find(|row| row.name == name))
}

/// Record the computers of the rows, and forget those of rows that are gone.
pub(super) fn write_row_computers_tx(
    tx: &Transaction<'_>,
    mut computers: RowComputers,
) -> rusqlite::Result<()> {
    let present: BTreeSet<_> = rows(tx)?.into_iter().map(|row| row.incarnation).collect();
    computers.retain(|incarnation, _| present.contains(incarnation));
    if computers == row_computers(tx)? {
        return Ok(());
    }
    let stored = serde_json::to_string(&computers)
        .map_err(|_| rusqlite_err("could not encode the computers of local-program secrets"))?;
    write_setting_tx(tx, ROW_COMPUTERS, &stored)
}

pub(super) fn bind_row_tx(
    tx: &Transaction<'_>,
    incarnation: &str,
    machine: &str,
) -> rusqlite::Result<()> {
    let mut computers = row_computers(tx)?;
    computers.insert(incarnation.to_owned(), machine.to_owned());
    write_row_computers_tx(tx, computers)
}

/// A secret for a local program was saved here, so it belongs to this computer. Call this
/// after the row is written and before its sync projection. Without a known machine id the
/// row stays unbound, works here and doesn't sync until a start learns the id.
pub(super) fn bind_new_row_tx(tx: &Transaction<'_>, incarnation: &str) -> rusqlite::Result<()> {
    match own_computer(tx)? {
        Some(machine) => bind_row_tx(tx, incarnation, &machine),
        None => Ok(()),
    }
}

/// Whether this computer may use the secret for a local program with this incarnation.
pub(super) fn usable_here(conn: &Connection, incarnation: &str) -> rusqlite::Result<bool> {
    Ok(row_computers(conn)?.remove(incarnation) == own_computer(conn)?)
}

/// Whether the secret for a local program with this incarnation surely belongs to another
/// computer. While this computer's machine id is unknown, nothing is sure: the secret isn't
/// used, but no listing may advise to delete it, because that would delete it everywhere.
pub(super) fn of_another_computer(conn: &Connection, incarnation: &str) -> rusqlite::Result<bool> {
    Ok(own_computer(conn)?.is_some() && !usable_here(conn, incarnation)?)
}

/// The id under which a secret of this name takes part in sync: the address of a row for a
/// local program, and the name itself for every other secret. An address stays as it is.
pub(super) fn synced_id(conn: &Connection, name: &str) -> rusqlite::Result<String> {
    Ok(match row(conn, name)? {
        Some(LocalRow {
            computer: Some(machine),
            ..
        }) => address(name, &machine),
        _ => name.to_owned(),
    })
}

/// The name in `agent_secrets` that a synced id stands for on this computer. `None` for a
/// secret of another computer, which has no row here and never gets one.
pub(super) fn row_name<'a>(conn: &Connection, id: &'a str) -> rusqlite::Result<Option<&'a str>> {
    let Some((name, machine)) = split_address(id) else {
        return Ok(Some(id));
    };
    // A row that was kept from another computer still stands for its own address, so that a
    // change of it reaches the right item.
    let here = own_computer(conn)?.as_deref() == Some(machine)
        || row(conn, name)?.is_some_and(|row| row.computer.as_deref() == Some(machine));
    Ok(here.then_some(name))
}

/// Whether `given`, a `computer` from a listing, means the computer with this machine id.
///
/// A listing names a paired computer by the fingerprint of its pairing and any other one by
/// its machine id. A fingerprint that this vault never exchanged items with can't be
/// checked here; the caller has compared the reviewed items, whose ids are unique.
pub(super) fn names_computer(
    conn: &Connection,
    given: &str,
    machine: &str,
) -> rusqlite::Result<bool> {
    let id = given.strip_prefix(MEMBER_ID_PREFIX).unwrap_or(given);
    if id == machine {
        return Ok(true);
    }
    let own = read_setting(conn, SELF_MEMBER_SETTING)?;
    if own
        .as_deref()
        .and_then(|own| own.strip_prefix(MEMBER_ID_PREFIX))
        == Some(id)
    {
        return Ok(false);
    }
    let mut stmt = conn.prepare("SELECT box FROM sync_peers WHERE fingerprint = ?1")?;
    let boxes = stmt
        .query_map([id], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(is_lower_hex_16_bytes(id)
        && (boxes.is_empty() || boxes.iter().any(|known| known == machine)))
}

/// The `fed-computer:` id of a computer: its pairing's fingerprint, or its machine id if it
/// isn't paired here now.
pub(super) fn member_id(conn: &Connection, machine: &str) -> rusqlite::Result<String> {
    let fingerprint: Option<String> = conn
        .query_row(
            "SELECT fingerprint FROM sync_peers WHERE box = ?1 AND removed = 0
             ORDER BY fingerprint LIMIT 1",
            [machine],
            |r| r.get(0),
        )
        .optional()?;
    Ok(format!(
        "{MEMBER_ID_PREFIX}{}",
        fingerprint.as_deref().unwrap_or(machine)
    ))
}

/// The listed `fed-computer:` id of `machine`: the current roster's pairing fingerprint
/// when the roster names `machine`, and otherwise `stored_member_id` (the result of
/// [`member_id`], so the lowest live stored pairing or the machine id).
///
/// The listing and step 1 of deleting another computer's password both use this, so a
/// listed id and a request's target id never come from two different mappings.
pub(super) fn listed_computer_id(
    machine: &str,
    stored_member_id: &str,
    paired: Option<&BTreeMap<String, String>>,
) -> String {
    match paired.and_then(|paired| paired.get(machine)) {
        Some(fingerprint) => format!("{MEMBER_ID_PREFIX}{fingerprint}"),
        None => stored_member_id.to_owned(),
    }
}
