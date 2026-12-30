//! Whether a vault never held anything of a person, so that a recovery may take its place.
//!
//! The question is answered with yes only for rows that are known to come from the vault
//! itself at its first starts, or from a module that Setup starts before a person has kept a
//! recovery key. They write the same again into the vault that takes its place. Once Setup
//! has started every module, that is no longer so: other devices know this computer by the
//! identity that Connected Devices keeps here. A table, a credential, a setting or an audit
//! entry that isn't listed here counts as something of a person, so a later kind of row
//! makes this answer no until somebody has looked at it.

use super::{
    access_switches::ACCESS_SWITCHES, installation_token::CORTEXKIT_GITHUB_RECORD_ID,
    policy_token::AUTHORIZATION_MODE_SETTING, sync_key::SYNC_KEY_RECORD_ID, *,
};
use std::path::Path;

/// Tables whose rows are only a consequence of the rows checked below.
const BOOKKEEPING: &[&str] = &[
    "bot_grants_view",
    "cortexkit_fence",
    "cortexkit_owner",
    "cortexkit_schema_version",
    "declared_grant_sets",
    "fleet_guard_state",
    "grants_generation",
    "secret_edit_initialization",
    "secret_permission_state",
    "sqlite_sequence",
    "sync_state",
];

/// What the audit entry names when a new vault began with approval cards.
const NEW_VAULT_MODE: &str = "authorization-mode|grants|new-vault";

/// Whether the vault in `data_dir` is provably empty. Hold its writer lease: a running
/// vault could store something right after this was asked. Anything unreadable is a no.
pub fn vault_never_held_anything(data_dir: &Path) -> bool {
    crate::usable::open_store_read_only(&data_dir.join("store.db"))
        .is_ok_and(|conn| never_held_anything(data_dir, &conn))
}

/// The same question over a connection that is open already.
pub(crate) fn never_held_anything(data_dir: &Path, conn: &rusqlite::Connection) -> bool {
    // Files that exist only once somebody made a recovery key or signed something.
    let no_files = ["recovery", "signed-payloads", "signed-envelopes"]
        .iter()
        .all(|folder| match std::fs::read_dir(data_dir.join(folder)) {
            Ok(mut entries) => entries.next().is_none(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        });
    no_files && matches!(table_with_foreign_rows(conn), Ok(None))
}

/// The first table with a row that the vault didn't write by itself.
fn table_with_foreign_rows(conn: &rusqlite::Connection) -> rusqlite::Result<Option<String>> {
    let tables = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables {
        let fine = match table.as_str() {
            "credentials" => own_credentials(conn)?,
            "auth_events" => own_auth_events(conn)?,
            "audit_log" => own_audit(conn)?,
            "settings" => own_settings(conn)?,
            "vault_secrets" => !exists(
                conn,
                "SELECT 1 FROM vault_secrets WHERE name != ?1",
                [AUDIT_KEY_SECRET_NAME],
            )?,
            // Where the items stand that the vault offers to a person's other computers.
            // Its own record is offered too.
            "sync_name_backing" | "sync_owned_items" => own_sync_items(conn, &table)?,
            name if BOOKKEEPING.contains(&name) => true,
            name => {
                let quoted = name.replace('"', "\"\"");
                !exists(conn, &format!("SELECT 1 FROM \"{quoted}\""), [])?
            }
        };
        if !fine {
            return Ok(Some(table));
        }
    }
    Ok(None)
}

fn exists(
    conn: &rusqlite::Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<bool> {
    conn.prepare(sql)?.exists(params)
}

fn own_id(id: &str) -> bool {
    use crate::fleet::{BUS_KEY_ID, RECORD_KEY_ID, WRAP_KEY_ID};
    [
        claustrum_model::agent_secret::DEPOSIT_KEY_ID,
        SYNC_KEY_RECORD_ID,
        CORTEXKIT_GITHUB_RECORD_ID,
        RECORD_KEY_ID,
        WRAP_KEY_ID,
        BUS_KEY_ID,
    ]
    .into_iter()
    .chain(crate::signing::BUS_SIGNING_KEY_IDS)
    .any(|own| own == id)
}

/// Only by name: a person who replaced one of these left an audit entry of another actor.
fn own_credentials(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare("SELECT credential_id FROM credentials")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if !own_id(&row.get::<_, String>(0)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn own_sync_items(conn: &rusqlite::Connection, table: &str) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare(&format!("SELECT domain, name FROM {table}"))?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(0)? != "credential" || !own_id(&row.get::<_, String>(1)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn own_settings(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare("SELECT name, value FROM settings")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let (name, value): (String, String) = (row.get(0)?, row.get(1)?);
        let own = match (name.as_str(), value.as_str()) {
            (AUTHORIZATION_MODE_SETTING, "grants") => true,
            // The vault learns its own name among a person's computers by itself.
            (crate::federation::SELF_MEMBER_SETTING, _) => true,
            // Nobody has answered an access request yet.
            ("access.answers_cursor", "0") => true,
            (super::federation_store::LOGIN_SHARING_SETTING, "true") => true,
            // A note about the vault's own work at a start.
            (super::metadata::TOKEN_ENDS_FILLED_SETTING, _) => true,
            (super::local_programs::OWN_COMPUTER, _) => true,
            (name, "true") => ACCESS_SWITCHES.iter().any(|(switch, _)| *switch == name),
            _ => false,
        };
        if !own {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The first use of each permission by a module. What it used is of no matter: a credential
/// of a person leaves its own rows, also after it was removed. Only modules: another program
/// asks after a person let it in.
fn own_auth_events(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare("SELECT kind, principal_kind FROM auth_events")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        let principal: Option<String> = row.get(1)?;
        if kind != AuthEventKind::ScopedFirstUse.as_str()
            || principal.as_deref() != Some("reserved")
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn own_audit(conn: &rusqlite::Connection) -> rusqlite::Result<bool> {
    let mut statement = conn.prepare("SELECT op, credential_id, actor FROM audit_log")?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let op: String = row.get(0)?;
        let id: Option<String> = row.get(1)?;
        let actor: String = row.get(2)?;
        let is = |known: AuditOp| known.as_str() == op;
        let by_setup = match (id.as_deref(), actor.as_str()) {
            // What a module may do comes with the module, noted when it connects.
            (_, module) if is(AuditOp::DeclarationSeen) => module.starts_with("reserved:"),
            // The settings file is the person's, but it stays where it is.
            (None, file) if file.starts_with("config:") => is(AuditOp::LoginSharingSet),
            _ => false,
        };
        if by_setup {
            continue;
        }
        let own = match id.as_deref() {
            _ if is(AuditOp::FederationSelfSet) => true,
            None => ACCESS_SWITCHES.into_iter().any(|(_, op)| is(op)),
            Some(NEW_VAULT_MODE) => is(AuditOp::AgentPolicySwitch),
            Some(id) if own_id(id) => [
                AuditOp::Put,
                AuditOp::Overwrite,
                AuditOp::FleetKeyCreate,
                AuditOp::SecretDepositKeyCreate,
            ]
            .into_iter()
            .any(is),
            Some(_) => false,
        };
        if !own || actor != "vault" {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
#[path = "store_unused_tests.rs"]
mod tests;
