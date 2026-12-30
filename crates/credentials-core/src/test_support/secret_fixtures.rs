use crate::agent_secret::SecretScope;
use crate::store::{fleet_records::secrets::secret_scope, secret_coverage};
use rusqlite::{params, Connection, OptionalExtension, Transaction};

/// Pin a sample's secret identifier without changing its website rule IDs. Callers also update
/// any rows already pinned to the secret in the same transaction.
pub fn pin_incarnation(
    tx: &Transaction<'_>,
    name: &str,
    incarnation: &str,
    envelope: Option<&[u8]>,
) -> rusqlite::Result<()> {
    tx.execute_batch("PRAGMA defer_foreign_keys = ON")?;
    tx.execute(
        "UPDATE agent_secret_rules SET incarnation = ?1
         WHERE incarnation = (SELECT incarnation FROM agent_secrets WHERE name = ?2)",
        params![incarnation, name],
    )?;
    if tx.execute(
        "UPDATE agent_secrets SET incarnation = ?1, envelope = COALESCE(?3, envelope) WHERE name = ?2",
        params![incarnation, name, envelope],
    )? != 1
    {
        return Err(rusqlite::Error::QueryReturnedNoRows);
    }
    Ok(())
}

/// Attach the same rule IDs that preparing a real website permission would capture. When a
/// recorded statement is narrower than the saved scope, pass the recorded scope as `reviewed`.
pub fn website_review(
    conn: &Connection,
    name: &str,
    incarnation: &str,
    reviewed: Option<&SecretScope>,
) -> rusqlite::Result<Option<String>> {
    let (_, scope) = secret_scope(conn, name)?
        .filter(|(current, _)| current == incarnation)
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    secret_coverage::snapshot(conn, incarnation, &scope, reviewed)
}

/// Seed rule IDs after inserting a sample secret directly at a fixed incarnation.
pub fn seed_website_rules(conn: &Connection, name: &str) -> rusqlite::Result<()> {
    let (incarnation, scope) =
        secret_scope(conn, name)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    let existing = conn
        .query_row(
            "SELECT 1 FROM agent_secret_rules WHERE incarnation = ?1 LIMIT 1",
            [&incarnation],
            |_| Ok(()),
        )
        .optional()?;
    if existing.is_none() {
        secret_coverage::seed_rules(conn, &incarnation, &scope)?;
    }
    Ok(())
}
