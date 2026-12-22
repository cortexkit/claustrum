use cingulate_grant::{GrantPayload, RecordFacts};
use cortexkit_fleet_records::{Computers, Record};
use rusqlite::{params, Error, Transaction};

use std::collections::HashMap;

use super::{now_ms, read_schema_version, SqliteStore, StoreError, MIGRATIONS};
use crate::store::{GRANT_REVOCATION_SCHEMA_VERSION, SCHEMA_NAMESPACE};

pub(super) fn apply(store: &SqliteStore) -> Result<(), StoreError> {
    let statements = MIGRATIONS
        .iter()
        .find(|migration| migration.version == GRANT_REVOCATION_SCHEMA_VERSION)
        .expect("grant revocation migration is present")
        .statements;
    store.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        if read_schema_version(&tx)? >= GRANT_REVOCATION_SCHEMA_VERSION {
            return Ok(());
        }
        tx.execute_batch(statements)?;
        seed_first_verified_fleet(&tx)?;
        mark_operator_grants(&tx)?;
        tx.execute(
            "INSERT INTO cortexkit_schema_version (namespace, version, applied_at_unix)
             VALUES (?1, ?2, ?3)",
            params![
                SCHEMA_NAMESPACE,
                GRANT_REVOCATION_SCHEMA_VERSION,
                now_ms() / 1_000
            ],
        )?;
        tx.commit()
    })?;
    Ok(())
}

/// How far a grant's creation time may differ from its audit row. The two clocks are
/// read in one operation, the first of them before it waits for the write lock.
const MAX_GRANT_AUDIT_SKEW_MS: u64 = 60_000;

/// Mark the credential grants an operator made at the command line.
///
/// A grant of unknown origin waits at every start until the pending removals are read.
/// Without this step that would hold back every permission made before the update, so a
/// computer whose bus is down could not give any service its token.
///
/// The audit target of a grant is shared by every incarnation of the same permission.
/// Creating a grant that already exists writes no audit row, so the newest row for the
/// target belongs to the grant in the table when it is a creation of the same time.
/// Anything else stays of unknown origin.
fn mark_operator_grants(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let mut newest = HashMap::<String, (String, String, i64)>::new();
    let mut audit = tx.prepare(
        "SELECT credential_id, op, actor, ts_ms FROM audit_log
         WHERE op IN ('grant_create', 'grant_revoke') AND credential_id IS NOT NULL ORDER BY seq",
    )?;
    let mut entries = audit.query([])?;
    while let Some(entry) = entries.next()? {
        newest.insert(entry.get(0)?, (entry.get(1)?, entry.get(2)?, entry.get(3)?));
    }
    let mut grants = tx.prepare(
        "SELECT rowid, 'grant:' || operation || ':' || principal_kind || ':' || principal_id
                || ':' || selector_kind || '|' || selector, created_at_ms
         FROM read_grants",
    )?;
    let mut mark = tx.prepare("UPDATE read_grants SET provenance = 'operator' WHERE rowid = ?1")?;
    let mut rows = grants.query([])?;
    let mut proved = Vec::new();
    while let Some(row) = rows.next()? {
        let (rowid, target, created): (i64, String, i64) = (row.get(0)?, row.get(1)?, row.get(2)?);
        if newest.get(&target).is_some_and(|(op, actor, at)| {
            op == "grant_create"
                && matches!(actor.as_str(), "route-admin" | "offline-cli")
                && at.abs_diff(created) <= MAX_GRANT_AUDIT_SKEW_MS
        }) {
            proved.push(rowid);
        }
    }
    for rowid in proved {
        mark.execute([rowid])?;
    }
    Ok(())
}

fn seed_first_verified_fleet(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    let mut remember = tx.prepare(
        "INSERT INTO first_verified_fleet (grant_id, row_key, fleet_id) VALUES (?1, ?2, ?3)
         ON CONFLICT(grant_id, row_key) DO NOTHING",
    )?;

    // An inert copy was verified even if this vault could not use it. Give those
    // rows precedence over accepted grants. Unverified containers never seed.
    let mut inert = tx.prepare(
        "SELECT fleet_id, record_id, record, payload, record_digest
         FROM fleet_secret_inert_copies ORDER BY rowid",
    )?;
    let mut copies = inert.query([])?;
    while let Some(copy) = copies.next()? {
        let fleet: String = copy.get(0)?;
        let id: String = copy.get(1)?;
        let record: Vec<u8> = copy.get(2)?;
        let payload: Vec<u8> = copy.get(3)?;
        let digest: String = copy.get(4)?;
        if cortexkit_fleet_records::fingerprint(&record) != digest {
            return Err(Error::InvalidQuery);
        }
        let Record::Grant(grant) = Record::decode(&record).map_err(|_| Error::InvalidQuery)? else {
            return Err(Error::InvalidQuery);
        };
        let Computers::Listed(computers) = &grant.computers else {
            return Err(Error::InvalidQuery);
        };
        if grant.id != id || grant.fleet_id != fleet {
            return Err(Error::InvalidQuery);
        }
        let payload = GrantPayload::decode(
            &payload,
            RecordFacts {
                id: &id,
                computers,
                payload_digest: &grant.payload_digest,
                issued_at_ms: i64::try_from(grant.issued_at_ms).map_err(|_| Error::InvalidQuery)?,
            },
        )
        .map_err(|_| Error::InvalidQuery)?;
        if payload.issuer() != grant.issuer {
            return Err(Error::InvalidQuery);
        }
        for row in payload.rows() {
            remember.execute(params![id, row.row_key(), fleet])?;
        }
    }

    let mut accepted = tx.prepare(
        "SELECT g.grant_id, r.row_key, g.fleet_id FROM fleet_accepted_grants g
         JOIN fleet_grant_rows r ON r.grant_id = g.grant_id ORDER BY g.rowid, r.rowid",
    )?;
    let mut rows = accepted.query([])?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let key: String = row.get(1)?;
        let fleet: String = row.get(2)?;
        remember.execute(params![id, key, fleet])?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "store_grant_revocation_migration_tests.rs"]
mod tests;
