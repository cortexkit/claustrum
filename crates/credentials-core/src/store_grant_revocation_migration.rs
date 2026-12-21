use cingulate_grant::{GrantPayload, RecordFacts};
use cortexkit_fleet_records::{Computers, Record};
use rusqlite::{params, Error, Transaction};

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
