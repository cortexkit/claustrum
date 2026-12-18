use cingulate_grant::GrantPayload;
use rusqlite::{params, OptionalExtension};

use super::{encode, sql_i64, AcceptedGrant, FleetRecordTransaction, RecordAnswer, RecordKey};

pub(crate) struct PreparedSecret {
    pub answer_request_id: Option<String>,
    pub destination: String,
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn prepared_secret(
        &self,
        key: &RecordKey,
        record: &[u8],
        payload_digest: &str,
        payload: &[u8],
    ) -> rusqlite::Result<Option<PreparedSecret>> {
        self.tx
            .query_row(
                "SELECT CASE WHEN flow_install_id IS NULL THEN request_id END, destination
             FROM secret_prepared_records WHERE record_id = ?1 AND record_digest = ?2
               AND payload_digest = ?3 AND record = ?4 AND payload = ?5 AND active = 1
               AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations WHERE record_id = ?1)",
                params![key.id, key.digest, payload_digest, record, payload],
                |row| {
                    Ok(PreparedSecret {
                        answer_request_id: row.get(0)?,
                        destination: row.get(1)?,
                    })
                },
            )
            .optional()
    }

    pub(crate) fn pending_secret_answer_hashes(
        &self,
        request_id: &str,
        now: u64,
    ) -> rusqlite::Result<Vec<String>> {
        let mut stmt = self.tx.prepare(
            "SELECT container_hash FROM secret_pending_answers
             WHERE request_id = ?1 AND expires_at_ms > ?2 AND container_hash IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![request_id, sql_i64(now)?], |row| row.get(0))?;
        rows.collect()
    }

    /// Void the preparation tied to the exact rejected answer. The answer producer owns
    /// consuming the pending answer and advancing or replacing its request generation.
    pub(crate) fn invalidate_rejected_secret_answer(
        &self,
        key: &RecordKey,
        hash: &str,
    ) -> rusqlite::Result<()> {
        self.tx.execute(
            "UPDATE secret_prepared_records SET active = 0
             WHERE record_id = ?1 AND record_digest = ?2 AND active = 1 AND flow_install_id IS NULL
               AND EXISTS (SELECT 1 FROM secret_pending_answers a
                           WHERE a.request_id = secret_prepared_records.request_id
                             AND a.container_hash = ?3)",
            params![key.id, key.digest, hash],
        )?;
        Ok(())
    }

    pub(crate) fn accept_secret_grant(
        &self,
        grant: &AcceptedGrant,
        payload: &GrantPayload,
        hash: &str,
        answer: &RecordAnswer,
    ) -> rusqlite::Result<bool> {
        if !self.insert_accepted_grant(grant, hash, answer)? {
            return Ok(false);
        }
        for row in payload.rows() {
            let methods = row.methods().map(|methods| encode(&methods)).transpose()?;
            if self.tx.execute(
                "INSERT INTO fleet_secret_grant_use
                    (grant_id, row_key, destination, methods, incarnation, credential_id,
                     entry_fingerprint, entry_replaced, binding_name, resolved_provider)
                 SELECT record_id, ?2, destination, ?3, incarnation, credential_id,
                        entry_fingerprint, entry_replaced, binding_name, resolved_provider
                 FROM secret_prepared_records WHERE record_id = ?1",
                params![grant.key.id, row.row_key(), methods],
            )? != 1
            {
                return Err(rusqlite::Error::InvalidQuery);
            }
        }
        self.discard_other_digests(&grant.key)?;
        Ok(true)
    }
}
