//! The data step of the secrets switch commit: everything the commit writes, in the one
//! transaction that also checked the reviewed baseline.
//!
//! Writing the mode `"fleet"` is what stops forwarding: every forwarding and reply path reads
//! the mode in its own transaction. The old local grant rows move into the retired-row tables
//! with every column kept, so they stay recoverable until a later cleanup while taking no part
//! in use, listing or the live tables' uniqueness checks. Every request filed while the vault
//! forwarded is consumed, and its statement is kept as a filed request in mode `"forwarded"`,
//! so a late answer still resolves to it and reads back `mode_changed` instead of minting a
//! grant.

use rusqlite::params;

use super::{super::FleetRecordTransaction, SecretSwitchRetireSet};
use crate::audit::SecretSwitchStart;
use crate::store::{append_audit_tx, sha256_hex_of_bytes, sql_i64};

/// The columns `secret_grants` and `retired_secret_grants` share.
const SECRET_GRANT_COLUMNS: &str = "grant_id, secret_name, incarnation, scope_owner, scope_kind,
    scope_ref, coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, agent_id,
    card_ref, first_released, last_use_ms, asking_member_id, local_use, session_epoch,
    settlement_destination, provenance, sign_in, sudo_start_id, covered";

/// The columns `secret_flow_grants` and `retired_secret_flow_grants` share.
const SECRET_FLOW_GRANT_COLUMNS: &str = "grant_id, secret_name, incarnation, flow_id,
    flow_version, flow_code_hash, flow_install_id, methods, granted_at_ms, envelope_sha256,
    card_ref, first_released, last_use_ms, asking_member_id, provenance, covered, destination";

/// The columns `flow_entry_grants` and `retired_flow_entry_grants` share.
const FLOW_ENTRY_GRANT_COLUMNS: &str = "grant_id, provider, name, flow_id, flow_version,
    flow_code_hash, flow_install_id, connect_ref, credential_id, incarnation, fingerprint,
    replaced, host, location, path_prefix, methods, granted_at_ms, envelope_sha256, card_ref,
    first_released, last_use_ms, provenance, bound_at_request";

/// What the commit's data step changed, for the switch command to report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecretSwitchDataStep {
    /// The grant rows moved into the retired-row tables. Connection items stay live.
    pub retired: SecretSwitchRetireSet,
    /// The pending requests this commit consumed, from `secret_pending_requests` (agent, sudo,
    /// flow and delete statements) and `flow_entry_requests` (saved-key and connection
    /// statements), sorted.
    pub consumed_requests: Vec<String>,
}

impl FleetRecordTransaction<'_, '_> {
    /// Write the mode `"fleet"`, retire the old local grant rows except connection items,
    /// consume every request filed while forwarding, and mark the run committed, so its card is
    /// filed and catch-up starts from durable state. Call it only inside the switch commit's
    /// transaction, after the baseline check passed; any failure rolls the whole commit back.
    /// A vault already in `"fleet"`, or a run that is not open, is an error: the mode only
    /// moves forward, once.
    pub(crate) fn secret_switch_data_step(
        &self,
        run_id: &str,
        now_ms: u64,
    ) -> rusqlite::Result<SecretSwitchDataStep> {
        let switched = self.tx.execute(
            "UPDATE secret_permission_state SET mode = 'fleet'
              WHERE singleton = 1 AND mode = 'forwarded'",
            [],
        )?;
        if switched != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let retired = self.secret_switch_retire_set()?;
        let now = sql_i64(now_ms)?;
        for (table, columns, live_filter) in [
            ("secret_grants", SECRET_GRANT_COLUMNS, ""),
            ("secret_flow_grants", SECRET_FLOW_GRANT_COLUMNS, ""),
            // Connection items stay local and keep serving after the switch.
            (
                "flow_entry_grants",
                FLOW_ENTRY_GRANT_COLUMNS,
                " WHERE connect_ref IS NULL",
            ),
        ] {
            self.tx.execute(
                &format!(
                    "INSERT INTO retired_{table} ({columns}, retired_at_ms)
                     SELECT {columns}, ?1 FROM {table}{live_filter}"
                ),
                [now],
            )?;
            self.tx
                .execute(&format!("DELETE FROM {table}{live_filter}"), [])?;
        }
        let consumed_requests = self.consume_forwarded_requests()?;
        // Sets `committed_at_ms`, which the card filing pass and catch-up both start from.
        self.commit_secret_catch_up(run_id, now_ms)?;
        Ok(SecretSwitchDataStep {
            retired,
            consumed_requests,
        })
    }

    /// Append the audit row of the switch commit. Call it in the commit's transaction.
    pub(crate) fn audit_secret_switch(
        &self,
        run_id: &str,
        started: SecretSwitchStart,
    ) -> rusqlite::Result<()> {
        append_audit_tx(self.tx, self.audit_key, &started.record(run_id)).map(|_| ())
    }

    /// Keep every statement filed while forwarding as a filed request in mode `"forwarded"`,
    /// then consume the open ones. Both pending tables are cleaned up by later calls, so the
    /// kept statement is what lets a late answer still resolve and refuse with `mode_changed`.
    fn consume_forwarded_requests(&self) -> rusqlite::Result<Vec<String>> {
        let mut consumed = Vec::new();
        for (table, digest_column) in [
            ("secret_pending_requests", "statement_sha256"),
            // This table keeps no digest; it is computed below from the statement bytes.
            ("flow_entry_requests", "NULL"),
        ] {
            type Row = (String, Vec<u8>, Option<String>, i64, bool);
            let rows: Vec<Row> = self
                .tx
                .prepare(&format!(
                    "SELECT request_id, statement_bytes, {digest_column}, request_expires_at_ms,
                            consumed = 0
                       FROM {table}"
                ))?
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (request_id, statement, digest, expires_at_ms, open) in rows {
                let digest = digest.unwrap_or_else(|| sha256_hex_of_bytes(&statement));
                self.tx.execute(
                    "INSERT OR IGNORE INTO secret_filed_requests
                        (request_id, statement_bytes, statement_sha256, request_expires_at_ms,
                         mode, filing_destination)
                     VALUES (?1, ?2, ?3, ?4, 'forwarded', NULL)",
                    params![request_id, statement, digest, expires_at_ms],
                )?;
                if open {
                    consumed.push(request_id);
                }
            }
            self.tx.execute(
                &format!("UPDATE {table} SET consumed = 1 WHERE consumed = 0"),
                [],
            )?;
        }
        consumed.sort();
        Ok(consumed)
    }
}
