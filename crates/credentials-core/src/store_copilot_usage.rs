use rusqlite::{params, OptionalExtension};

use super::{credentials::open_credential_read_only, EncryptedStore, StoreOpError};
use crate::oauth_login::login_id_is_valid;
use crate::refresh_adapters::github_copilot::ADAPTER_NAME;
use crate::{CredentialKind, OAuthCredential, VaultRecord};

const COPILOT_ID: &str = "copilot:github";

// Wait 15 minutes after each committed attempt, irrespective of its result.
const COPILOT_USAGE_MIN_INTERVAL_MS: i64 = 900_000;

const ACTIVE_LOCAL: &str =
    "credential_id = ?1 AND state = 'active' AND github_app_install_pending = 0
    AND NOT EXISTS (SELECT 1 FROM remote_records WHERE credential_id = ?1)
    AND NOT EXISTS (SELECT 1 FROM login_moves WHERE credential_id = ?1 AND state = 'leaving')";

// The quota reader opens the record itself rather than going through read_snapshot.
// Sampling checks the committed replacement hold and identity fence but does not
// classify notices that are waiting for the ledger.
fn eligible_login(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    let blocked = super::replacement::blocked_column(super::read_schema_version(conn)?);
    Ok(format!("{ACTIVE_LOCAL} AND NOT {blocked}"))
}

/// Non-secret identity sampled before scoped authorization and compared again at handoff.
#[derive(Clone, PartialEq, Eq)]
pub struct CopilotUsageTarget {
    id: String,
    incarnation: String,
    version: i64,
}

pub(crate) enum UsageAttempt {
    Reserved(OAuthCredential),
    RateLimited(u64),
}

impl EncryptedStore {
    pub fn copilot_usage_target(&self, id: &str) -> Result<CopilotUsageTarget, StoreOpError> {
        if !login_id_is_valid(COPILOT_ID, id) || self.replacement_pending() {
            return Err(StoreOpError::NotFound);
        }
        self.store
            .with_read(|conn| {
                conn.query_row(
                    &format!(
                        "SELECT incarnation, record_version FROM credentials WHERE {}",
                        eligible_login(conn)?
                    ),
                    [id],
                    |row| {
                        Ok(CopilotUsageTarget {
                            id: id.into(),
                            incarnation: row.get(0)?,
                            version: row.get(1)?,
                        })
                    },
                )
                .optional()
            })?
            .filter(|_| !self.replacement_pending())
            .ok_or(StoreOpError::NotFound)
    }

    pub(crate) fn reserve_copilot_usage(
        &self,
        target: &CopilotUsageTarget,
        clock: impl FnOnce() -> i64,
    ) -> Result<UsageAttempt, StoreOpError> {
        if self.replacement_pending() {
            return Err(StoreOpError::NotFound);
        }
        let CopilotUsageTarget {
            id,
            incarnation,
            version,
        } = target;
        let exact_row = format!("{ACTIVE_LOCAL} AND incarnation = ?2 AND record_version = ?3");
        let envelope: Vec<u8> = self
            .store
            .with_read(|conn| {
                conn.query_row(
                    &format!("SELECT envelope FROM credentials WHERE {exact_row}"),
                    params![id, incarnation, version],
                    |row| row.get(0),
                )
                .optional()
            })?
            .ok_or(StoreOpError::NotFound)?;
        // Check the sealed record, not a category or the id alone. An auxiliary
        // quota query must not quarantine, invalidate or renew a login.
        let plaintext = open_credential_read_only(&self.key, id, *version, &envelope)?;
        let record = VaultRecord::decode(&plaintext)
            .map_err(|_| StoreOpError::Corrupt("invalid credential record".into()))?;
        if record.kind != CredentialKind::Oauth
            || record.refresh_adapter.as_deref() != Some(ADAPTER_NAME)
        {
            return Err(StoreOpError::NotFound);
        }
        let fingerprint = super::replacement::login_fingerprint(&self.audit_key, &record);
        let oauth = record
            .oauth
            .filter(|oauth| !oauth.refresh_token.expose().is_empty())
            .ok_or(StoreOpError::NotFound)?;

        // The row may have changed since we opened the snapshot. Check the same
        // identity and eligibility in the transaction that records the attempt.
        self.fenced_write_with_change_count(
            |tx| {
                let sign_in = super::login_moves::SIGN_IN_ID;
                let row: Option<(Option<i64>, String)> = tx
                    .query_row(
                        &format!(
                            "SELECT copilot_usage_attempt_ms, {sign_in} FROM credentials WHERE {exact_row}"
                        ),
                        params![id, incarnation, version],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                let Some((last, sign_in_id)) = row else {
                    return Ok((Err(StoreOpError::NotFound), false));
                };
                if self.replacement_blocks_tx(tx, Some(&sign_in_id), fingerprint.as_ref())? {
                    return Ok((Err(StoreOpError::NotFound), false));
                };
                let now = clock();
                if let Some(last) = last {
                    let elapsed = now.saturating_sub(last);
                    if elapsed < COPILOT_USAGE_MIN_INTERVAL_MS {
                        let retry = COPILOT_USAGE_MIN_INTERVAL_MS.saturating_sub(elapsed) as u64;
                        return Ok((Ok(UsageAttempt::RateLimited(retry)), false));
                    }
                }
                let updated = tx.execute(
                    &format!(
                        "UPDATE credentials SET copilot_usage_attempt_ms = ?4 WHERE {exact_row}"
                    ),
                    params![id, incarnation, version, now],
                )?;
                if updated != 1 {
                    return Ok((Err(StoreOpError::NotFound), false));
                }
                // This metadata is not part of the credential inventory or grants.
                Ok((Ok(UsageAttempt::Reserved(oauth)), false))
            },
            |_| {},
        )?
    }
}
