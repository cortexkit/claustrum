//! Refresh intents, held plans, and permission observations.

use super::credentials::{
    audit_invalidation_tx, mark_active_needs_reauth_tx, open_credential_read_only,
    record_frozen_app_report, write_mcp_granted_scopes,
};
use super::*;
use crate::plan_detection::DetectedPlan;
use crate::record::ClaudeOrgIdentity;
use crate::refresh_adapters::github_app::GithubAppIdentity;
use crate::refresh_adapters::RefreshError;

#[derive(serde::Serialize, serde::Deserialize)]
struct HeldProfileIdentity {
    #[serde(flatten)]
    stored: RecordIdentity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observed_claude_org: Option<ClaudeOrgIdentity>,
}

pub(crate) struct HeldProfile {
    pub(crate) plan: DetectedPlan,
    pub(crate) identity: Option<ClaudeOrgIdentity>,
}

pub(crate) struct RefreshOutage {
    pub(crate) started_at_ms: i64,
    pub(crate) attempts: u64,
}

// THRESHOLD: show the person a renewal that has failed for longer than a day.
const MAX_SILENT_OUTAGE_MS: i64 = 24 * 60 * 60 * 1000;

/// Active logins whose renewal has failed for more than a day, with the time of the first
/// failure, longest first. The span is measured between two recorded failures: one
/// failure long ago, on a login that nothing has read since, says nothing.
pub(super) fn failing_renewals_from_conn(
    conn: &rusqlite::Connection,
) -> rusqlite::Result<Vec<(String, i64)>> {
    let mut stmt = conn.prepare(
        "SELECT outage.credential_id, outage.started_at_ms FROM refresh_outages AS outage \
         JOIN credentials ON credentials.credential_id = outage.credential_id \
           AND credentials.incarnation = outage.incarnation AND credentials.state = 'active' \
         WHERE (SELECT MAX(last_seen_ms) FROM auth_events \
                WHERE auth_events.credential_id = outage.credential_id \
                  AND kind = 'refresh_failed') - outage.started_at_ms > ?1 \
         ORDER BY outage.started_at_ms, outage.credential_id",
    )?;
    let rows = stmt.query_map([MAX_SILENT_OUTAGE_MS], |row| Ok((row.get(0)?, row.get(1)?)))?;
    rows.collect()
}

/// Record one attempt and return whether it opened an outage. The caller has
/// already checked that this refresh was for the current credential incarnation.
fn record_refresh_outage_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    incarnation: &str,
    now: i64,
    error_kind: &'static str,
) -> rusqlite::Result<bool> {
    tx.execute(
        "DELETE FROM refresh_outages WHERE credential_id = ?1 AND incarnation != ?2",
        rusqlite::params![credential_id, incarnation],
    )?;
    let updated = tx.execute(
        "UPDATE refresh_outages SET attempts = attempts + 1 WHERE credential_id = ?1",
        [credential_id],
    )?;
    if updated != 0 {
        return Ok(false);
    }
    tx.execute(
        "INSERT INTO refresh_outages (credential_id, incarnation, started_at_ms, attempts, first_error_kind) \
         VALUES (?1, ?2, ?3, 1, ?4)",
        rusqlite::params![credential_id, incarnation, now, error_kind],
    )?;
    Ok(true)
}

fn take_refresh_outage_tx(
    tx: &rusqlite::Transaction<'_>,
    credential_id: &str,
    incarnation: &str,
) -> rusqlite::Result<Option<RefreshOutage>> {
    // Discard a stale incarnation without reporting it as a recovery.
    tx.query_row(
        "DELETE FROM refresh_outages WHERE credential_id = ?1 \
         RETURNING incarnation = ?2, started_at_ms, attempts",
        rusqlite::params![credential_id, incarnation],
        |r| {
            if r.get::<_, bool>(0)? {
                Ok(Some(RefreshOutage {
                    started_at_ms: r.get(1)?,
                    attempts: get_sql_uint(r, 2)?,
                }))
            } else {
                Ok(None)
            }
        },
    )
    .optional()
    .map(Option::flatten)
}

/// Delete a credential's refresh intent within an open transaction. Returns the
/// number of rows removed (0 if there was no intent). Used both standalone and as
/// the intent-clearing step folded into admin writes and the refresh commit.
pub(super) fn clear_intent_tx(
    tx: &rusqlite::Transaction,
    credential_id: &str,
) -> rusqlite::Result<usize> {
    tx.execute(
        "DELETE FROM refresh_intent WHERE credential_id = ?1",
        rusqlite::params![credential_id],
    )
}

fn clear_flight_intent_tx(
    tx: &rusqlite::Transaction<'_>,
    intent: &RefreshIntent,
) -> rusqlite::Result<usize> {
    tx.execute(
        "DELETE FROM refresh_intent WHERE credential_id = ?1 AND record_version = ?2 \
          AND old_refresh_hash = ?3 AND lease_epoch = ?4 AND started_at_ms = ?5",
        rusqlite::params![
            intent.credential_id,
            sql_i64(intent.record_version)?,
            intent.old_refresh_hash,
            sql_i64(intent.lease_epoch)?,
            intent.started_at_ms,
        ],
    )
}

/// Render a changed GitHub installation grant as two ordered entitlement sets. A scope
/// whose level changed appears in both sets, so the direction is visible without asking
/// an operator to reconstruct it from whole JSON blobs.
fn github_app_permissions_change_detail(
    previous: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> String {
    let removed: BTreeSet<String> = previous
        .iter()
        .filter(|(scope, level)| current.get(*scope) != Some(*level))
        .map(|(scope, level)| format!("{scope}:{level}"))
        .collect();
    let added: BTreeSet<String> = current
        .iter()
        .filter(|(scope, level)| previous.get(*scope) != Some(*level))
        .map(|(scope, level)| format!("{scope}:{level}"))
        .collect();
    format!(
        "added=[{}]; removed=[{}]",
        added.into_iter().collect::<Vec<_>>().join(","),
        removed.into_iter().collect::<Vec<_>>().join(",")
    )
}

/// Build a [`RefreshIntent`] from a row of the standard intent column projection.
fn row_to_intent(row: &rusqlite::Row<'_>) -> rusqlite::Result<RefreshIntent> {
    Ok(RefreshIntent {
        credential_id: row.get(0)?,
        record_version: row.get::<_, i64>(1)? as u64,
        old_refresh_hash: row.get(2)?,
        lease_epoch: row.get::<_, i64>(3)? as u64,
        started_at_ms: row.get(4)?,
    })
}

fn read_intent_from_conn(
    conn: &rusqlite::Connection,
    credential_id: &str,
) -> rusqlite::Result<Option<RefreshIntent>> {
    conn.query_row(
        "SELECT credential_id, record_version, old_refresh_hash, lease_epoch, started_at_ms \
         FROM refresh_intent WHERE credential_id = ?1",
        [credential_id],
        row_to_intent,
    )
    .optional()
}

fn reconciliation_snapshot_matches(
    tx: &rusqlite::Transaction<'_>,
    intent: &RefreshIntent,
    incarnation: &str,
    sign_in_id: &str,
    version: i64,
) -> rusqlite::Result<bool> {
    let id = &intent.credential_id;
    let sign_in = super::login_moves::SIGN_IN_ID;
    let matches_record: bool = tx.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 \
             AND incarnation = ?2 AND {sign_in} = ?3 AND record_version = ?4 \
             AND state IN ('active', 'needs_reauth'))"
        ),
        rusqlite::params![id, incarnation, sign_in_id, version],
        |row| row.get(0),
    )?;
    Ok(matches_record && read_intent_from_conn(tx, id)?.as_ref() == Some(intent))
}

struct RefreshRow {
    incarnation: String,
    sign_in_id: String,
    version: u64,
    active: bool,
    blocked: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum ReplacementReconciliation {
    Unaffected,
    Parked,
    Retained,
    Orphan,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StartupIntentAction {
    CheckReplacement,
    Invalidate,
    Retain,
}

impl RefreshRow {
    fn read(tx: &rusqlite::Transaction<'_>, credential_id: &str) -> rusqlite::Result<Option<Self>> {
        let sign_in_id = super::login_moves::SIGN_IN_ID;
        let blocked = super::replacement::blocked_column(REPLACEMENT_SCHEMA_VERSION);
        tx.query_row(
            &format!(
                "SELECT incarnation, {sign_in_id}, record_version, state = 'active', {blocked} \
             FROM credentials WHERE credential_id = ?1"
            ),
            [credential_id],
            |row| {
                Ok(Self {
                    incarnation: row.get(0)?,
                    sign_in_id: row.get(1)?,
                    version: get_sql_uint(row, 2)?,
                    active: row.get(3)?,
                    blocked: row.get(4)?,
                })
            },
        )
        .optional()
    }

    fn matches(&self, incarnation: &str, sign_in_id: Option<&str>) -> bool {
        self.incarnation == incarnation && sign_in_id.is_none_or(|id| self.sign_in_id == id)
    }

    fn needs_reauth(
        &self,
        tx: &rusqlite::Transaction<'_>,
        audit_key: &[u8; 32],
        previous: Option<&VaultRecord>,
    ) -> rusqlite::Result<bool> {
        let Some(previous) = previous else {
            // An unreadable row could be either a GitHub App or a blocked provider login.
            return Ok(self.blocked);
        };
        let Some(fingerprint) = super::replacement::login_fingerprint(audit_key, previous) else {
            return Ok(false);
        };
        let fenced_token: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM replacement_token_fence WHERE fingerprint = ?1)",
            [fingerprint.as_slice()],
            |row| row.get(0),
        )?;
        Ok(self.blocked || fenced_token)
    }
}

impl EncryptedStore {
    /// Logins whose renewal has failed for more than a day: see
    /// [`failing_renewals_from_conn`].
    pub fn failing_renewals(&self) -> Result<Vec<(String, i64)>, StoreOpError> {
        self.store
            .with_conn(failing_renewals_from_conn)
            .map_err(StoreOpError::from)
    }

    /// The same list over a caller's read-only connection.
    pub fn failing_renewals_read_only(
        conn: &rusqlite::Connection,
    ) -> Result<Vec<(String, i64)>, StoreOpError> {
        failing_renewals_from_conn(conn)
            .map_err(|error| StoreError::Backend(error.to_string()).into())
    }

    // ---- refresh intent log (crash-safe rotation) -----------------------

    pub(crate) fn clear_reconciliation_intent(
        &self,
        intent: &RefreshIntent,
    ) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| clear_flight_intent_tx(tx, intent).map(|_| ()))?;
        Ok(())
    }

    pub(crate) fn reconcile_refresh_hash_mismatch(
        &self,
        intent: &RefreshIntent,
        incarnation: &str,
        sign_in_id: &str,
        version: u64,
    ) -> Result<bool, StoreOpError> {
        let id = &intent.credential_id;
        let result = self.fenced_write_unless_transfer_key_protected(id, |tx| {
            let version = sql_i64(version)?;
            if !reconciliation_snapshot_matches(tx, intent, incarnation, sign_in_id, version)? {
                return Ok(Ok(None));
            }
            if let Err(error) = super::agent_moves::check_app_mutation(tx, id) {
                return Ok(Err(error));
            }
            if clear_flight_intent_tx(tx, intent)? == 0 {
                return Ok(Ok(None));
            }
            let changed = mark_active_needs_reauth_tx(tx, id, version, now_ms())?;
            // The mismatch is new evidence even if the row was already parked.
            // Record the alarm once, in the same transaction that clears the intent.
            audit_invalidation_tx(
                tx,
                id,
                &self.audit_key,
                AuditCtx {
                    op: AuditOp::Invalidate,
                    actor: "vault-reconcile",
                    alarm: Some(AlarmReason::ReconcileHashMismatch),
                },
            )?;
            Ok(Ok(Some(changed)))
        })??;
        if result == Some(true) {
            self.prune_token_key_runtime(id);
        }
        Ok(result.is_some())
    }

    pub(crate) fn reconcile_startup_intent(
        &self,
        intent: &RefreshIntent,
        incarnation: &str,
        sign_in_id: &str,
        record: &VaultRecord,
        action: StartupIntentAction,
    ) -> Result<ReplacementReconciliation, StoreOpError> {
        use ReplacementReconciliation::*;

        let fingerprint = super::replacement::login_fingerprint(&self.audit_key, record);
        let id = &intent.credential_id;
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| {
                let version = sql_i64(record.record_version)?;
                if !reconciliation_snapshot_matches(tx, intent, incarnation, sign_in_id, version)? {
                    return Ok((Ok(Orphan), false));
                }
                // A probe never holds a store transaction. Recheck replacement state before
                // acting on its result, but don't depend on the ledger for keys or Apps.
                let blocked = if let Some(fingerprint) = &fingerprint {
                    match super::replacement::committed_replacement_blocks(
                        tx,
                        Some(sign_in_id),
                        fingerprint,
                    ) {
                        Ok(blocked) => blocked,
                        Err(_) => return Ok((Ok(Retained), false)),
                    }
                } else {
                    false
                };
                if !blocked {
                    if action == StartupIntentAction::CheckReplacement {
                        return Ok((Ok(Unaffected), false));
                    }
                    if super::handles::vault_key_mutation_refusal(tx, id)?.is_some() {
                        return Ok((Err(StoreOpError::TransferKeyProtected), false));
                    }
                    if let Err(error) = super::agent_moves::check_app_mutation(tx, id) {
                        return Ok((Err(error), false));
                    }
                }
                let clear_intent = blocked || action == StartupIntentAction::Invalidate;
                if clear_intent && clear_flight_intent_tx(tx, intent)? == 0 {
                    return Err(rusqlite_err(
                        "startup reconciliation could not clear its intent",
                    ));
                }
                // For a replacement, a stale intent does not belong to the successor,
                // even if it kept the same refresh token. Only remove the old intent.
                if blocked && record.record_version != intent.record_version {
                    return Ok((Ok(Orphan), false));
                }

                let parked = mark_active_needs_reauth_tx(tx, id, version, now_ms())?;
                if parked && clear_intent {
                    audit_invalidation_tx(
                        tx,
                        id,
                        &self.audit_key,
                        AuditCtx::vault(AuditOp::Invalidate),
                    )?;
                }
                Ok((Ok(if blocked { Parked } else { Unaffected }), parked))
            },
            |(_, parked)| {
                if *parked {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        outcome
    }

    /// Clear a checked intent and restore a credential parked by a prior check.
    pub(crate) fn confirm_refresh_intent_valid(
        &self,
        intent: &RefreshIntent,
        incarnation: &str,
        version: u64,
    ) -> Result<(), StoreOpError> {
        self.fenced_write_or_rollback(|tx| {
            let id = &intent.credential_id;
            if read_intent_from_conn(tx, id)?.as_ref() != Some(intent) {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            let sign_in = super::login_moves::SIGN_IN_ID;
            let version = sql_i64(version)?;
            let Some((blob, sign_in_id)) = tx.query_row(
                &format!("SELECT envelope, {sign_in} FROM credentials WHERE credential_id = ?1 \
                     AND incarnation = ?2 AND record_version = ?3 AND state IN ('active', 'needs_reauth')"),
                rusqlite::params![id, incarnation, version],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, String>(1)?)),
            ).optional()? else {
                return Ok(Err(StoreOpError::CasMismatch));
            };
            let plaintext = match open_credential_read_only(&self.key, id, version, &blob) {
                Ok(plaintext) => plaintext,
                Err(error) => return Ok(Err(error)),
            };
            let record = match VaultRecord::decode(&plaintext) {
                Ok(record) => record,
                Err(error) => return Ok(Err(StoreOpError::Corrupt(error.to_string()))),
            };
            if let Some(fingerprint) = super::replacement::login_fingerprint(&self.audit_key, &record) {
                if super::replacement::committed_replacement_blocks(tx, Some(&sign_in_id), &fingerprint)? {
                    return Ok(Err(StoreOpError::NeedsReauth));
                }
            }
            if clear_flight_intent_tx(tx, intent)? == 0 {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            tx.execute(
                "UPDATE credentials SET state = 'active' WHERE credential_id = ?1 AND state = 'needs_reauth'",
                [id],
            )?;
            Ok(Ok(()))
        })?
    }

    /// Durably open a refresh intent (txn1 of the refresh state machine): the
    /// fsynced marker written BEFORE the provider's rotating endpoint is called.
    ///
    /// The caller's opened record classifies the login only if its sign-in and
    /// incarnation still match. An unresolved intent is never overwritten.
    pub(crate) fn open_intent_for_snapshot(
        &self,
        credential_id: &str,
        snapshot: &StoredRead,
        old_refresh_hash: &str,
    ) -> Result<RefreshIntent, StoreOpError> {
        let intent = RefreshIntent {
            credential_id: credential_id.to_owned(),
            record_version: snapshot.record.record_version,
            old_refresh_hash: old_refresh_hash.to_owned(),
            lease_epoch: self.store.epoch(),
            started_at_ms: now_ms(),
        };
        self.fenced_write_or_rollback(|tx| {
            let Some(row) = RefreshRow::read(tx, credential_id)?
                .filter(|row| row.matches(&snapshot.incarnation, Some(&snapshot.sign_in_id)))
            else {
                return Ok(Err(StoreOpError::CasMismatch));
            };
            if row.needs_reauth(tx, &self.audit_key, Some(&snapshot.record))? {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            if !row.active
                || row.version != intent.record_version
                || super::login_moves::check_not_leaving(tx, credential_id)?.is_err()
                || read_intent_from_conn(tx, credential_id)?.is_some()
            {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            tx.execute(
                "INSERT INTO refresh_intent \
                 (credential_id, record_version, old_refresh_hash, lease_epoch, started_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    intent.credential_id,
                    sql_i64(intent.record_version)?,
                    intent.old_refresh_hash,
                    sql_i64(intent.lease_epoch)?,
                    intent.started_at_ms,
                ],
            )?;
            Ok(Ok(()))
        })??;
        Ok(intent)
    }

    /// Install a synthetic interrupted intent, including bindings that production
    /// admission would reject, to exercise recovery from inconsistent vaults.
    #[cfg(any(test, feature = "test-support"))]
    pub fn open_intent(
        &self,
        credential_id: &str,
        record_version: u64,
        old_refresh_hash: &str,
    ) -> Result<(), StoreOpError> {
        let epoch = self.store.epoch();
        let now = now_ms();
        self.fenced_write(|tx| {
            tx.execute(
                "INSERT INTO refresh_intent \
                 (credential_id, record_version, old_refresh_hash, lease_epoch, started_at_ms) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(credential_id) DO UPDATE SET \
                   record_version = excluded.record_version, \
                   old_refresh_hash = excluded.old_refresh_hash, \
                   lease_epoch = excluded.lease_epoch, \
                   started_at_ms = excluded.started_at_ms",
                rusqlite::params![
                    credential_id,
                    record_version as i64,
                    old_refresh_hash,
                    epoch as i64,
                    now
                ],
            )?;
            Ok(())
        })
        .map_err(StoreOpError::from)
    }

    /// Commit a completed refresh (txn2): seal the new record at
    /// `expected_version + 1`, write it, and clear the intent — in ONE fenced,
    /// fsynced transaction, so the new tokens become visible AND the intent clears
    /// atomically, or neither does.
    ///
    /// Fails [`StoreOpError::CasMismatch`] if the stored row is no longer active
    /// at `expected_version` in `expected_incarnation`, and
    /// [`StoreOpError::Fenced`] if a newer instance took the lease mid-commit (the
    /// lease-handover race) — in which case NOTHING is applied and the caller must
    /// discard the staged tokens and not retry (reconciliation on the new owner
    /// resolves the still-dangling intent). The new `record_version` is returned.
    pub fn commit_refresh(
        &self,
        credential_id: &str,
        expected_version: u64,
        expected_incarnation: &str,
        new_record: &VaultRecord,
        github_app: Option<&GithubAppIdentity>,
    ) -> Result<u64, StoreOpError> {
        self.commit_refresh_from(
            credential_id,
            expected_version,
            expected_incarnation,
            None,
            new_record.clone(),
            github_app,
        )
        .map(|(record, _, _)| record.record_version)
    }

    /// Commit using the opened record the engine actually exchanged. Return the
    /// committed record, its envelope digest and any outage that this commit ended.
    pub(crate) fn commit_refresh_with_previous(
        &self,
        snapshot: &StoredRead,
        intent: &RefreshIntent,
        new_record: VaultRecord,
        github_app: Option<&GithubAppIdentity>,
    ) -> Result<(VaultRecord, String, Option<RefreshOutage>), StoreOpError> {
        self.commit_refresh_from(
            &intent.credential_id,
            snapshot.record.record_version,
            &snapshot.incarnation,
            Some((snapshot, intent)),
            new_record,
            github_app,
        )
    }

    fn commit_refresh_from(
        &self,
        credential_id: &str,
        expected_version: u64,
        expected_incarnation: &str,
        flight: Option<(&StoredRead, &RefreshIntent)>,
        mut new_record: VaultRecord,
        github_app: Option<&GithubAppIdentity>,
    ) -> Result<(VaultRecord, String, Option<RefreshOutage>), StoreOpError> {
        let next_version = expected_version.saturating_add(1);
        let key_id_hex = self.key_id.to_hex();
        let now = now_ms();
        let audit_key = self.audit_key.clone();
        let payload_hash_hex = hex32(&audit::payload_fingerprint(
            &audit_key,
            new_record.payload.expose(),
        ));

        let (app_id, app_slug) = github_app.map_or((None, None), |app| {
            (Some(app.app_id.as_str()), Some(app.slug.as_str()))
        });
        let (blob, recovered) = self.fenced_write_or_rollback(|tx| {
            let expected_sign_in = flight.map(|(snapshot, _)| snapshot.sign_in_id.as_str());
            let Some(row) = RefreshRow::read(tx, credential_id)?
                .filter(|row| row.matches(expected_incarnation, expected_sign_in))
            else {
                return Ok(Err(StoreOpError::CasMismatch));
            };
            let opened;
            let previous = if let Some((snapshot, _)) = flight {
                Some(&snapshot.record)
            } else {
                // Public callers have no opened snapshot. Classify the matching row
                // here, even if it is parked, without quarantining unreadable bytes.
                let sealed: Vec<u8> = tx.query_row(
                    "SELECT envelope FROM credentials WHERE credential_id = ?1",
                    [credential_id],
                    |row| row.get(0),
                )?;
                opened = open_credential_envelope(
                    &self.key,
                    &sealed,
                    &RecordBinding {
                        credential_id,
                        record_version: row.version,
                    },
                )
                .ok()
                .and_then(|plain| VaultRecord::decode(&plain).ok());
                opened.as_ref()
            };
            if row.needs_reauth(tx, &self.audit_key, previous)? {
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            if !row.active || row.version != expected_version {
                return Ok(Err(StoreOpError::CasMismatch));
            }
            if let Some((_, intent)) = flight {
                // Invalidation followed by reactivation can legitimately leave no
                // intent at this version. Never clear another flight's intent.
                if read_intent_from_conn(tx, credential_id)?
                    .is_some_and(|current| current != *intent)
                {
                    return Ok(Err(StoreOpError::CasMismatch));
                }
            }
            retain_detected_plan(&mut new_record, previous);
            new_record.record_version = next_version;
            if let Err(error) =
                self.check_replacement_login_write_tx(tx, &new_record, Some(&row.sign_in_id))?
            {
                return Ok(Err(error));
            }
            let blob = match self.seal_record(credential_id, &new_record) {
                Ok(blob) => blob,
                Err(error) => return Ok(Err(error)),
            };
            // Ordinary OAuth exchanges cannot affect sync.
            let may_change_sync = !previous.is_some_and(|previous| {
                !sync_local::credential_syncs(credential_id, previous, false)
                    && !sync_local::credential_syncs(credential_id, &new_record, false)
            });
            let sync = (may_change_sync && !this_computer_only::marked(tx, credential_id)?)
                .then(|| self.sync_local_before_tx(tx, SyncName::Credential(credential_id)))
                .transpose()?;
            let n = tx.execute(
                "UPDATE credentials \
                  SET record_version = ?2, key_id = ?3, state = 'active', stale_pending = 0, \
                      envelope = ?4, updated_at_ms = ?5, \
                      github_app_id = CASE WHEN github_app_created_at_ms IS NULL \
                        THEN COALESCE(?8, github_app_id) ELSE github_app_id END, \
                      github_app_slug = CASE WHEN github_app_created_at_ms IS NULL \
                        THEN COALESCE(?9, github_app_slug) ELSE github_app_slug END \
                 WHERE credential_id = ?1 AND record_version = ?6 AND state = 'active' \
                   AND incarnation = ?7",
                rusqlite::params![
                    credential_id,
                    next_version as i64,
                    key_id_hex,
                    blob,
                    now,
                    expected_version as i64,
                    expected_incarnation,
                    app_id,
                    app_slug,
                ],
            )?;
            // The new tokens, the intent-clear, and the audit entry commit together
            // or not at all — so the refresh's version bump is accounted for in the
            // chain (a vault-owned RefreshCommit).
            let recovered = if n > 0 {
                write_token_end_tx(tx, credential_id, &new_record)?;
                if previous.is_none_or(|old| old.granted_scopes != new_record.granted_scopes) {
                    write_mcp_granted_scopes(tx, credential_id, &new_record)?;
                }
                clear_intent_tx(tx, credential_id)?;
                if let Some(sync) = sync {
                    self.sync_local_finish_tx(tx, sync)?;
                }
                append_audit_tx(
                    tx,
                    &audit_key,
                    &AuditRecord {
                        op: AuditOp::RefreshCommit,
                        credential_id: Some(credential_id.to_string()),
                        payload_hash: Some(payload_hash_hex),
                        actor: "vault".to_string(),
                        alarm: None,
                    },
                )?;
                if let Some(previous) = previous.filter(|old| {
                    new_record.is_claude_login()
                        && new_record.identity.has_claude_org_identity()
                        && old.identity != new_record.identity
                }) {
                    self.audit_profile_identity_tx(tx, credential_id, previous, &new_record)?;
                }
                take_refresh_outage_tx(tx, credential_id, expected_incarnation)?
            } else {
                None
            };
            Ok(if n == 0 {
                Err(StoreOpError::CasMismatch)
            } else {
                Ok((blob, recovered))
            })
        })??;
        Ok((new_record, sha256_hex_of_bytes(&blob), recovered))
    }

    /// Apply a provider failure only to the sign-in and intent that made the call.
    /// Return whether the failure opened an outage, for the engine's first-failure log.
    pub(crate) fn record_refresh_failure(
        &self,
        snapshot: &StoredRead,
        intent: &RefreshIntent,
        error: &RefreshError,
        now: i64,
    ) -> Result<bool, StoreOpError> {
        let id = intent.credential_id.as_str();
        let version = intent.record_version;
        let kind = error.variant_name();
        let terminal = matches!(
            error,
            RefreshError::InvalidGrant(_) | RefreshError::SubscriptionRequired
        );
        let observation = AuthObservation {
            kind: AuthEventKind::RefreshFailed.as_str(),
            provider_status: error.provider_status(),
            detail: Some(kind),
            reporter_source: None,
            principal: None,
        };
        let (invalidated, opened_outage) = self.fenced_write(|tx| {
            let Some(row) = RefreshRow::read(tx, id)?
                .filter(|row| row.matches(&snapshot.incarnation, Some(&snapshot.sign_in_id)))
            else {
                return Ok(Ok((false, false)));
            };
            if row.needs_reauth(tx, &self.audit_key, Some(&snapshot.record))? {
                // Replacement owns the state change and its audit. Commit only the
                // intent clear before reporting the refusal to the calling flight.
                clear_flight_intent_tx(tx, intent)?;
                return Ok(Err(StoreOpError::NeedsReauth));
            }
            if row.version != version
                || read_intent_from_conn(tx, id)?.is_some_and(|current| current != *intent)
            {
                return Ok(Ok((false, false)));
            }
            if terminal {
                if handles::vault_key_mutation_refusal(tx, id)?.is_some() {
                    return Ok(Err(StoreOpError::TransferKeyProtected));
                }
                if let Err(error) = super::agent_moves::check_app_mutation(tx, id) {
                    record_frozen_app_report(tx, id, version, observation, &error)?;
                    return Ok(Err(error));
                }
                let invalidated = mark_active_needs_reauth_tx(tx, id, sql_i64(version)?, now_ms())?;
                clear_flight_intent_tx(tx, intent)?;
                append_auth_event_tx(tx, id, &observation, Some(version), invalidated)?;
                let mut opened_outage = false;
                if invalidated {
                    audit_invalidation_tx(
                        tx,
                        id,
                        &self.audit_key,
                        AuditCtx::vault(AuditOp::Invalidate),
                    )?;
                    opened_outage = record_refresh_outage_tx(tx, id, &row.incarnation, now, kind)?;
                }
                return Ok(Ok((invalidated, opened_outage)));
            }

            clear_flight_intent_tx(tx, intent)?;
            if !row.active {
                return Ok(Ok((false, false)));
            }
            // Diagnostics must not undo the intent clear or mask the provider error.
            tx.execute_batch("SAVEPOINT refresh_diagnostics")?;
            let diagnostics = append_auth_event_tx(tx, id, &observation, Some(version), false)
                .and_then(|_| record_refresh_outage_tx(tx, id, &row.incarnation, now, kind));
            if diagnostics.is_err() {
                tx.execute_batch("ROLLBACK TO refresh_diagnostics")?;
            }
            tx.execute_batch("RELEASE refresh_diagnostics")?;
            Ok(Ok((false, diagnostics.unwrap_or(false))))
        })??;
        if invalidated {
            self.prune_token_key_runtime(id);
        }
        Ok(opened_outage)
    }

    /// Hold a Claude profile until the next refresh, without writing the sealed record.
    #[cfg(test)]
    pub(crate) fn hold_detected_plan(
        &self,
        credential_id: &str,
        record_version: u64,
        token_hash: &str,
        identity: &RecordIdentity,
        plan: &crate::plan_detection::DetectedPlan,
    ) -> Result<(), StoreOpError> {
        self.hold_claude_profile(
            credential_id,
            record_version,
            token_hash,
            identity,
            plan,
            None,
        )
    }

    pub(crate) fn hold_claude_profile(
        &self,
        credential_id: &str,
        record_version: u64,
        token_hash: &str,
        identity: &RecordIdentity,
        plan: &DetectedPlan,
        observed_claude_org: Option<ClaudeOrgIdentity>,
    ) -> Result<(), StoreOpError> {
        // Keep the existing identity binding readable by older vaults. The optional
        // observation shares that JSON column without changing the table schema.
        let identity = serde_json::to_string(&HeldProfileIdentity {
            stored: identity.clone(),
            observed_claude_org,
        })
        .map_err(|e| StoreOpError::Encode(e.to_string()))?;
        // No lease fence: this disposable observation must not participate in token
        // commit ordering. The single statement checks the live version as well as
        // the held version, so a slow profile cannot resurrect a replaced row or
        // overwrite a newer observation. Only a one-way access-token hash is stored.
        self.store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO held_detected_plans \
                     (credential_id, record_version, token_hash, identity, tier, raw, observed_at_ms) \
                     SELECT credential_id, record_version, ?3, ?4, ?5, ?6, ?7 FROM credentials \
                     WHERE credential_id = ?1 AND record_version = ?2 \
                     ON CONFLICT(credential_id) DO UPDATE SET \
                         record_version = excluded.record_version, token_hash = excluded.token_hash, \
                         identity = excluded.identity, tier = excluded.tier, raw = excluded.raw, \
                         observed_at_ms = excluded.observed_at_ms \
                     WHERE held_detected_plans.record_version < excluded.record_version",
                    rusqlite::params![
                        credential_id,
                        record_version as i64,
                        token_hash,
                        identity,
                        plan.tier,
                        plan.raw,
                        plan.observed_at_ms,
                    ],
                )?;
                Ok(())
            })
            .map_err(StoreOpError::from)
    }

    /// Read a held profile only for the exact record and token it observed.
    #[cfg(test)]
    pub(crate) fn held_detected_plan(
        &self,
        credential_id: &str,
        record: &VaultRecord,
    ) -> Result<Option<crate::plan_detection::DetectedPlan>, StoreOpError> {
        let (incarnation, sign_in_id): (String, String) = self.store.with_read(|conn| {
            let sign_in_id = super::login_moves::SIGN_IN_ID;
            conn.query_row(
                &format!(
                    "SELECT incarnation, {sign_in_id} FROM credentials WHERE credential_id = ?1"
                ),
                [credential_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
        })?;
        Ok(self
            .held_claude_profile(credential_id, &incarnation, &sign_in_id, record)?
            .map(|profile| profile.plan))
    }

    pub(crate) fn held_claude_profile(
        &self,
        credential_id: &str,
        incarnation: &str,
        sign_in_id: &str,
        record: &VaultRecord,
    ) -> Result<Option<HeldProfile>, StoreOpError> {
        self.store
            .with_conn(|conn| {
                let tx = conn.unchecked_transaction()?;
                let identity = super::login_moves::SIGN_IN_ID;
                let held = tx
                    .query_row(
                        &format!("SELECT record_version, token_hash, identity, tier, raw, observed_at_ms \
                         FROM held_detected_plans WHERE credential_id = ?1 AND EXISTS (\
                             SELECT 1 FROM credentials WHERE credential_id = ?1 \
                             AND incarnation = ?2 AND {identity} = ?3)"),
                        rusqlite::params![credential_id, incarnation, sign_in_id],
                        |row| {
                            Ok((
                                super::get_sql_uint::<u64>(row, 0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, String>(2)?,
                                crate::plan_detection::DetectedPlan {
                                    tier: row.get(3)?,
                                    raw: row.get(4)?,
                                    observed_at_ms: row.get(5)?,
                                },
                            ))
                        },
                    )
                    .optional()?;
                let mut result = None;
                if let Some((version, token_hash, identity, plan)) = held {
                    let identity = serde_json::from_str::<HeldProfileIdentity>(&identity).ok();
                    if let Some(identity) = identity.filter(|identity| version == record.record_version
                        && record.oauth.as_ref().is_some_and(|oauth| {
                            token_hash == refresh_token_hash(oauth.access_token.expose())
                        })
                        && identity.stored == record.identity)
                    {
                        result = Some(HeldProfile { plan, identity: identity.observed_claude_org });
                    } else {
                        // The row still belongs to this sign-in in this transaction.
                        // Discard an invalid binding without erasing a newer version's plan.
                        tx.execute(
                            "DELETE FROM held_detected_plans WHERE credential_id = ?1 \
                             AND (record_version = ?2 OR NOT EXISTS (\
                                 SELECT 1 FROM credentials WHERE credential_id = ?1 \
                                 AND credentials.record_version = held_detected_plans.record_version))",
                            rusqlite::params![credential_id, record.record_version as i64],
                        )?;
                    }
                }
                // Valid observations remain until the refresh commit succeeds; the
                // version-change trigger then deletes them atomically with the tokens.
                tx.commit()?;
                Ok(result)
            })
            .map_err(StoreOpError::from)
    }

    /// Persist the last observed GitHub App installation grant after its token commit.
    ///
    /// This is deliberately best-effort inside the store rather than an error returned
    /// to the refresh engine: permission history explains a successful mint, but can
    /// never make that token unavailable. The post-commit version guard prevents an
    /// older owner from replacing a newer mint's observation after a lease handover.
    pub(crate) fn observe_github_app_permissions(
        &self,
        credential_id: &str,
        record_version: u64,
        permissions: &BTreeMap<String, String>,
    ) {
        let Ok(current_json) = serde_json::to_string(permissions) else {
            return;
        };
        let result = self.store.with_conn(|c| {
            let tx = c.unchecked_transaction()?;
            let before = tx.total_changes();
            let previous_json: Option<Option<String>> = tx
                .query_row(
                    "SELECT last_github_app_permissions FROM credentials \
                     WHERE credential_id = ?1 AND record_version = ?2",
                    rusqlite::params![credential_id, record_version as i64],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(previous_json) = previous_json else {
                tx.commit()?;
                return Ok(false);
            };

            let updated = tx.execute(
                "UPDATE credentials SET last_github_app_permissions = ?3 \
                 WHERE credential_id = ?1 AND record_version = ?2
                   AND last_github_app_permissions IS NOT ?3",
                rusqlite::params![credential_id, record_version as i64, current_json],
            )?;
            if updated > 0 {
                if let Some(previous) = previous_json
                    .as_deref()
                    .and_then(|json| serde_json::from_str::<BTreeMap<String, String>>(json).ok())
                    .filter(|previous| previous != permissions)
                {
                    let detail = github_app_permissions_change_detail(&previous, permissions);
                    append_auth_event_tx(
                        &tx,
                        credential_id,
                        &AuthObservation {
                            kind: AuthEventKind::GithubAppPermissionsChanged.as_str(),
                            provider_status: None,
                            detail: Some(&detail),
                            reporter_source: None,
                            principal: None,
                        },
                        Some(record_version),
                        true,
                    )?;
                }
            }
            let changed = tx.total_changes() != before;
            tx.commit()?;
            Ok(changed)
        });
        if let Ok(changed) = result {
            self.signal_commit(changed);
        }
    }

    /// Read the dangling intent for one credential, if any (reconciliation + the
    /// boot gate's never-serve-dangling check).
    pub fn read_intent(&self, credential_id: &str) -> Result<Option<RefreshIntent>, StoreOpError> {
        self.store
            .with_conn(|conn| read_intent_from_conn(conn, credential_id))
            .map_err(StoreOpError::from)
    }

    /// List every dangling intent (the boot reconciliation scan).
    pub fn list_intents(&self) -> Result<Vec<RefreshIntent>, StoreOpError> {
        self.store
            .with_conn(|c| {
                let mut stmt = c.prepare(
                    "SELECT credential_id, record_version, old_refresh_hash, lease_epoch, \
                            started_at_ms FROM refresh_intent ORDER BY credential_id",
                )?;
                let rows = stmt.query_map([], row_to_intent)?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(StoreOpError::from)
    }

    pub(crate) fn has_refresh_intent(&self, credential_id: &str) -> Result<bool, StoreOpError> {
        self.store
            .with_read(|c| {
                c.query_row(
                    "SELECT EXISTS(SELECT 1 FROM refresh_intent WHERE credential_id = ?1)",
                    [credential_id],
                    |row| row.get(0),
                )
            })
            .map_err(StoreOpError::from)
    }

    /// Clear a dangling intent (reconciliation resolved it). Fenced.
    pub fn clear_intent(&self, credential_id: &str) -> Result<(), StoreOpError> {
        self.fenced_write(|tx| clear_intent_tx(tx, credential_id).map(|_| ()))
            .map_err(StoreOpError::from)
    }

    /// The current refresh token hash stored for a credential, read by decrypting
    /// the record. Used by reconciliation to compare against an intent's
    /// `old_refresh_hash`. `None` for a non-OAuth or absent record.
    pub fn stored_refresh_hash(&self, credential_id: &str) -> Result<Option<String>, StoreOpError> {
        match self.get(credential_id) {
            Ok(record) => Ok(record
                .oauth
                .as_ref()
                .map(|o| refresh_token_hash(o.refresh_token.expose()))),
            Err(StoreOpError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }
}
