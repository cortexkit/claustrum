//! Connected Devices' committed replacement ledger and the independent sign-in fence.

use super::credentials::{
    finish_invalidation_tx, mark_active_needs_reauth_tx, open_credential_read_only,
};
use super::login_moves::{check_movable, SIGN_IN_ID};
use super::*;

pub(super) const COMMITTED_HOLD: &str = "COALESCE((SELECT state = 'replaced' \
    FROM replacement_ledger ORDER BY at_ms DESC LIMIT 1), 0)";

/// Include the committed hold and identity fence in the record's own read snapshot.
/// Only an opened provider login is refused on the basis of these flags.
pub(super) fn blocked_column(schema: u32) -> String {
    if schema < REPLACEMENT_SCHEMA_VERSION {
        return "0".into();
    }
    format!(
        "({COMMITTED_HOLD} OR EXISTS(SELECT 1 FROM replacement_sign_in_fence \
         WHERE replacement_sign_in_fence.sign_in_id = {SIGN_IN_ID}))"
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplacementState {
    Replaced,
    Kept,
}

impl ReplacementState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::Kept => "kept",
        }
    }

    fn audit_op(self) -> AuditOp {
        match self {
            Self::Replaced => AuditOp::ComputerReplaced,
            Self::Kept => AuditOp::ComputerKept,
        }
    }

    fn from_sql(state: &str) -> rusqlite::Result<Self> {
        match state {
            "replaced" => Ok(Self::Replaced),
            "kept" => Ok(Self::Kept),
            _ => Err(rusqlite_err("invalid replacement ledger state")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReplacementEvent {
    id: String,
    at_ms: i64,
    state: ReplacementState,
}

impl ReplacementEvent {
    #[allow(
        dead_code,
        reason = "the Connected Devices watch is the production event source"
    )]
    pub(crate) fn new(id: String, at_ms: i64, state: ReplacementState) -> Option<Self> {
        (crate::federation::is_lower_hex_16_bytes(&id) && at_ms > 0).then_some(Self {
            id,
            at_ms,
            state,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplacementOutcome {
    Ignored,
    Inconsistent,
    Applied,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReplacementDecision {
    Ignore,
    Inconsistent,
    Transition,
}

#[derive(Default)]
pub(super) struct ReplacementLedger {
    effective: Option<ReplacementEvent>,
    known_times: BTreeMap<String, i64>,
}

impl ReplacementLedger {
    pub(super) fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Self> {
        let mut stmt =
            conn.prepare("SELECT id, at_ms, state FROM replacement_ledger ORDER BY at_ms DESC")?;
        let mut rows = stmt.query([])?;
        let mut ledger = Self::default();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let at_ms = row.get(1)?;
            let state = ReplacementState::from_sql(&row.get::<_, String>(2)?)?;
            ledger.known_times.insert(id.clone(), at_ms);
            if ledger.effective.is_none() {
                ledger.effective = Some(ReplacementEvent { id, at_ms, state });
            }
        }
        Ok(ledger)
    }

    pub(super) fn classify(&self, event: &ReplacementEvent) -> ReplacementDecision {
        let known_at = self.known_times.get(&event.id).copied();
        if known_at.is_some_and(|known| known != event.at_ms)
            || self.effective.as_ref().is_some_and(|effective| {
                event.at_ms < effective.at_ms
                    || (event.at_ms == effective.at_ms && event.id != effective.id)
            })
        {
            return ReplacementDecision::Inconsistent;
        }

        if known_at.is_none()
            || self.effective.as_ref().is_some_and(|effective| {
                effective.id == event.id
                    && effective.state == ReplacementState::Replaced
                    && event.state == ReplacementState::Kept
            })
        {
            return ReplacementDecision::Transition;
        }
        ReplacementDecision::Ignore
    }
}

impl EncryptedStore {
    /// Recover token matches from rows that could not be opened when Connected Devices
    /// fenced their sign-in identities.
    /// A caller must do this inside its write transaction so a refusal rolls the
    /// recovered matches back as well. A deletion need only capture the row it loses.
    pub(super) fn backfill_replacement_fingerprints_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        disappearing_id: Option<&str>,
    ) -> rusqlite::Result<()> {
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(());
        }
        let mut stmt = tx.prepare(&format!(
            "SELECT credential_id, record_version, {SIGN_IN_ID}, envelope FROM credentials \
             WHERE (?1 IS NULL OR credential_id = ?1) AND EXISTS (\
                 SELECT 1 FROM replacement_sign_in_fence AS f WHERE f.sign_in_id = {SIGN_IN_ID} \
                 AND NOT EXISTS (SELECT 1 FROM replacement_token_fence AS t WHERE t.sign_in_id = f.sign_in_id))"
        ))?;
        let mut rows = stmt.query([disappearing_id])?;
        let mut recovered = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let version = row.get(1)?;
            let envelope: Vec<u8> = row.get(3)?;
            if let Some(fp) = open_credential_read_only(&self.key, &id, version, &envelope)
                .ok()
                .and_then(|bytes| VaultRecord::decode(&bytes).ok())
                .and_then(|record| login_fingerprint(&self.audit_key, &record))
            {
                recovered.push((row.get::<_, String>(2)?, fp));
            }
        }
        for (sign_in_id, fingerprint) in recovered {
            tx.execute(
                "INSERT INTO replacement_token_fence (sign_in_id, fingerprint) VALUES (?1, ?2) \
                 ON CONFLICT(sign_in_id, fingerprint) DO NOTHING",
                rusqlite::params![sign_in_id, fingerprint.as_slice()],
            )?;
        }
        Ok(())
    }

    pub(super) fn replacement_sign_in_id(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
    ) -> rusqlite::Result<Option<String>> {
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(None);
        }
        tx.query_row(
            &format!("SELECT {SIGN_IN_ID} FROM credentials WHERE credential_id = ?1"),
            [credential_id],
            |row| row.get(0),
        )
        .optional()
    }

    pub(super) fn check_replacement_login_write_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        record: &VaultRecord,
        sign_in_id: Option<&str>,
    ) -> rusqlite::Result<Result<(), StoreOpError>> {
        let Some(fingerprint) = login_fingerprint(&self.audit_key, record) else {
            return Ok(Ok(()));
        };
        if read_schema_version(tx)? < REPLACEMENT_SCHEMA_VERSION {
            return Ok(Ok(()));
        }
        self.backfill_replacement_fingerprints_tx(tx, None)?;
        Ok(
            if committed_replacement_blocks(tx, sign_in_id, &fingerprint)? {
                Err(StoreOpError::NeedsReauth)
            } else {
                Ok(())
            },
        )
    }

    pub(super) fn can_inherit_replacement_token_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        credential_id: &str,
        previous: &VaultRecord,
    ) -> rusqlite::Result<bool> {
        let id = self.replacement_sign_in_id(tx, credential_id)?;
        Ok(self
            .check_replacement_login_write_tx(tx, previous, id.as_deref())?
            .is_ok())
    }

    // The watch is the sole source of replacement events; there is no operator mutation.
    #[allow(
        dead_code,
        reason = "the Connected Devices watch is the production event source"
    )]
    pub(crate) fn apply_replacement(
        &self,
        event: Option<&ReplacementEvent>,
    ) -> Result<ReplacementOutcome, StoreOpError> {
        let Some(event) = event else {
            return Ok(ReplacementOutcome::Ignored);
        };
        let (outcome, _) = self.fenced_write_after_commit(
            |tx| {
                let ledger = ReplacementLedger::read(tx)?;
                match ledger.classify(event) {
                    ReplacementDecision::Ignore => Ok((ReplacementOutcome::Ignored, Vec::new())),
                    ReplacementDecision::Inconsistent => {
                        Ok((ReplacementOutcome::Inconsistent, Vec::new()))
                    }
                    ReplacementDecision::Transition => {
                        let parked = self.apply_replacement_tx(tx, event)?;
                        Ok((ReplacementOutcome::Applied, parked))
                    }
                }
            },
            |(_, parked)| {
                for id in parked {
                    self.prune_token_key_runtime(id);
                }
            },
        )?;
        Ok(outcome)
    }

    fn apply_replacement_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        event: &ReplacementEvent,
    ) -> rusqlite::Result<Vec<String>> {
        tx.execute(
            "INSERT INTO replacement_ledger (id, at_ms, original_state, state) VALUES (?1, ?2, ?3, ?3) \
             ON CONFLICT(id) DO UPDATE SET state = excluded.state",
            rusqlite::params![event.id, event.at_ms, event.state.as_str()],
        )?;
        // The fixed-width id and the state are the only inputs, not the name of the other computer.
        let payload = format!("{}{}", event.id, event.state.as_str());
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: event.state.audit_op(),
                credential_id: None,
                payload_hash: Some(hex32(&audit::payload_fingerprint(
                    &self.audit_key,
                    payload.as_bytes(),
                ))),
                actor: AuditCtx::vault(event.state.audit_op()).actor.to_string(),
                alarm: None,
            },
        )?;
        self.fence_and_park_logins_tx(tx)
    }

    fn fence_and_park_logins_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> rusqlite::Result<Vec<String>> {
        let captured = self.capture_replacement_rows(tx)?;
        let mut parked = Vec::new();
        let now = now_ms();
        for row in captured {
            tx.execute(
                "INSERT INTO replacement_sign_in_fence (sign_in_id) VALUES (?1) \
                 ON CONFLICT(sign_in_id) DO NOTHING",
                [&row.sign_in_id],
            )?;
            if let Some(fingerprint) = row.fingerprint {
                tx.execute(
                    "INSERT INTO replacement_token_fence (sign_in_id, fingerprint) VALUES (?1, ?2) \
                     ON CONFLICT(sign_in_id, fingerprint) DO NOTHING",
                    rusqlite::params![row.sign_in_id, fingerprint.as_slice()],
                )?;
                if mark_active_needs_reauth_tx(tx, &row.id, row.version, now)? {
                    finish_invalidation_tx(
                        tx,
                        &row.id,
                        &self.audit_key,
                        AuditCtx::vault(AuditOp::Invalidate),
                    )?;
                    parked.push(row.id);
                }
            }
        }
        Ok(parked)
    }

    fn capture_replacement_rows(
        &self,
        tx: &rusqlite::Transaction<'_>,
    ) -> rusqlite::Result<Vec<CapturedLogin>> {
        let mut stmt = tx.prepare(&format!(
            "SELECT credential_id, record_version, {SIGN_IN_ID}, envelope FROM credentials ORDER BY credential_id"
        ))?;
        let mut rows = stmt.query([])?;
        let mut captured = Vec::new();
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            let version = row.get(1)?;
            let envelope: Vec<u8> = row.get(3)?;
            // An unreadable row may be a login. Fence its identity without quarantining
            // or parking it; the ordinary open path still owns quarantine.
            let record = open_credential_read_only(&self.key, &id, version, &envelope)
                .ok()
                .and_then(|bytes| VaultRecord::decode(&bytes).ok());
            let fingerprint = match record {
                None => None,
                Some(record) => {
                    let Some(fp) = login_fingerprint(&self.audit_key, &record) else {
                        continue;
                    };
                    Some(fp)
                }
            };
            captured.push(CapturedLogin {
                id,
                version,
                sign_in_id: row.get(2)?,
                fingerprint,
            });
        }
        Ok(captured)
    }
}

pub(super) fn committed_replacement_blocks(
    tx: &rusqlite::Transaction<'_>,
    sign_in_id: Option<&str>,
    fingerprint: &[u8; 32],
) -> rusqlite::Result<bool> {
    let held: bool = tx.query_row(&format!("SELECT {COMMITTED_HOLD}"), [], |row| row.get(0))?;
    let fenced: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM replacement_sign_in_fence WHERE sign_in_id = ?1) \
             OR EXISTS(SELECT 1 FROM replacement_token_fence WHERE fingerprint = ?2)",
        rusqlite::params![sign_in_id, fingerprint.as_slice()],
        |row| row.get(0),
    )?;
    Ok(held || fenced)
}

// Hold only the identity and the keyed fingerprint after opening each row.
struct CapturedLogin {
    id: String,
    version: i64,
    sign_in_id: String,
    fingerprint: Option<[u8; 32]>,
}

pub(super) fn login_fingerprint(audit_key: &[u8; 32], record: &VaultRecord) -> Option<[u8; 32]> {
    check_movable(record).ok()?;
    let tokens = record.oauth.as_ref()?;
    let refresh_token = tokens.refresh_token.expose();
    let token = if refresh_token.is_empty() {
        tokens.access_token.expose()
    } else {
        refresh_token
    };
    // A login without a refresh token uses the same access token as the exported audit
    // payload hash. Separate the fingerprint input so the two cannot be compared.
    let mut labeled =
        Zeroizing::new(b"cortexkit-credentials/replacement-token-fence/v1\0".to_vec());
    labeled.extend_from_slice(token.as_bytes());
    Some(audit::payload_fingerprint(audit_key, &labeled))
}

#[cfg(test)]
#[path = "store_replacement_tests.rs"]
mod tests;
