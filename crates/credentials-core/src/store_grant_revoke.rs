//! Fenced application of authenticated, durable `grant-revoke/v1` deliveries.

use rusqlite::{params, OptionalExtension, Transaction};
use serde::Serialize;

use super::{now_ms, sha256_hex_of_bytes, sql_i64, EncryptedStore, StoreOpError};
use crate::{
    fleet_record_guard::{fleet_permission_id, fleet_permission_target},
    MODULE_ID,
};
use cortexkit_fleet_records::Computers;
use intents::{Evidence, FleetRevokeFailure, FleetRevokeProof, IntentReference};

const ACTOR: &str = "reserved:cingulate";
const MAX_REVOKE_ID_BYTES: usize = 64;

/// A parsed request; the transport must authenticate its publisher and account before calling
/// the store. A reviewed target is never interpreted as a local request.
pub struct GrantRevokeRequest<'a> {
    pub account: &'a str,
    pub revoke_id: &'a str,
    pub module: &'a str,
    pub grant_id: &'a str,
    pub granted_at_ms: Option<i64>,
    pub requested_at_ms: i64,
    pub device_checked: bool,
    pub fleet: Option<ReviewedGrantRevoke<'a>>,
}

#[derive(Serialize)]
pub struct ReviewedGrantRevoke<'a> {
    pub grant_id: &'a str,
    pub row_key: &'a str,
    /// Only set when the authenticated request identifies the reviewed fleet.
    pub fleet_id: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrantRevokeRejection {
    Malformed,
    MismatchedPair,
    ReusedId,
    FleetUnsupported,
    StoreIntegrity,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GrantRevokeApplication {
    Confirmed(RevokeConfirmation),
    /// Only the immutable request reservation has committed. The delivery must not be acked.
    AwaitingMachine,
    /// The reviewed narrowing and its intent committed, but there is no confirmation to publish.
    AwaitingProof,
    Rejected(GrantRevokeRejection),
}

#[derive(PartialEq, Eq)]
pub struct RevokeConfirmation {
    pub publish_id: String,
    pub bytes: Vec<u8>,
}

impl std::fmt::Debug for RevokeConfirmation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevokeConfirmation").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(super) enum LocalRevoke {
    Foreground(i64),
    Durable(i64),
}

impl LocalRevoke {
    pub(super) fn keeps(self, granted_at_ms: i64) -> bool {
        matches!(self, Self::Durable(requested_at_ms) if granted_at_ms > requested_at_ms)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RevokeOutcome {
    Revoked,
    KeptRegranted,
    NotFound,
    CheckRequired,
}

impl RevokeOutcome {
    fn parse(value: &str) -> Option<Self> {
        [
            Self::Revoked,
            Self::KeptRegranted,
            Self::NotFound,
            Self::CheckRequired,
        ]
        .into_iter()
        .find(|outcome| outcome.as_str() == value)
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Revoked => "revoked",
            Self::KeptRegranted => "kept_regranted",
            Self::NotFound => "not_found",
            Self::CheckRequired => "check_required",
        }
    }
}

#[derive(Serialize)]
struct ConfirmationBody<'a> {
    revoke_id: &'a str,
    grant_id: &'a str,
    outcome: RevokeOutcome,
    applied_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_revoke: Option<&'a FleetRevokeProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_error: Option<&'a FleetRevokeFailure>,
}

struct Reservation {
    binding_matches: bool,
    device_checked: bool,
    outcome: Option<String>,
    has_intent: bool,
}

struct LocalMutation {
    outcome: RevokeOutcome,
    bound_fleet: Option<String>,
    reviewed: Option<ReviewedMutation>,
}

struct ReviewedMutation {
    computers: Computers,
    reference: Option<IntentReference>,
    evidence: Evidence,
}

type LocalApplyResult = rusqlite::Result<Result<Option<LocalMutation>, GrantRevokeRejection>>;

impl LocalMutation {
    fn row(outcome: RevokeOutcome) -> Self {
        Self {
            outcome,
            bound_fleet: None,
            reviewed: None,
        }
    }
}

impl EncryptedStore {
    /// Apply a local delivery or replay its last committed confirmation on the same account.
    /// This does no I/O beyond the store; the caller owns publishing, receipt, and ack.
    pub fn apply_local_grant_revoke(
        &self,
        request: &GrantRevokeRequest<'_>,
        machine: Option<&str>,
    ) -> Result<GrantRevokeApplication, StoreOpError> {
        self.apply_local_grant_revoke_at(request, machine, now_ms)
    }

    fn apply_local_grant_revoke_at(
        &self,
        request: &GrantRevokeRequest<'_>,
        machine: Option<&str>,
        clock: impl FnOnce() -> i64,
    ) -> Result<GrantRevokeApplication, StoreOpError> {
        self.apply_grant_revoke_at(request, machine, clock, false)
    }

    /// Apply either authenticated scope. A pending reviewed result is not a confirmation.
    pub fn apply_grant_revoke(
        &self,
        request: &GrantRevokeRequest<'_>,
        machine: Option<&str>,
    ) -> Result<GrantRevokeApplication, StoreOpError> {
        self.apply_grant_revoke_at(request, machine, now_ms, true)
    }

    fn apply_grant_revoke_at(
        &self,
        request: &GrantRevokeRequest<'_>,
        machine: Option<&str>,
        clock: impl FnOnce() -> i64,
        allow_reviewed: bool,
    ) -> Result<GrantRevokeApplication, StoreOpError> {
        self.apply_with(
            request,
            clock,
            allow_reviewed,
            |tx, now, _device_checked| {
                if let Some(target) = request.fleet.as_ref() {
                    return reviewed_result(reviewed::apply(
                        self, tx, request, target, machine, now,
                    ));
                }
                if let Some(target) = fleet_permission_target(request.grant_id) {
                    return fleet::apply(self, tx, request, target, machine, now);
                }
                let outcome = super::store_agent_secrets::revoke_local_permission(
                    tx,
                    &self.audit_key,
                    request.grant_id,
                    ACTOR,
                    LocalRevoke::Durable(request.requested_at_ms),
                )?;
                Ok(Ok(Some(LocalMutation::row(outcome))))
            },
        )
    }

    fn apply_with(
        &self,
        request: &GrantRevokeRequest<'_>,
        clock: impl FnOnce() -> i64,
        allow_reviewed: bool,
        apply: impl FnOnce(&Transaction<'_>, i64, bool) -> LocalApplyResult,
    ) -> Result<GrantRevokeApplication, StoreOpError> {
        use GrantRevokeApplication::{AwaitingMachine, AwaitingProof, Confirmed, Rejected};
        use GrantRevokeRejection::{
            FleetUnsupported, Malformed, MismatchedPair, ReusedId, StoreIntegrity,
        };

        if request.account.is_empty()
            || request.revoke_id.is_empty()
            || request.revoke_id.len() > MAX_REVOKE_ID_BYTES
            || !request.revoke_id.is_ascii()
        {
            return Ok(Rejected(Malformed));
        }
        let for_vault = request.module == MODULE_ID;
        if for_vault
            && request
                .fleet
                .as_ref()
                .is_some_and(|target| fleet_permission_id(target.row_key) != request.grant_id)
        {
            return Ok(Rejected(MismatchedPair));
        }

        let mut queued_fleet_work = false;
        let result = self.fenced_write_or_rollback(|tx| {
            let existing = match reviewed_result(request.reservation(tx))? {
                Ok(existing) => existing,
                Err(rejection) => return Ok(Err(rejection)),
            };
            if existing.as_ref().is_some_and(|row| !row.binding_matches) {
                return Ok(Err(ReusedId));
            }
            if for_vault && request.fleet.is_some() && !allow_reviewed {
                return Ok(Err(FleetUnsupported));
            }
            let device_checked =
                request.device_checked || existing.as_ref().is_some_and(|row| row.device_checked);

            let generation =
                if let Some(outcome) = existing.as_ref().and_then(|row| row.outcome.as_deref()) {
                    let Some(outcome) = RevokeOutcome::parse(outcome) else {
                        return Ok(Err(StoreIntegrity));
                    };
                    let Some((generation, confirmation)) = request.latest_confirmation(tx)? else {
                        if existing.as_ref().is_some_and(|row| row.has_intent)
                            && matches!(outcome, RevokeOutcome::Revoked | RevokeOutcome::NotFound)
                        {
                            return Ok(reviewed_result(reviewed::validate_pending(tx, request))?
                                .map(|_| AwaitingProof));
                        }
                        return Ok(Err(StoreIntegrity));
                    };
                    if outcome != RevokeOutcome::CheckRequired || !device_checked {
                        return Ok(Ok(Confirmed(confirmation)));
                    }
                    let Some(next) = generation.checked_add(1) else {
                        return Ok(Err(StoreIntegrity));
                    };
                    next
                } else {
                    if existing.as_ref().is_some_and(|row| row.has_intent) {
                        return Ok(Err(StoreIntegrity));
                    }
                    0
                };

            if existing.is_none() {
                request.reserve(tx)?;
            } else if device_checked && existing.is_some_and(|row| !row.device_checked) {
                tx.execute(
                    "UPDATE grant_revoke_applications SET device_checked = 1
                     WHERE account = ?1 AND revoke_id = ?2",
                    params![request.account, request.revoke_id],
                )?;
            }
            let now = clock();
            let mutation = if for_vault {
                match apply(tx, now, device_checked)? {
                    Ok(Some(mutation)) => mutation,
                    Ok(None) => return Ok(Ok(AwaitingMachine)),
                    Err(rejection) => return Ok(Err(rejection)),
                }
            } else {
                LocalMutation::row(RevokeOutcome::NotFound)
            };
            queued_fleet_work = mutation.reviewed.as_ref().map_or_else(
                || {
                    for_vault
                        && request.grant_id.starts_with("fleet:")
                        && mutation.outcome == RevokeOutcome::Revoked
                },
                |reviewed| matches!(reviewed.evidence, Evidence::Pending),
            );
            request.persist(tx, mutation, now, generation).map(Ok)
        })?;
        if queued_fleet_work && result.is_ok() {
            self.local_fleet_revoke_ready.notify_one();
        }
        Ok(result.unwrap_or_else(Rejected))
    }
}

fn reviewed_result<T>(
    result: rusqlite::Result<T>,
) -> rusqlite::Result<Result<T, GrantRevokeRejection>> {
    match result {
        Ok(result) => Ok(Ok(result)),
        Err(error) if intents::is_invalid_stored_value(&error) => {
            Ok(Err(GrantRevokeRejection::StoreIntegrity))
        }
        Err(error) => Err(error),
    }
}

impl GrantRevokeRequest<'_> {
    fn binding_params(&self) -> impl rusqlite::Params + '_ {
        (
            self.account,
            self.revoke_id,
            self.module,
            self.grant_id,
            self.requested_at_ms,
            self.granted_at_ms,
            self.fleet.as_ref().and_then(|target| target.fleet_id),
            self.fleet.as_ref().map(|target| target.grant_id),
            self.fleet.as_ref().map(|target| target.row_key),
        )
    }

    fn reservation(&self, tx: &Transaction<'_>) -> rusqlite::Result<Option<Reservation>> {
        tx.query_row(
            "SELECT target_module = ?3 AND target_grant_id = ?4 AND requested_at_ms = ?5
                    AND reported_granted_at_ms IS ?6 AND reviewed_fleet_id IS ?7
                    AND reviewed_grant_id IS ?8 AND reviewed_row_key IS ?9,
                     device_checked, outcome, intent_record_id IS NOT NULL
             FROM grant_revoke_applications WHERE account = ?1 AND revoke_id = ?2",
            self.binding_params(),
            |row| {
                Ok(Reservation {
                    binding_matches: row.get(0)?,
                    device_checked: row.get(1)?,
                    outcome: row.get(2)?,
                    has_intent: row.get(3)?,
                })
            },
        )
        .optional()
    }

    fn reserve(&self, tx: &Transaction<'_>) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO grant_revoke_applications
             (account, revoke_id, target_module, target_grant_id, requested_at_ms,
              reported_granted_at_ms, reviewed_fleet_id, reviewed_grant_id, reviewed_row_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            self.binding_params(),
        )?;
        if self.device_checked {
            tx.execute(
                "UPDATE grant_revoke_applications SET device_checked = 1
                 WHERE account = ?1 AND revoke_id = ?2",
                params![self.account, self.revoke_id],
            )?;
        }
        Ok(())
    }

    fn latest_confirmation(
        &self,
        tx: &Transaction<'_>,
    ) -> rusqlite::Result<Option<(i64, RevokeConfirmation)>> {
        tx.query_row(
            "SELECT generation, publish_id, confirmation FROM grant_revoke_confirmations
             WHERE account = ?1 AND revoke_id = ?2 ORDER BY generation DESC LIMIT 1",
            params![self.account, self.revoke_id],
            |row| {
                Ok((
                    row.get(0)?,
                    RevokeConfirmation {
                        publish_id: row.get(1)?,
                        bytes: row.get(2)?,
                    },
                ))
            },
        )
        .optional()
    }

    fn persist(
        &self,
        tx: &Transaction<'_>,
        mutation: LocalMutation,
        applied_at_ms: i64,
        generation: i64,
    ) -> rusqlite::Result<GrantRevokeApplication> {
        tx.execute(
            "UPDATE grant_revoke_applications SET outcome = ?3, applied_at_ms = ?4, bound_fleet_id = ?5
             WHERE account = ?1 AND revoke_id = ?2",
            params![self.account, self.revoke_id, mutation.outcome.as_str(), applied_at_ms, mutation.bound_fleet],
        )?;
        if let Some(reviewed) = &mutation.reviewed {
            let scope = serde_json::to_string(&reviewed.computers)
                .map_err(|_| rusqlite::Error::InvalidQuery)?;
            let reference = reviewed.reference.as_ref();
            let issued = reference
                .map(|reference| sql_i64(reference.issued_at_ms))
                .transpose()?;
            let cause = match &reviewed.evidence {
                Evidence::Failure(failure) => Some(failure.code),
                Evidence::Pending | Evidence::Proof(_) => None,
            };
            tx.execute(
                "UPDATE grant_revoke_applications SET computers = ?3,
                     intent_record_id = ?4, intent_fleet_id = ?5, intent_issued_at_ms = ?6, fleet_error = ?7
                 WHERE account = ?1 AND revoke_id = ?2",
                params![self.account, self.revoke_id, scope, reference.map(|r| &r.record_id),
                    reference.map(|r| &r.fleet_id), issued, cause],
            )?;
        }
        let (fleet_revoke, fleet_error) =
            match mutation.reviewed.as_ref().map(|state| &state.evidence) {
                Some(Evidence::Pending) => return Ok(GrantRevokeApplication::AwaitingProof),
                Some(Evidence::Proof(proof)) => (Some(proof), None),
                Some(Evidence::Failure(failure)) => (None, Some(failure)),
                None => (None, None),
            };
        let confirmation = self.write_confirmation(
            tx,
            ConfirmationBody {
                revoke_id: self.revoke_id,
                grant_id: self.grant_id,
                outcome: mutation.outcome,
                applied_at_ms,
                fleet_revoke,
                fleet_error,
            },
            mutation.bound_fleet.as_deref(),
            generation,
        )?;
        Ok(GrantRevokeApplication::Confirmed(confirmation))
    }

    fn write_confirmation(
        &self,
        tx: &Transaction<'_>,
        body: ConfirmationBody<'_>,
        bound_fleet: Option<&str>,
        generation: i64,
    ) -> rusqlite::Result<RevokeConfirmation> {
        let bytes = serde_json::to_vec(&body).map_err(|_| rusqlite::Error::InvalidQuery)?;
        // The serialized tuple keeps opaque fields distinct, even if they contain separators.
        let identity = serde_json::to_vec(&(
            self.account,
            self.revoke_id,
            self.module,
            self.grant_id,
            self.requested_at_ms,
            self.granted_at_ms,
            &self.fleet,
            bound_fleet,
            generation,
        ))
        .map_err(|_| rusqlite::Error::InvalidQuery)?;
        let publish_id = format!("grant-revoke-applied-v1:{}", sha256_hex_of_bytes(&identity));
        tx.execute(
            "INSERT INTO grant_revoke_confirmations (account, revoke_id, generation, publish_id, confirmation)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![self.account, self.revoke_id, generation, publish_id, bytes],
        )?;
        Ok(RevokeConfirmation { publish_id, bytes })
    }
}

#[path = "store_grant_revoke_fleet.rs"]
mod fleet;
#[path = "store_grant_revoke_intents.rs"]
mod intents;
pub(super) use intents::{
    invalid_stored_value, is_invalid_stored_value, record_matches, StoredIntent,
};
#[path = "store_grant_revoke_recovery.rs"]
mod recovery;
pub(super) use recovery::{finalize_before_recovery, validate_reviewed_submission};
#[path = "store_grant_revoke_reviewed.rs"]
mod reviewed;

#[cfg(test)]
#[path = "store_grant_revoke_tests.rs"]
mod tests;
