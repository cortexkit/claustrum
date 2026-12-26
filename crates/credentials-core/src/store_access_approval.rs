//! Verify and apply an access approval in the admitting route's write transaction.

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::access_card::end_access_request;
use super::access_request::{
    json_error, live_access_request, preflight_access, refusal, AccessPreflightRefusal,
    AccessTarget,
};
use super::store_agent_secrets::desktop::{self, ApprovalAuthority, DesktopPreview};
use super::{append_audit_tx, rusqlite_err, ApplyAuthority, EncryptedStore, StoreOpError};
use crate::admin_ops::enrollment_approve_result;
use crate::agent_secret::{verify_approval_signature, SecretError, SECRET_ISSUE_SKEW_LIMIT_MS};
use crate::audit::{AuditOp, AuditRecord};
use crate::enrollment::{is_lower_hex_32, ENROLLMENT_PENDING_TTL_MS};
use crate::federation::is_lower_hex_sha256;
use crate::gh_manifest::{sha256_hex, MAX_MANIFEST_JSON_INTEGER};
use crate::AdminOpBody;

const ACCESS_ENVELOPE_VERSION: &[u8] = b"ck-vault-access-envelope/v1";

type ApprovalResult = rusqlite::Result<Result<Value, SecretError>>;

pub(super) fn parse_desktop_access_envelope(
    bytes: &[u8],
    fingerprint: &str,
) -> Result<AccessApprovalEnvelope, SecretError> {
    AccessApprovalEnvelope::parse_canonical(bytes, fingerprint)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccessApprovalEnvelope {
    v: String,
    pub request_id: String,
    pub statement_sha256: String,
    decision: String,
    device_fingerprint: String,
    pub issued_at_ms: u64,
}

impl AccessApprovalEnvelope {
    /// Leaves the issue time to the caller so an identical resend can be answered later.
    pub(crate) fn parse_canonical(bytes: &[u8], fingerprint: &str) -> Result<Self, SecretError> {
        let invalid = SecretError::ApprovalInvalid;
        let envelope: Self = serde_json::from_slice(bytes).map_err(|_| invalid)?;
        if envelope.v.as_bytes() != ACCESS_ENVELOPE_VERSION
            || envelope.decision != "allow"
            || envelope.device_fingerprint != fingerprint
            || !is_lower_hex_32(&envelope.request_id)
            || !is_lower_hex_sha256(&envelope.statement_sha256)
            || envelope.issued_at_ms > MAX_MANIFEST_JSON_INTEGER as u64
        {
            return Err(invalid);
        }
        // The field names are ASCII, so lexicographic order matches RFC 8785 order.
        let mut value = serde_json::to_value(&envelope).map_err(|_| invalid)?;
        value.sort_all_objects();
        if serde_json::to_vec(&value).map_err(|_| invalid)? != bytes {
            return Err(invalid);
        }
        Ok(envelope)
    }

    pub(crate) fn within_issue_window(&self, now: i64) -> bool {
        now.abs_diff(self.issued_at_ms as i64) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64
    }

    pub(crate) fn verify(
        bytes: &[u8],
        signature: &[u8],
        public_key: &[u8],
        fingerprint: &str,
    ) -> Result<Self, SecretError> {
        let envelope = Self::parse_canonical(bytes, fingerprint)?;
        verify_approval_signature(bytes, signature, public_key)?;
        Ok(envelope)
    }
}

impl ApprovalAuthority<'_> {
    fn access_envelope(
        &self,
        bytes: &[u8],
        fingerprint: &str,
    ) -> Result<AccessApprovalEnvelope, SecretError> {
        match self {
            Self::Paired {
                public_key,
                signature,
                ..
            } => AccessApprovalEnvelope::verify(bytes, signature, public_key, fingerprint),
            Self::DesktopConfirmed { .. } => parse_desktop_access_envelope(bytes, fingerprint),
            Self::FleetDevice { .. } | Self::ThisComputer { .. } => {
                Err(SecretError::ApprovalInvalid)
            }
        }
    }
}

/// When the stored request ends, or `None` without one.
pub(super) fn access_request_expiry(
    conn: &Connection,
    request_id: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT expires_at_ms FROM access_requests WHERE request_id = ?1",
        [request_id],
        |row| row.get(0),
    )
    .optional()
}

struct StoredRequest {
    state: String,
    live: bool,
    created_at_ms: i64,
    expires_at_ms: i64,
    op_bytes: Vec<u8>,
    op_sha256: String,
    statement_bytes: Option<Vec<u8>>,
    statement_sha256: Option<String>,
    principal_enrollment_id: Option<String>,
    envelope_sha256: Option<String>,
    approver_fingerprint: Option<String>,
    reply_json: Option<String>,
}

impl StoredRequest {
    fn load(conn: &Connection, request_id: &str, now: i64) -> rusqlite::Result<Option<Self>> {
        conn.query_row(
            concat!(
                "SELECT state, ",
                live_access_request!(),
                ", created_at_ms, expires_at_ms, op_bytes, op_sha256, statement_bytes, \
                   statement_sha256, principal_enrollment_id, envelope_sha256, \
                   approver_fingerprint, reply_json FROM access_requests WHERE request_id = ?2",
            ),
            params![now, request_id],
            |row| {
                Ok(Self {
                    state: row.get(0)?,
                    live: row.get(1)?,
                    created_at_ms: row.get(2)?,
                    expires_at_ms: row.get(3)?,
                    op_bytes: row.get(4)?,
                    op_sha256: row.get(5)?,
                    statement_bytes: row.get(6)?,
                    statement_sha256: row.get(7)?,
                    principal_enrollment_id: row.get(8)?,
                    envelope_sha256: row.get(9)?,
                    approver_fingerprint: row.get(10)?,
                    reply_json: row.get(11)?,
                })
            },
        )
        .optional()
    }

    fn was_decided_by(&self, decision: &Decision<'_>) -> bool {
        matches!(self.state.as_str(), "approved" | "failed")
            && self.envelope_sha256.as_deref() == Some(&decision.envelope_sha256)
            && self.approver_fingerprint.as_deref() == Some(decision.fingerprint)
    }

    fn replay(&self) -> ApprovalResult {
        let reply = self
            .reply_json
            .as_deref()
            .ok_or_else(|| rusqlite_err("decided access request is missing its reply"))?;
        serde_json::from_str(reply).map(Ok).map_err(json_error)
    }
}

struct Decision<'a> {
    request_id: &'a str,
    fingerprint: &'a str,
    envelope_sha256: String,
    now: i64,
}

impl Decision<'_> {
    fn record_reply(&self, tx: &Transaction<'_>, reply: &Value) -> rusqlite::Result<()> {
        let changed = tx.execute(
            "UPDATE access_requests SET envelope_sha256 = ?2, approver_fingerprint = ?3, \
             reply_json = ?4 WHERE request_id = ?1",
            params![
                self.request_id,
                self.envelope_sha256,
                self.fingerprint,
                reply.to_string()
            ],
        )?;
        if changed != 1 {
            return Err(rusqlite_err("access decision reply was not stored"));
        }
        Ok(())
    }

    fn fail(&self, tx: &Transaction<'_>, reply: Value) -> ApprovalResult {
        end_access_request(tx, self.request_id, "failed", self.now)?;
        self.record_reply(tx, &reply)?;
        Ok(Ok(reply))
    }
}

impl EncryptedStore {
    pub(super) fn access_approval_tx(
        &self,
        tx: &Transaction<'_>,
        fingerprint: &str,
        authority: ApprovalAuthority<'_>,
        bytes: &[u8],
        now: i64,
    ) -> ApprovalResult {
        Ok(self
            .access_approval_check(tx, Some(tx), fingerprint, authority, bytes, now)?
            .and_then(DesktopPreview::into_reply))
    }

    pub(super) fn access_desktop_preview(
        &self,
        conn: &Connection,
        fingerprint: &str,
        authority: ApprovalAuthority<'_>,
        bytes: &[u8],
        now: i64,
    ) -> rusqlite::Result<Result<DesktopPreview, SecretError>> {
        self.access_approval_check(conn, None, fingerprint, authority, bytes, now)
    }

    fn access_approval_check(
        &self,
        conn: &Connection,
        writer: Option<&Transaction<'_>>,
        fingerprint: &str,
        authority: ApprovalAuthority<'_>,
        bytes: &[u8],
        now: i64,
    ) -> rusqlite::Result<Result<DesktopPreview, SecretError>> {
        let envelope = match authority.access_envelope(bytes, fingerprint) {
            Ok(envelope) => envelope,
            Err(error) => return Ok(Err(error)),
        };
        let request_id = &envelope.request_id;
        let stored = StoredRequest::load(conn, request_id, now);
        let decision = Decision {
            request_id,
            fingerprint,
            envelope_sha256: sha256_hex(bytes),
            now,
        };
        let identical_resend = stored.as_ref().is_ok_and(|stored| {
            stored
                .as_ref()
                .is_some_and(|stored| stored.was_decided_by(&decision))
        });
        // A paired device can replay after the window, but only with the deciding
        // envelope. Desktop confirmation bounds replays too.
        if (!identical_resend || matches!(authority, ApprovalAuthority::DesktopConfirmed { .. }))
            && !envelope.within_issue_window(now)
        {
            return Ok(Err(SecretError::ApprovalInvalid));
        }
        let Some(stored) = stored? else {
            return Ok(Err(SecretError::ApprovalInvalid));
        };
        let issued = envelope.issued_at_ms as i64;
        if stored.statement_sha256.as_deref() != Some(&envelope.statement_sha256)
            || issued
                < stored
                    .created_at_ms
                    .saturating_sub(SECRET_ISSUE_SKEW_LIMIT_MS)
        {
            return Ok(Err(SecretError::ApprovalInvalid));
        }
        if identical_resend {
            return Ok(stored.replay()?.map(DesktopPreview::Replay));
        }
        match stored.state.as_str() {
            "approved" | "failed" | "refused" => return Ok(Err(SecretError::AlreadyDecided)),
            "expired" => return Ok(Err(SecretError::Expired)),
            "pending" => {}
            _ => return Err(rusqlite_err("unknown access request state")),
        }
        if !stored.live {
            if let Some(tx) = writer {
                end_access_request(tx, request_id, "expired", now)?;
            }
            return Ok(Err(SecretError::Expired));
        }
        if issued >= stored.expires_at_ms {
            return Ok(Err(SecretError::ApprovalInvalid));
        }

        let op = serde_json::from_slice(&stored.op_bytes).map_err(json_error)?;
        let fail = |reply| match writer {
            Some(tx) => Ok(decision.fail(tx, reply)?.map(DesktopPreview::Reply)),
            None => Ok(Ok(DesktopPreview::Reply(reply))),
        };
        let target = match preflight_access(conn, &op, now)? {
            Ok(target) => target,
            Err(error) => return fail(error.reply()),
        };
        let principal_enrollment_id = match &target {
            AccessTarget::Grant {
                principal_enrollment_id,
                ..
            } => principal_enrollment_id.as_deref(),
            AccessTarget::Enroll { .. } => None,
        };
        if principal_enrollment_id != stored.principal_enrollment_id.as_deref() {
            return fail(refusal("statement_changed", "permanent"));
        }
        let op_hash = sha256_hex(&stored.op_bytes);
        let statement = target.statement(
            conn,
            request_id,
            &op_hash,
            stored.created_at_ms,
            stored.expires_at_ms,
        )?;
        if op_hash != stored.op_sha256
            || stored.statement_bytes.as_deref() != Some(statement.as_slice())
            || sha256_hex(&statement) != envelope.statement_sha256
        {
            return fail(refusal("statement_changed", "permanent"));
        }
        let Some(tx) = writer else {
            let (text, name) = match target {
                AccessTarget::Enroll {
                    display_name,
                    final_name,
                    grants,
                    ..
                } => {
                    let name = display_name.as_deref().unwrap_or(final_name);
                    (desktop::plugin_summary(name, grants.len()), name.to_owned())
                }
                AccessTarget::Grant {
                    principal_id,
                    selector,
                    operation,
                    ..
                } => (
                    desktop::access_summary(principal_id, operation.as_str(), selector),
                    principal_id.to_owned(),
                ),
            };
            return Ok(Ok(DesktopPreview::AccessSummary { text, name }));
        };
        Ok(self
            .decide_access_request(tx, &decision, &op, &authority.actor(fingerprint))?
            .map(DesktopPreview::Reply))
    }

    fn decide_access_request(
        &self,
        tx: &Transaction<'_>,
        decision: &Decision<'_>,
        op: &AdminOpBody,
        actor: &str,
    ) -> ApprovalResult {
        // The apply functions require an approved row as their authority. Undo that
        // provisional approval on refusal before recording the only terminal state.
        tx.execute_batch("SAVEPOINT access_apply")?;
        end_access_request(tx, decision.request_id, "approved", decision.now)?;
        let result = match self.apply_access_op(tx, decision, op, actor)? {
            Ok(result) => result,
            Err(error) => {
                tx.execute_batch("ROLLBACK TO access_apply; RELEASE access_apply")?;
                if error.wire_code().is_none() && !matches!(error, StoreOpError::NotFound) {
                    return Err(rusqlite_err("access apply failed without a refusal code"));
                }
                return decision.fail(tx, AccessPreflightRefusal::Apply(error).reply());
            }
        };
        tx.execute_batch("RELEASE access_apply")?;
        let reply = json!({"state":"approved", "request_id":decision.request_id, "result":result});
        decision.record_reply(tx, &reply)?;
        append_audit_tx(
            tx,
            &self.audit_key,
            &AuditRecord {
                op: AuditOp::AccessApproval,
                credential_id: Some(decision.request_id.to_owned()),
                payload_hash: Some(decision.envelope_sha256.clone()),
                actor: actor.to_owned(),
                alarm: None,
            },
        )?;
        Ok(Ok(reply))
    }

    fn apply_access_op(
        &self,
        tx: &Transaction<'_>,
        decision: &Decision<'_>,
        op: &AdminOpBody,
        actor: &str,
    ) -> rusqlite::Result<Result<Value, StoreOpError>> {
        let authority = ApplyAuthority::AccessRequest(decision.request_id);
        match op {
            AdminOpBody::EnrollApprove {
                request_id,
                final_name,
                keep_grants,
                display_name,
                grant_requested,
                ..
            } => {
                let (enrollment_id, display_name) = match self
                    .approve_enrollment_with_requested_grants_tx(
                        tx,
                        authority,
                        request_id,
                        final_name,
                        *keep_grants,
                        display_name.as_deref(),
                        *grant_requested,
                        actor,
                        decision.now,
                    )? {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                };
                // Give the plugin time to collect its token after desktop approval.
                // The CLI's `ck auth enroll approve` leaves the enrollment expiry unchanged.
                tx.execute(
                    "UPDATE pending_enrollments SET expires_at_ms = MAX(expires_at_ms, ?2) WHERE request_id = ?1",
                    params![request_id, decision.now.saturating_add(ENROLLMENT_PENDING_TTL_MS)],
                )?;
                Ok(Ok(enrollment_approve_result(
                    &enrollment_id,
                    final_name,
                    display_name.as_deref(),
                )))
            }
            AdminOpBody::GrantCreateV2 {
                principal_kind,
                principal_id,
                selector_kind,
                selector,
                operation,
                ..
            } => self.grant_create_v2_tx(
                tx,
                authority,
                principal_kind,
                principal_id,
                *selector_kind,
                selector,
                *operation,
                actor,
                decision.now,
            ),
            _ => Err(rusqlite_err("apply requires an access request op")),
        }
    }
}

#[cfg(test)]
#[path = "store_access_approval_tests.rs"]
mod tests;
