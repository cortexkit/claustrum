//! Envelope-wide checks for `secret.approve` on a vault in `"fleet"` mode.
//!
//! An envelope item names only a request id and a statement digest, so every check reads
//! the statement this vault stored when it filed the request. The checks run in this order,
//! and the first failure refuses every item of the envelope:
//! - an item resolving to no request this vault filed, or whose stored statement names
//!   another issuer in `member_id`: `wrong_computer`;
//! - secret-use statements of both modes in one envelope: `mixed_mode`;
//! - a secret-use statement filed in `"forwarded"` mode: `mode_changed`;
//! - a v1 connection statement, superseded by the switch: `mode_changed`;
//! - today's flow statement for an agent secret, or a credential statement for a saved key
//!   not issued in `"fleet"`: the whole reply is today's `invalid_params`, because those items
//!   are approved only as signed records in Automations' install card;
//! - for a signed envelope, the fleet key book: a `device_fingerprint` it does not know is
//!   `approval_key_unknown`; a removed or unreconciled key, or one [`key_may_answer`] refuses
//!   for a request, is `pairing_revoked`; then a signature that does not verify is a
//!   whole-reply `approval_invalid`. A signature over a list of digests must come with the
//!   list, and the list must hold this envelope's digest;
//! - a duration or coverage that only a signed fleet record can grant: `mode_unsupported`.
//!
//! Delete envelopes take none of these checks; they stay on the per-vault registered key.

use crate::agent_secret::{
    use_statement_mode, ApprovalEnvelope, SecretError, UseStatementMode,
    FLOW_CONNECT_STATEMENT_TAG, LOCAL_USE_STATEMENT_FLEET, SECRET_PENDING_LIFETIME_LIMIT_MS,
    USE_SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use crate::audit::AuditOp;
use crate::store::flow_entries::MODE_CHANGED;
use crate::store::store_agent_secrets::desktop::FleetSignature;
use crate::store::{fleet_records::secrets::permission_mode_is_fleet, sha256_hex_of_bytes};
use crate::valid_ulid;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

pub(super) const WRONG_COMPUTER: &str = "wrong_computer";
pub(super) const MIXED_MODE: &str = "mixed_mode";
pub(super) const APPROVAL_KEY_UNKNOWN: &str = "approval_key_unknown";
pub(super) const PAIRING_REVOKED: &str = "pairing_revoked";
pub(super) const MODE_UNSUPPORTED: &str = "mode_unsupported";

/// Where an item's request was filed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Filed {
    /// A fleet card's request, open or closed.
    Card,
    /// A connection or saved-key request from `secret.request_flow_approval`.
    Entry,
    /// A request on the forwarded-era pending table, consumed or not.
    Pending,
    /// A filed statement whose live request has been cleaned up.
    Retained,
}

struct Resolved<'a> {
    request_id: &'a str,
    filed: Filed,
    statement: Value,
}

pub(super) enum Refusal {
    /// Every item of the envelope is refused with this code.
    Code(&'static str),
    /// The whole reply is this error, as for a bad signature today.
    Error(SecretError),
}

fn resolve(conn: &Connection, request_id: &str) -> rusqlite::Result<Option<(Filed, Vec<u8>)>> {
    for (filed, query) in [
        (
            Filed::Card,
            "SELECT f.statement_bytes FROM secret_filed_requests f
               JOIN secret_agent_cards c USING(request_id) WHERE f.request_id = ?1",
        ),
        (
            Filed::Entry,
            "SELECT statement_bytes FROM flow_entry_requests WHERE request_id = ?1",
        ),
        (
            Filed::Pending,
            "SELECT statement_bytes FROM secret_pending_requests WHERE request_id = ?1",
        ),
        (
            Filed::Retained,
            "SELECT statement_bytes FROM secret_filed_requests WHERE request_id = ?1",
        ),
    ] {
        let bytes: Option<Vec<u8>> = conn
            .query_row(query, [request_id], |r| r.get(0))
            .optional()?;
        if let Some(bytes) = bytes {
            return Ok(Some((filed, bytes)));
        }
    }
    Ok(None)
}

/// Whether a commit outside a signed fleet record may grant this duration. Agent statements
/// offer only `once` and `session` for the asking scope, and local programs only `once`;
/// `hour`, `permanent` and `agent_and_workers` exist only as signed fleet records.
fn supported(statement: &Value, duration: &str) -> bool {
    match use_statement_mode(statement) {
        Some(UseStatementMode::Fleet) if statement["v"] == LOCAL_USE_STATEMENT_FLEET => {
            duration == "once"
        }
        Some(UseStatementMode::Fleet) => {
            matches!(duration, "once" | "session") && statement["coverage"] != "agent_and_workers"
        }
        _ => true,
    }
}

/// End a request answered by a device whose key may not answer it, so no later answer
/// settles it.
fn end_request(conn: &Connection, resolved: &Resolved<'_>) -> rusqlite::Result<()> {
    let query = match resolved.filed {
        Filed::Card => {
            "UPDATE secret_agent_cards SET active = 0 WHERE request_id = ?1 AND active = 1"
        }
        Filed::Entry => "UPDATE flow_entry_requests SET consumed = 1 WHERE request_id = ?1",
        Filed::Pending => "UPDATE secret_pending_requests SET consumed = 1 WHERE request_id = ?1",
        Filed::Retained => return Ok(()),
    };
    conn.execute(query, [resolved.request_id])?;
    Ok(())
}

/// Whether the key `fingerprint` names may answer `request_id`. Every path that accepts a
/// signed answer decides it here; the signature itself is the caller's check.
///
/// The key must count now. A key that counted when the request was filed must still be in the
/// registration it had then. A key that did not count at the filing may answer only if it was
/// never registered here before: a person who sets up approvals because of a card must be able
/// to answer that card, while a device that was removed and came back must not answer a
/// request made while it was gone: whoever had it then could have signed the answer.
///
/// The app on this computer may, as long as this computer itself was in the account since the
/// filing. Whoever can sign with it can also register it, both with Verify it's you here, so
/// an answer from before the registration says no less than one from after it. And it often
/// registers only when somebody opens it because of the card, for example on a computer that
/// came from another account.
pub(in crate::store) fn key_may_answer(
    conn: &Connection,
    request_id: &str,
    fingerprint: &str,
) -> rusqlite::Result<bool> {
    let Some(current) = answering_generation(conn, fingerprint)? else {
        return Ok(false);
    };
    let at_filing: Option<i64> = conn
        .query_row(
            "SELECT registration_generation FROM secret_filed_request_generations
              WHERE request_id = ?1 AND fingerprint = ?2",
            params![request_id, fingerprint],
            |r| r.get(0),
        )
        .optional()?;
    match at_filing {
        Some(at_filing) => Ok(at_filing == current),
        None => Ok(((current == 0 && !removed_before(conn, fingerprint)?)
            || (this_computers_app(conn, fingerprint)?
                && filed_after_last(conn, request_id, AuditOp::FleetComputerRemoved)?))
            && filing_recorded_keys(conn, request_id)?
            && filed_after_last(conn, request_id, AuditOp::RecoveryUsed)?),
    }
}

/// The registration generation of a key that counts as an answering device now.
pub(in crate::store) fn answering_generation(
    conn: &Connection,
    fingerprint: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT registration_generation FROM fleet_counted_device_keys
          WHERE fingerprint = ?1 AND state = 'counting' AND answer_since_ms IS NOT NULL",
        [fingerprint],
        |r| r.get(0),
    )
    .optional()
}

fn this_computers_app(conn: &Connection, fingerprint: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT is_local FROM fleet_counted_device_keys WHERE fingerprint = ?1",
        [fingerprint],
        |r| r.get(0),
    )
}

/// Whether a removal of this key is on record. The generation alone does not show a removal
/// recorded while the key had no counted row, because only counted rows carry one.
fn removed_before(conn: &Connection, fingerprint: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_approver_key_removals WHERE fingerprint = ?1)",
        [fingerprint],
        |r| r.get(0),
    )
}

/// Whether [`record_counting_keys`] ran for the request. Without it, a missing generation
/// says nothing about whether the key counted: a request filed while forwarding recorded
/// none, and a card records them only when it is first sent to Approvals.
fn filing_recorded_keys(conn: &Connection, request_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_filed_requests WHERE request_id = ?1 AND mode = 'fleet')
            AND NOT EXISTS(SELECT 1 FROM secret_agent_cards WHERE request_id = ?1 AND attempts = 0)",
        [request_id],
        |r| r.get(0),
    )
}

/// Whether the request was made after the last `event` in the audit log. After a recovery from
/// a backup that matters because the backup lacks the registrations and removals made after it
/// was taken, so for a request it carries a returning key can look like a new one. The request
/// id holds the time the request was made and the audit log the time of the event, both from
/// this computer's clock; a tie or an id without a readable time counts as made before it.
fn filed_after_last(conn: &Connection, request_id: &str, event: AuditOp) -> rusqlite::Result<bool> {
    let happened_at_ms: Option<i64> = conn.query_row(
        "SELECT MAX(ts_ms) FROM audit_log WHERE op = ?1",
        [event.as_str()],
        |r| r.get(0),
    )?;
    Ok(happened_at_ms.is_none_or(|happened_at_ms| {
        request_time_ms(request_id).is_some_and(|made_at_ms| made_at_ms > happened_at_ms)
    }))
}

/// The millisecond time in the first ten characters of a request id, which is a ULID.
fn request_time_ms(request_id: &str) -> Option<i64> {
    if !valid_ulid(request_id) {
        return None;
    }
    request_id.bytes().take(10).try_fold(0, |time, c| {
        let digit = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"
            .iter()
            .position(|known| *known == c)?;
        Some((time << 5) | i64::try_from(digit).ok()?)
    })
}

/// When a request for a secret that ends at `expires_at_ms` was made. Requests wait for ten
/// minutes or for a day, so the end alone doesn't tell; the request id holds the time. An id
/// without a readable time counts as one of ten minutes.
pub(in crate::store) fn requested_at_ms(request_id: &str, expires_at_ms: i64) -> i64 {
    let latest = expires_at_ms - SECRET_PENDING_LIFETIME_LIMIT_MS;
    let earliest = expires_at_ms - USE_SECRET_PENDING_LIFETIME_LIMIT_MS;
    request_time_ms(request_id).map_or(latest, |made| made.clamp(earliest, latest))
}

/// Record the registration generation of every key that counts now, as the request is filed.
pub(in crate::store) fn record_counting_keys(
    conn: &Connection,
    request_id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO secret_filed_request_generations (request_id, fingerprint, registration_generation)
           SELECT ?1, fingerprint, registration_generation FROM fleet_counted_device_keys
             WHERE state = 'counting' AND answer_since_ms IS NOT NULL",
        [request_id],
    )?;
    Ok(())
}

/// A records signer is not an answering device. In particular, a removal from an older
/// period must not turn its answer into a terminal refusal of the current request.
pub(in crate::store) fn records_only_answer_key(
    conn: &Connection,
    fingerprint: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_counted_device_keys
                        WHERE fingerprint = ?1 AND answer_since_ms IS NULL)",
        [fingerprint],
        |r| r.get(0),
    )
}

/// Check the signing device against the fleet key book stored by the last Connected
/// Devices read, in the commit's own transaction.
fn device_check(
    conn: &Connection,
    envelope: &ApprovalEnvelope,
    resolved: &[Resolved<'_>],
    bytes: &[u8],
    signature: FleetSignature<'_>,
    verified: &mut bool,
) -> rusqlite::Result<Result<(), Refusal>> {
    let fingerprint = envelope.device_fingerprint.as_str();
    if records_only_answer_key(conn, fingerprint)? {
        return Ok(Err(Refusal::Code(APPROVAL_KEY_UNKNOWN)));
    }
    if signature.this_computer {
        // The row stays when a key is removed, so a removed key of this computer still gets
        // the answer below. Another device's key names the wrong device for this route.
        let own: Option<bool> = conn
            .query_row(
                "SELECT is_local FROM fleet_counted_device_keys WHERE fingerprint = ?1",
                [fingerprint],
                |r| r.get(0),
            )
            .optional()?;
        if own == Some(false) {
            return Ok(Err(Refusal::Error(SecretError::ApprovalInvalid)));
        }
    }
    let counting: Option<Vec<u8>> = conn
        .query_row(
            "SELECT public_key FROM fleet_counted_device_keys
              WHERE fingerprint = ?1 AND state = 'counting' AND answer_since_ms IS NOT NULL",
            [fingerprint],
            |r| r.get(0),
        )
        .optional()?;
    let removed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT public_key FROM fleet_approver_key_removals WHERE fingerprint = ?1",
            [fingerprint],
            |r| r.get(0),
        )
        .optional()?;
    let listed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT public_key FROM fleet_counted_device_keys WHERE fingerprint = ?1",
            [fingerprint],
            |r| r.get(0),
        )
        .optional()?;
    let (key, ended): (Vec<u8>, Vec<&Resolved<'_>>) = match (counting, removed) {
        (Some(key), _) => {
            let mut stale = Vec::new();
            for item in resolved {
                if !key_may_answer(conn, item.request_id, fingerprint)? {
                    stale.push(item);
                }
            }
            (key, stale)
        }
        (None, Some(key)) => (key, resolved.iter().collect()),
        // A key that is listed but not counting, with no removal on record, is waiting for
        // the first Connected Devices read after a restore: refused, but not terminal.
        (None, None) if listed.is_some() => return Ok(Err(Refusal::Code(PAIRING_REVOKED))),
        (None, None) => return Ok(Err(Refusal::Code(APPROVAL_KEY_UNKNOWN))),
    };
    let signed = signature.verifies(bytes, fingerprint, &key);
    *verified = signed;
    if !ended.is_empty() {
        // The refusal is terminal for these requests, but only that device's own signature
        // may end them: anyone could name its fingerprint.
        if signed {
            for item in ended {
                end_request(conn, item)?;
            }
        }
        return Ok(Err(Refusal::Code(PAIRING_REVOKED)));
    }
    if !signed {
        return Ok(Err(Refusal::Error(SecretError::ApprovalInvalid)));
    }
    Ok(Ok(()))
}

/// Whether the fleet key book knows the key `fingerprint` names but no longer counts it, as
/// after its device was removed. A fingerprint the book has never held, such as the one in an
/// envelope answered before the switch to fleet permissions, is not withdrawn.
pub(super) fn signing_key_withdrawn(
    conn: &Connection,
    fingerprint: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM fleet_counted_device_keys
                            WHERE fingerprint = ?1 AND state = 'counting')
            AND (EXISTS(SELECT 1 FROM fleet_counted_device_keys WHERE fingerprint = ?1)
              OR EXISTS(SELECT 1 FROM fleet_approver_key_removals WHERE fingerprint = ?1))",
        [fingerprint],
        |r| r.get(0),
    )
}

/// Run the envelope-wide checks in order. `signed` carries the envelope bytes and the
/// signature for an answer that a device signed; the local trusted Desktop's unsigned commit
/// passes `None` and skips the key book. `verified` is set when the signature verified
/// against a key the key book holds for the named device, so the caller saves a reply only
/// for an envelope that device really signed: a forged copy's refusal must not answer a
/// later resend of the same bytes with a valid signature.
pub(super) fn envelope_check(
    conn: &Connection,
    envelope: &ApprovalEnvelope,
    member: Option<&str>,
    signed: Option<(&[u8], FleetSignature<'_>)>,
    verified: &mut bool,
) -> rusqlite::Result<Result<(), Refusal>> {
    let mut resolved = Vec::with_capacity(envelope.items.len());
    for item in &envelope.items {
        let Some((filed, bytes)) = resolve(conn, &item.request_id)? else {
            return Ok(Err(Refusal::Code(WRONG_COMPUTER)));
        };
        let statement: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        if member.is_none() || statement["member_id"].as_str() != member {
            return Ok(Err(Refusal::Code(WRONG_COMPUTER)));
        }
        resolved.push(Resolved {
            request_id: &item.request_id,
            filed,
            statement,
        });
    }
    let modes: Vec<UseStatementMode> = resolved
        .iter()
        .filter_map(|item| use_statement_mode(&item.statement))
        .collect();
    if modes.windows(2).any(|pair| pair[0] != pair[1]) {
        return Ok(Err(Refusal::Code(MIXED_MODE)));
    }
    if modes.contains(&UseStatementMode::Forwarded) {
        return Ok(Err(Refusal::Code(MODE_CHANGED)));
    }
    for item in &resolved {
        if let Some(refusal) = superseded_flow_statement(conn, item)? {
            return Ok(Err(refusal));
        }
    }
    if let Some((bytes, signature)) = signed {
        if let Err(refusal) = device_check(conn, envelope, &resolved, bytes, signature, verified)? {
            return Ok(Err(refusal));
        }
    }
    if resolved
        .iter()
        .any(|item| !supported(&item.statement, &envelope.duration))
    {
        return Ok(Err(Refusal::Code(MODE_UNSUPPORTED)));
    }
    Ok(Ok(()))
}

/// A v1 connection statement cannot be approved after the switch, even if its pending row
/// was cleaned up. Pre-switch agent flow and saved-key items keep their original refusal.
fn superseded_flow_statement(
    conn: &Connection,
    item: &Resolved<'_>,
) -> rusqlite::Result<Option<Refusal>> {
    if item.statement["v"].as_str().map(str::as_bytes) == Some(FLOW_CONNECT_STATEMENT_TAG) {
        return Ok(Some(Refusal::Code(MODE_CHANGED)));
    }
    let query = match item.filed {
        Filed::Pending => {
            "SELECT flow_id IS NOT NULL FROM secret_pending_requests WHERE request_id = ?1"
        }
        Filed::Entry => {
            "SELECT connect_ref IS NULL AND NOT EXISTS (
                 SELECT 1 FROM secret_filed_requests f WHERE f.request_id = ?1 AND f.mode = 'fleet')
               FROM flow_entry_requests WHERE request_id = ?1"
        }
        Filed::Card | Filed::Retained => return Ok(None),
    };
    Ok(conn
        .query_row(query, [item.request_id], |r| r.get(0))
        .optional()?
        .unwrap_or(false)
        .then_some(Refusal::Error(SecretError::InvalidParams)))
}

/// Record a statement `secret.request_flow_approval` issues in `"fleet"` mode as filed, with
/// the registration generation of every key that counts now. Issuing the statement is its
/// filing, so a device re-paired after this point cannot answer it.
pub(in crate::store) fn record_entry_filing(
    conn: &Connection,
    request_id: &str,
    statement: &[u8],
    expires_at_ms: i64,
) -> rusqlite::Result<()> {
    if !permission_mode_is_fleet(conn)? {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO secret_filed_requests
            (request_id, statement_bytes, statement_sha256, request_expires_at_ms, mode, filing_destination)
         VALUES (?1, ?2, ?3, ?4, 'fleet', NULL)",
        params![request_id, statement, sha256_hex_of_bytes(statement), expires_at_ms],
    )?;
    record_counting_keys(conn, request_id)
}

#[cfg(test)]
#[path = "store_secret_approval_fleet_tests.rs"]
mod tests;
