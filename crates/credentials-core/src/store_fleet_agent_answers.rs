//! Answers to fleet agent approval cards.
//!
//! A settled card grants nothing by itself. A record-backed choice is stored here until the
//! fleet record guard accepts the exact container read from the answer. A `once` or `session`
//! choice is stored until its envelope signature verifies against the approving device's
//! consent key in the fleet key book. A signed answer that does not match the choice, or a
//! signature the vault rejects, voids the answer and closes the card's request, so the next
//! `secret.use` files a fresh card.

use crate::agent_secret::{
    statement_signs_in, verify_approval_signature, ApprovalEnvelope, AskingScope, LocalUse,
    SecretError, SecretUse, RSA_APPROVAL_SIGNATURE_BYTES, SECRET_ISSUE_SKEW_LIMIT_MS,
};
use crate::fleet_record_guard::MAX_CONTAINER_B64URL;
use crate::store::{
    fleet_records::secrets::grant_sign_in_present, grant_install_ms, rusqlite_err,
    sha256_hex_of_bytes, sql_i64, EncryptedStore,
};
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{self as records, KeyBook, Record};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::{value::RawValue, Value};

use super::super::approval::{records_only_answer_key, requested_at_ms};
use super::hour::{has_hour, materialize_answer, HourContainer};
use super::OpenCard;

#[path = "store_fleet_agent_claims.rs"]
mod claims;
pub(in crate::store) use claims::CardItem;

/// The decoded size limit of a `ck-secret-use-envelope/v1` answer.
pub const MAX_ANSWER_ENVELOPE_BYTES: usize = 16_384;
/// The longest signature an approval key makes: 256 bytes for the RSA-2048 key a paired
/// computer may register. A P-256 signature is shorter.
pub const MAX_ANSWER_SIGNATURE_BYTES: usize = RSA_APPROVAL_SIGNATURE_BYTES;

/// THRESHOLD: how long after a decline no new card is filed for the same agent and secret.
pub const DECLINE_PAUSE_LIMIT_MS: i64 = 60_000;

const ONCE_MS: u64 = 600_000;
const SESSION_MS: u64 = 86_400_000;

struct Card {
    request_id: String,
    active: bool,
    computer_id: String,
    head_agent_id: Option<String>,
    secret_name: String,
    incarnation: String,
    asking_owner: String,
    asking_kind: String,
    asking_ref: String,
    asking_epoch: i64,
    expires_at_ms: i64,
    local_program: bool,
    statement: Vec<u8>,
    statement_sha256: String,
    filing_destination: Option<String>,
    sudo_start_id: Option<String>,
    /// Whether Approvals reported an answer to this card, verified or not.
    settled: bool,
    answer_only: bool,
    has_hour: bool,
    reserved_hour: Option<String>,
}

impl Card {
    /// Whether an answer signed at `issued` can belong to this card. A device whose clock is
    /// up to [`SECRET_ISSUE_SKEW_LIMIT_MS`] behind may date its answer before the filing; the
    /// request id and statement digest still bind the answer to this one request.
    fn accepts_issue_time(&self, issued: i64) -> bool {
        let requested = requested_at_ms(&self.request_id, self.expires_at_ms);
        issued >= requested - SECRET_ISSUE_SKEW_LIMIT_MS && issued < self.expires_at_ms
    }
}

fn load(tx: &Connection, request_id: &str) -> rusqlite::Result<Option<Card>> {
    tx.query_row(
        concat!("SELECT c.request_id, c.active, c.computer_id, c.head_agent_id, c.secret_name, c.incarnation,
                c.asking_owner, c.asking_kind, c.asking_ref, c.asking_epoch, c.expires_at_ms,
                c.local_program, f.statement_bytes, f.statement_sha256, f.filing_destination,
                c.settled_card_id IS NOT NULL,
                c.settled_card_id IS NULL AND c.answer_until_ms IS NOT NULL, ",
                has_hour!("c"), ", json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id'), c.sudo_start_id
           FROM secret_agent_cards c JOIN secret_filed_requests f USING(request_id)
          WHERE c.request_id = ?1"),
        [request_id],
        |r| {
            Ok(Card {
                request_id: r.get(0)?,
                active: r.get(1)?,
                computer_id: r.get(2)?,
                head_agent_id: r.get(3)?,
                secret_name: r.get(4)?,
                incarnation: r.get(5)?,
                asking_owner: r.get(6)?,
                asking_kind: r.get(7)?,
                asking_ref: r.get(8)?,
                asking_epoch: r.get(9)?,
                expires_at_ms: r.get(10)?,
                local_program: r.get(11)?,
                statement: r.get(12)?,
                statement_sha256: r.get(13)?,
                filing_destination: r.get(14)?,
                settled: r.get(15)?,
                answer_only: r.get(16)?,
                has_hour: r.get(17)?,
                reserved_hour: r.get(18)?,
                sudo_start_id: r.get(19)?,
            })
        },
    )
    .optional()
}

/// Commit the first settlement of a filed card in the transaction that applies the feed
/// page, and return when the answer stops being able to grant. Only the request's current
/// generation can be answered: a closed card (an older generation, a withdrawn or expired
/// card, or one whose asking scope or destination changed) mints nothing, and its answer
/// never closes the request's current card.
pub(super) fn commit(
    tx: &Transaction<'_>,
    request_id: &str,
    card_id: &str,
    record: &Value,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    let Some(card) = load(tx, request_id)? else {
        return Ok(None);
    };
    if !card.active {
        return Ok(Some(card.expires_at_ms));
    }
    let choice = record["answered_choice_id"].as_str().unwrap_or_default();
    if choice == "decline" {
        decline(tx, &card, now)?;
        return Ok(Some(card.expires_at_ms));
    }
    let until = match choice.strip_prefix("grant:") {
        Some(record_id) => grant_answer(tx, &card, card_id, choice, record_id, record, now)?,
        None => local_answer(tx, &card, card_id, choice, record, now)?,
    };
    match until {
        Some(until) => Ok(Some(until)),
        None => {
            tracing::warn!(
                target: "approvals",
                request_id = %card.request_id,
                "the answer to a saved-key card gave no permission: it has no signature or signed grant that fits the card"
            );
            reject(tx, &card.request_id)?;
            Ok(Some(card.expires_at_ms))
        }
    }
}

/// A void answer grants nothing. Closing the card marks every prepared record of the
/// request inactive and consumes the request (trigger `secret_agent_card_closed`), so a
/// head's next call files the next generation and a local-only, worker or sudo caller's
/// next call files a fresh request, neither after a pause.
pub(super) fn reject(tx: &Transaction<'_>, request_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE secret_agent_cards SET active = 0 WHERE request_id = ?1 AND active = 1",
        [request_id],
    )?;
    tx.execute(
        "DELETE FROM secret_pending_answers WHERE request_id = ?1",
        [request_id],
    )?;
    Ok(())
}

/// A pending answer can lose its answering device between the feed read and verification.
/// Discard that answer without consuming the request.
pub(super) fn discard_records_only_answer(
    tx: &Transaction<'_>,
    request_id: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM secret_pending_answers WHERE request_id = ?1",
        [request_id],
    )?;
    tx.execute(
        "UPDATE secret_agent_cards SET settled_card_id = NULL, answer_until_ms = NULL
         WHERE request_id = ?1 AND active = 1",
        [request_id],
    )?;
    Ok(())
}

/// A decline signs nothing and ends this request for good. A new request may ask again, but
/// the next card for the same computer, agent and secret waits [`DECLINE_PAUSE_LIMIT_MS`], so
/// a program that retries in a loop can't ring the person's phone without end.
fn decline(tx: &Transaction<'_>, card: &Card, now: i64) -> rusqlite::Result<()> {
    let statement: Value = serde_json::from_slice(&card.statement)
        .map_err(|_| rusqlite_err("filed fleet statement is unreadable"))?;
    if let Some(agent) = statement["agent_id"].as_str() {
        use crate::store::secret_program_use::filing::{
            is_program_input_statement, program_decline_agent,
        };
        let run = is_program_input_statement(&statement);
        let cooldown_key = if run {
            std::borrow::Cow::Owned(program_decline_agent(agent))
        } else {
            std::borrow::Cow::Borrowed(agent)
        };
        tx.execute(
            "INSERT INTO secret_decline_cooldowns (computer_id, agent_id, secret_name, incarnation, until_ms)
               VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT DO UPDATE SET until_ms = excluded.until_ms",
            params![
                card.computer_id,
                cooldown_key.as_ref(),
                card.secret_name,
                card.incarnation,
                now.saturating_add(DECLINE_PAUSE_LIMIT_MS)
            ],
        )?;
        if !run {
            crate::store::fleet_records::join::refuse_agent_secret(tx, agent, &card.secret_name)?;
        }
    }
    reject(tx, &card.request_id)
}

/// The open card that already asks for exactly this local-program use, `reviewed`, for the
/// same agent and asking scope, if there is one. Several different uses can wait side by
/// side, so the stored statement of each open card is compared.
pub(super) fn open_local_card(
    tx: &Transaction<'_>,
    computer: &str,
    asking: &AskingScope,
    call: &SecretUse,
    incarnation: &str,
    reviewed: &str,
) -> rusqlite::Result<Option<OpenCard>> {
    let mut open = tx.prepare(
        "SELECT request_id, COALESCE(answer_until_ms, expires_at_ms) FROM secret_agent_cards
          WHERE active = 1 AND local_program = 1 AND computer_id = ?1 AND secret_name = ?2
            AND incarnation = ?3 AND asking_owner = ?4 AND asking_ref = ?5 AND asking_kind = ?6
            AND asking_epoch = ?7 AND coverage = ?8 AND sudo_start_id IS ?9",
    )?;
    let cards = open
        .query_map(
            params![
                computer,
                call.name,
                incarnation,
                asking.owner,
                asking.scope_ref,
                asking.kind,
                sql_i64(asking.epoch)?,
                call.coverage,
                call.target.sudo_start_id(),
            ],
            |r| {
                Ok(OpenCard {
                    request_id: r.get(0)?,
                    expires_at_ms: r.get(1)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for open in cards {
        let Some(card) = load(tx, &open.request_id)? else {
            continue;
        };
        let Ok(statement) = serde_json::from_slice::<Value>(&card.statement) else {
            continue;
        };
        if statement["agent_id"].as_str() == call.agent_id.as_deref()
            && local_use(&card, &statement).flatten().as_deref() == Some(reviewed)
        {
            return Ok(Some(open));
        }
    }
    Ok(None)
}

/// Whether the person declined this agent and secret so recently that no new card is filed.
/// Earlier versions stored an end up to a day ahead, and a clock set back can leave one like
/// it. An end further away than one pause and the allowed clock difference is ignored.
pub(in crate::store) fn declined_just_now(
    tx: &Transaction<'_>,
    computer: &str,
    agent: &str,
    name: &str,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_decline_cooldowns WHERE computer_id = ?1 AND agent_id = ?2
            AND secret_name = ?3 AND incarnation = ?4 AND until_ms > ?5 AND until_ms <= ?6)",
        params![
            computer,
            agent,
            name,
            incarnation,
            now,
            now.saturating_add(DECLINE_PAUSE_LIMIT_MS + SECRET_ISSUE_SKEW_LIMIT_MS)
        ],
        |r| r.get(0),
    )
}

#[derive(Deserialize)]
struct Container<'a> {
    #[serde(borrow)]
    record: &'a RawValue,
}

fn grant_container(record: &Value) -> Option<Vec<u8>> {
    record["grant_container_b64url"]
        .as_str()
        .filter(|encoded| encoded.len() <= MAX_CONTAINER_B64URL)
        .and_then(|encoded| BASE64_URL_SAFE_NO_PAD.decode(encoded).ok())
}

/// The unverified signer can only disqualify an answer. Its signature is still required
/// before any accepted answer takes effect.
pub(super) fn names_records_only_key(
    tx: &Transaction<'_>,
    choice: &str,
    record: &Value,
) -> rusqlite::Result<bool> {
    let fingerprint = if choice.starts_with("grant:") {
        grant_container(record)
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(
                |wire| match serde_json::from_value(wire["signer"].clone()).ok()? {
                    records::Signer::Device { fingerprint } => Some(fingerprint),
                    _ => None,
                },
            )
    } else {
        decoded(
            record,
            "secret_use_envelope_b64url",
            MAX_ANSWER_ENVELOPE_BYTES,
        )
        .and_then(|bytes| serde_json::from_slice::<ApprovalEnvelope>(&bytes).ok())
        .map(|envelope| envelope.device_fingerprint)
    };
    match fingerprint {
        Some(fingerprint) => records_only_answer_key(tx, &fingerprint),
        None => Ok(false),
    }
}

pub(super) fn answered_at_ms(record: &Value) -> Option<i64> {
    // Approvals clamps pre-epoch clocks to zero. A clock rollback can put a valid
    // press before the card's creation, but never before the Unix epoch.
    record["answered_at_ms"].as_i64().filter(|ms| *ms >= 0)
}

/// Check the answer's container names the chosen alternative exactly: its record id,
/// record digest and payload digest. Its signature is left to the guard.
fn grant_answer(
    tx: &Transaction<'_>,
    card: &Card,
    card_id: &str,
    choice: &str,
    record_id: &str,
    record: &Value,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    if card.head_agent_id.is_none() {
        return Ok(None);
    }
    let Some(container) = grant_container(record) else {
        return Ok(None);
    };
    let until = if card.reserved_hour.as_deref() == Some(record_id) {
        let Ok(wire) = serde_json::from_slice::<HourContainer<'_>>(&container) else {
            return Ok(None);
        };
        let Ok(payload) = BASE64_URL_SAFE_NO_PAD.decode(wire.payload) else {
            return Ok(None);
        };
        materialize_answer(
            tx,
            &card.request_id,
            record_id,
            wire.record.get().as_bytes(),
            &payload,
            now,
        )?
    } else {
        let Ok(wire) = serde_json::from_slice::<Container<'_>>(&container) else {
            return Ok(None);
        };
        prepared_answer_end(
            tx,
            card,
            record_id,
            wire.record.get().as_bytes(),
            record,
            now,
        )?
    };
    let Some(answer_until) = until else {
        return Ok(None);
    };
    tx.execute(
        "INSERT INTO secret_pending_answers
            (card_id, request_id, answered_choice_id, expires_at_ms, container, container_hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            card_id,
            card.request_id,
            choice,
            answer_until,
            container,
            sha256_hex_of_bytes(&container)
        ],
    )?;
    // The chosen record still needs the guard's acceptance; its siblings never apply.
    tx.execute(
        "UPDATE secret_prepared_records SET active = 0
          WHERE request_id = ?1 AND record_id != ?2 AND active = 1",
        params![card.request_id, record_id],
    )?;
    Ok(Some(answer_until))
}

fn prepared_answer_end(
    tx: &Transaction<'_>,
    card: &Card,
    record_id: &str,
    raw: &[u8],
    record: &Value,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    let prepared: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT record_digest, payload_digest, deliver_until_ms FROM secret_prepared_records
              WHERE request_id = ?1 AND record_id = ?2 AND active = 1",
            params![card.request_id, record_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((record_digest, payload_digest, deliver_until_ms)) = prepared else {
        return Ok(None);
    };
    if records::fingerprint(raw) != record_digest
        || !matches!(Record::decode(raw), Ok(Record::Grant(grant))
            if grant.id == record_id && grant.payload_digest == payload_digest)
    {
        return Ok(None);
    }
    if card.has_hour {
        if answered_at_ms(record).is_none_or(|answered| answered >= card.expires_at_ms)
            || now > deliver_until_ms
        {
            return Ok(None);
        }
        // Delivery at the last millisecond is in time, but the saved answer's end is exclusive.
        Ok(deliver_until_ms.checked_add(1))
    } else {
        Ok(Some(deliver_until_ms))
    }
}

fn duration_ms(duration: &str) -> Option<u64> {
    match duration {
        "once" => Some(ONCE_MS),
        "session" => Some(SESSION_MS),
        _ => None,
    }
}

/// Parse an envelope whose bytes match a `once` or `session` choice on this card's own
/// request. `None` covers both a malformed answer and one that does not match the choice.
fn matching_envelope(card: &Card, choice: &str, envelope: &[u8]) -> Option<ApprovalEnvelope> {
    let length = duration_ms(choice)?;
    let statement: Value = serde_json::from_slice(&card.statement).ok()?;
    if !statement["durations"]
        .as_array()
        .is_some_and(|durations| durations.iter().any(|d| d == choice))
        || sha256_hex_of_bytes(&card.statement) != card.statement_sha256
    {
        return None;
    }
    let fingerprint = serde_json::from_slice::<Value>(envelope).ok()?["device_fingerprint"]
        .as_str()?
        .to_owned();
    let parsed = ApprovalEnvelope::parse_canonical(envelope, &fingerprint).ok()?;
    let issued = i64::try_from(parsed.issued_at_ms).ok()?;
    let [item] = parsed.items.as_slice() else {
        return None;
    };
    (parsed.decision == "allow"
        && parsed.duration == choice
        && item.request_id == card.request_id
        && item.statement_sha256 == card.statement_sha256
        && card.accepts_issue_time(issued)
        && parsed.issued_at_ms.checked_add(length) == Some(parsed.grant_expires_at_ms))
    .then_some(parsed)
}

fn decoded(record: &Value, field: &str, limit: usize) -> Option<Vec<u8>> {
    record[field]
        .as_str()
        .filter(|encoded| encoded.len() <= limit.div_ceil(3) * 4)
        .and_then(|encoded| BASE64_URL_SAFE_NO_PAD.decode(encoded).ok())
        .filter(|bytes| !bytes.is_empty() && bytes.len() <= limit)
}

fn local_answer(
    tx: &Transaction<'_>,
    card: &Card,
    card_id: &str,
    choice: &str,
    record: &Value,
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    if card.answer_only || now >= card.expires_at_ms {
        return Ok(None);
    }
    let (Some(envelope), Some(signature)) = (
        decoded(
            record,
            "secret_use_envelope_b64url",
            MAX_ANSWER_ENVELOPE_BYTES,
        ),
        decoded(
            record,
            "secret_use_signature_b64url",
            MAX_ANSWER_SIGNATURE_BYTES,
        ),
    ) else {
        return Ok(None);
    };
    // A local-only card offers `allow` and `decline`, and the signed envelope names the
    // duration. A head's grant card names its local choice by duration.
    let signed_duration = serde_json::from_slice::<Value>(&envelope)
        .ok()
        .and_then(|value| value["duration"].as_str().map(str::to_owned));
    let choice = match (card.head_agent_id.is_none(), choice) {
        (true, "allow") => match signed_duration.as_deref() {
            Some(duration) => duration,
            None => return Ok(None),
        },
        (false, "once" | "session") => choice,
        _ => return Ok(None),
    };
    if matching_envelope(card, choice, &envelope).is_none() {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO secret_pending_answers
            (card_id, request_id, answered_choice_id, expires_at_ms, envelope, signature)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            card_id,
            card.request_id,
            choice,
            card.expires_at_ms,
            envelope,
            signature
        ],
    )?;
    // A local answer never yields a fleet row, whatever arrives later.
    tx.execute(
        "UPDATE secret_prepared_records SET active = 0 WHERE request_id = ?1 AND active = 1",
        [&card.request_id],
    )?;
    Ok(Some(card.expires_at_ms))
}

/// Whether the guard holds the exact answer and can still apply it after the answer deadline.
/// An hour that starts at approval ends at its signed expiry even if it reached the guard in time.
macro_rules! answer_is_held {
    ($table:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM secret_pending_answers held
               JOIN secret_prepared_records p ON p.request_id = held.request_id AND p.active = 1
               JOIN fleet_held_records h ON h.record_id = p.record_id
                AND h.record_digest = p.record_digest AND h.phase = 'held'
               JOIN fleet_record_containers c ON c.record_id = p.record_id
                AND c.record_digest = p.record_digest AND c.container_hash = held.container_hash
                JOIN secret_agent_cards card ON card.request_id = held.request_id
               WHERE p.record_id IS NOT json_extract(CAST(card.request_body AS TEXT), '$.grant.hour.grant_id')
                 AND held.request_id = ",
            $table,
            ".request_id)"
        )
    };
}
pub(super) use answer_is_held;

macro_rules! answer_is_final {
    ($table:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM secret_prepared_records p JOIN fleet_held_records h
                    ON h.record_id = p.record_id AND h.record_digest = p.record_digest
                  WHERE h.phase = 'final' AND p.request_id = ",
            $table,
            ".request_id
                    AND ",
            $table,
            ".answered_choice_id = 'grant:' || p.record_id)"
        )
    };
}

/// Close each card whose chosen record ended without being Applied, so the next call files
/// the next generation without the pause a decline starts. Cards whose answer can no longer be
/// verified are closed when their answer deadline passes, and expired answers are dropped
/// unless the guard holds a container that may still apply.
pub(super) fn close_ended_answers(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        concat!(
            "UPDATE secret_agent_cards SET active = 0 WHERE active = 1 AND request_id IN (
                SELECT a.request_id FROM secret_pending_answers a WHERE a.container_hash IS NOT NULL AND ",
            answer_is_final!("a"), ")"
        ),
        [],
    )?;
    tx.execute(
        concat!(
            "DELETE FROM secret_pending_answers AS a WHERE (expires_at_ms <= ?1 AND NOT ",
            answer_is_held!("a"),
            ") OR (a.container_hash IS NOT NULL AND ", answer_is_final!("a"),
            " AND EXISTS (SELECT 1 FROM secret_agent_cards c WHERE c.request_id = a.request_id AND ",
            has_hour!("c"), "))"
        ),
        [now],
    )?;
    Ok(())
}

fn store_error(_: impl std::error::Error) -> SecretError {
    SecretError::StoreError
}

enum AnswerKey {
    Verified,
    NeedsBookkeeping,
    RecordsOnly,
    Rejected,
}

/// The fleet key book's verdict on the device that signed a local answer.
fn device_verified(
    tx: &Transaction<'_>,
    keys: &impl KeyBook,
    request_id: &str,
    envelope: &ApprovalEnvelope,
    bytes: &[u8],
    signature: &[u8],
    wait_for_bookkeeping: bool,
) -> rusqlite::Result<AnswerKey> {
    let fingerprint = &envelope.device_fingerprint;
    if records_only_answer_key(tx, fingerprint)? {
        return Ok(AnswerKey::RecordsOnly);
    }
    // An unknown key is `approval_key_unknown`; an unpaired one is `pairing_revoked`.
    let Some(device) = keys.device(fingerprint) else {
        return Ok(AnswerKey::Rejected);
    };
    if device
        .removed_after
        .is_some_and(|removed| removed >= device.registered_at_ms)
    {
        return Ok(AnswerKey::Rejected);
    }
    // A device re-paired after filing is `pairing_revoked` whatever the envelope's issue
    // time says.
    let may_answer = super::super::approval::key_may_answer(tx, request_id, fingerprint)?;
    if may_answer && verify_approval_signature(bytes, signature, &device.public_key).is_ok() {
        return Ok(AnswerKey::Verified);
    }
    if !may_answer && wait_for_bookkeeping {
        let never_counted = tx.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM fleet_counted_device_keys WHERE fingerprint = ?1)
                 AND NOT EXISTS(SELECT 1 FROM fleet_approver_key_removals WHERE fingerprint = ?1)",
            [fingerprint],
            |row| row.get::<_, bool>(0),
        )?;
        if never_counted && verify_approval_signature(bytes, signature, &device.public_key).is_ok()
        {
            return Ok(AnswerKey::NeedsBookkeeping);
        }
    }
    Ok(AnswerKey::Rejected)
}

/// The local grant a verified answer creates. A local program's grant also stores the
/// members of the reviewed use (program, target, command and so on), as approvals through
/// `secret.approve` do; an SSH grant also stores the key it signs with.
fn local_use(card: &Card, statement: &Value) -> Option<Option<String>> {
    if !card.local_program {
        return Some(None);
    }
    let mut members = serde_json::Map::new();
    for key in [
        "program", "use", "target", "command", "workdir", "purpose", "expects", "undoable",
    ] {
        if let Some(value) = statement.get(key) {
            members.insert(key.to_owned(), value.clone());
        }
    }
    let members = Value::Object(members);
    let local = LocalUse::from_value(&members).ok()?;
    if !local.is_ssh() {
        return Some(Some(local.members().to_string()));
    }
    let key = &statement["key"];
    let fingerprint = key["fingerprint"].as_str()?;
    (key["credential_id"] == card.secret_name.as_str())
        .then(|| Some(super::ssh_local_use(&local, &card.secret_name, fingerprint)))
}

/// Whether the card's subject still exists at the filed incarnation: the agent secret, or
/// for an SSH card the signing key. Signing rechecks the key's enrollment and fingerprint.
fn subject_present(conn: &Connection, card: &Card, statement: &Value) -> rusqlite::Result<bool> {
    let sql = if statement["program"] == "ssh" {
        "SELECT EXISTS(SELECT 1 FROM credentials WHERE credential_id = ?1 AND incarnation = ?2 AND state = 'active')"
    } else {
        "SELECT EXISTS(SELECT 1 FROM agent_secrets WHERE name = ?1 AND incarnation = ?2 AND state = 'active')"
    };
    conn.query_row(sql, params![card.secret_name, card.incarnation], |r| {
        r.get(0)
    })
}

impl EncryptedStore {
    #[allow(clippy::too_many_arguments)]
    fn settle_local_answer(
        &self,
        tx: &Transaction<'_>,
        card: &Card,
        card_ref: Option<&str>,
        actor: &str,
        envelope: &ApprovalEnvelope,
        bytes: &[u8],
        now: i64,
    ) -> rusqlite::Result<bool> {
        let statement: Value = serde_json::from_slice(&card.statement)
            .map_err(|_| rusqlite_err("filed fleet statement is unreadable"))?;
        use crate::store::secret_program_use::filing::{
            claim_program_input, is_program_input_statement,
        };
        if is_program_input_statement(&statement) {
            if envelope.duration != "once"
                || !card.active
                || !self.program_input_approval_live(tx, &card.request_id, &statement, now)?
            {
                return Ok(false);
            }
            claim_program_input(tx, &card.request_id, now)?;
            reject(tx, &card.request_id)?;
            return Ok(true);
        }
        let present = subject_present(tx, card, &statement)?;
        let Some(local_use) = local_use(card, &statement).filter(|_| present) else {
            return Ok(false);
        };
        let covered = tx.query_row(
            "SELECT covered FROM secret_agent_cards WHERE request_id = ?1",
            [&card.request_id],
            |row| crate::store::secret_coverage::covered_column(row, 0),
        )?;
        if !card.local_program {
            let Some((incarnation, scope)) =
                crate::store::fleet_records::secrets::secret_scope(tx, &card.secret_name)?
            else {
                return Ok(false);
            };
            if card.filing_destination.is_none()
                || !crate::store::secret_coverage::check_local(
                    tx,
                    &incarnation,
                    &scope,
                    card.filing_destination.as_deref(),
                    covered.as_deref(),
                    None,
                )?
                .covers_any()
            {
                return Ok(false);
            }
        }
        let session_epoch = (envelope.duration == "session").then_some(card.asking_epoch);
        let id = super::super::next_secret_grant_id(tx, now)?;
        let hash = sha256_hex_of_bytes(bytes);
        tx.execute(
            "INSERT INTO secret_grants (grant_id, secret_name, incarnation, scope_owner, scope_kind, scope_ref,
                 coverage, duration, expires_at_ms, granted_at_ms, envelope_sha256, agent_id, card_ref,
                  asking_member_id, local_use, session_epoch, settlement_destination, provenance, sudo_start_id, covered)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'scope', ?7, ?8, ?9, ?10, ?11, ?12, '', ?13, ?14, ?15, 'card', ?16, ?17)",
            params![
                id,
                card.secret_name,
                card.incarnation,
                card.asking_owner,
                card.asking_kind,
                card.asking_ref,
                envelope.duration,
                sql_i64(envelope.grant_expires_at_ms)?,
                now,
                hash,
                statement["agent_id"].as_str(),
                card_ref,
                local_use,
                session_epoch,
                card.filing_destination,
                card.sudo_start_id,
                covered,
            ],
        )?;
        // From the filed statement alone: it is what the person signed.
        if statement_signs_in(&statement) && grant_sign_in_present(tx)? {
            tx.execute(
                "UPDATE secret_grants SET sign_in = 1 WHERE grant_id = ?1",
                [&id],
            )?;
        }
        super::super::approval::envelope_audit(
            tx,
            &self.audit_key,
            crate::audit::AuditOp::SecretGrantCreate,
            &card.secret_name,
            actor,
            &hash,
        )?;
        // The settled generation ends here; the grant, not the card, now answers the call.
        tx.execute(
            "DELETE FROM secret_pending_answers WHERE request_id = ?1",
            [&card.request_id],
        )?;
        tx.execute(
            "UPDATE secret_agent_cards SET active = 0 WHERE request_id = ?1",
            [&card.request_id],
        )?;
        Ok(true)
    }

    /// Answer containers the guard has not been given yet. Each goes through the guard like
    /// any delivery, which is the only way its record can apply.
    pub fn fleet_card_answer_containers(&self, now: i64) -> Result<Vec<Vec<u8>>, SecretError> {
        self.store
            .with_conn(|conn| {
                let mut rows = conn.prepare(
                    "SELECT a.container FROM secret_pending_answers a
                       JOIN secret_agent_cards c ON c.request_id = a.request_id AND c.active = 1
                       JOIN secret_prepared_records p
                         ON p.request_id = a.request_id AND a.answered_choice_id = 'grant:' || p.record_id
                      WHERE a.container IS NOT NULL AND a.expires_at_ms > ?1
                        AND NOT EXISTS (SELECT 1 FROM fleet_record_containers k
                                         WHERE k.record_id = p.record_id AND k.record_digest = p.record_digest
                                           AND k.container_hash = a.container_hash)
                        AND NOT EXISTS (SELECT 1 FROM fleet_held_records h
                                         WHERE h.record_id = p.record_id AND h.record_digest = p.record_digest
                                           AND h.phase != 'held')
                      ORDER BY a.card_id",
                )?;
                let containers = rows.query_map([now], |r| r.get(0))?.collect();
                containers
            })
            .map_err(store_error)
    }

    /// After the guard has seen an answer's exact container: if it holds neither the
    /// container nor an accepted record, the guard refused it terminally (an invalid
    /// signature, a removed signer or a conflicting id), and the answer is void.
    pub fn finish_fleet_card_answer_delivery(&self, container: &[u8]) -> Result<(), SecretError> {
        let hash = sha256_hex_of_bytes(container);
        self.fenced_write(|tx| {
            let refused: Option<String> = tx
                .query_row(
                    "SELECT a.request_id FROM secret_pending_answers a
                       JOIN secret_prepared_records p
                         ON p.request_id = a.request_id AND a.answered_choice_id = 'grant:' || p.record_id
                      WHERE a.container_hash = ?1
                        AND NOT EXISTS (SELECT 1 FROM fleet_record_containers k
                                         WHERE k.record_id = p.record_id AND k.record_digest = p.record_digest
                                           AND k.container_hash = ?1)
                        AND NOT EXISTS (SELECT 1 FROM fleet_held_records h
                                         WHERE h.record_id = p.record_id AND h.record_digest = p.record_digest
                                           AND h.phase = 'accepted')",
                    [&hash],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(request_id) = refused {
                reject(tx, &request_id)?;
            }
            Ok(())
        })
        .map_err(store_error)
    }

    /// Whether a local answer is waiting for the key book.
    pub fn fleet_card_answers_unverified(&self, now: i64) -> Result<bool, SecretError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM secret_pending_answers a
                       JOIN secret_agent_cards c ON c.request_id = a.request_id AND c.active = 1
                      WHERE a.envelope IS NOT NULL AND a.expires_at_ms > ?1)",
                    [now],
                    |r| r.get(0),
                )
            })
            .map_err(store_error)
    }

    /// Verify each waiting local answer against the approving device's consent key and
    /// settle it through the local grant path. A failed check voids the answer; a key book
    /// that could not be read is not a failed check, so callers pass only a successful read.
    pub fn settle_fleet_card_answers(
        &self,
        keys: &impl KeyBook,
        selection_at_ms: i64,
    ) -> Result<(), SecretError> {
        self.settle_fleet_card_answers_with_clock(keys, selection_at_ms, grant_install_ms)
    }

    /// Sample the installation clock under the writer lease, separately from selection.
    pub fn settle_fleet_card_answers_with_clock(
        &self,
        keys: &impl KeyBook,
        selection_at_ms: i64,
        install_clock: impl FnOnce() -> i64,
    ) -> Result<(), SecretError> {
        self.settle_local_card_answers(keys, selection_at_ms, install_clock, false)
            .map(|_| ())
    }

    /// A valid watched key can be seen before the roster records its first generation.
    /// Keep a signed answer pending in that case, without inventing a registration.
    pub fn settle_watched_card_answers_with_clock(
        &self,
        keys: &impl KeyBook,
        selection_at_ms: i64,
        install_clock: impl FnOnce() -> i64,
    ) -> Result<bool, SecretError> {
        self.settle_local_card_answers(keys, selection_at_ms, install_clock, true)
    }

    fn settle_local_card_answers(
        &self,
        keys: &impl KeyBook,
        selection_at_ms: i64,
        install_clock: impl FnOnce() -> i64,
        wait_for_bookkeeping: bool,
    ) -> Result<bool, SecretError> {
        self.fenced_write(|tx| {
            // The caller looked for waiting cards before loading the key book. That
            // time can select answers but cannot date the grants installed here.
            let installed_at_ms = install_clock();
            let waiting: Vec<(String, String, Vec<u8>, Vec<u8>)> = {
                let mut rows = tx.prepare(
                    "SELECT a.card_id, a.request_id, a.envelope, a.signature FROM secret_pending_answers a
                       JOIN secret_agent_cards c ON c.request_id = a.request_id AND c.active = 1
                      WHERE a.envelope IS NOT NULL AND a.expires_at_ms > ?1
                      ORDER BY a.card_id",
                )?;
                let rows = rows
                    .query_map([selection_at_ms], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                rows
            };
            let mut needs_bookkeeping = false;
            for (card_id, request_id, bytes, signature) in waiting {
                let Some(card) = load(tx, &request_id)? else {
                    continue;
                };
                let choice: String = tx.query_row(
                    "SELECT answered_choice_id FROM secret_pending_answers WHERE card_id = ?1",
                    [&card_id],
                    |r| r.get(0),
                )?;
                let Some(envelope) = matching_envelope(&card, &choice, &bytes) else {
                    reject(tx, &request_id)?;
                    continue;
                };
                let settled = match device_verified(tx, keys, &request_id, &envelope, &bytes, &signature, wait_for_bookkeeping)? {
                    AnswerKey::Verified => {
                        let actor = format!("fed-device:{}", envelope.device_fingerprint);
                        self.settle_local_answer(
                            tx,
                            &card,
                            Some(&card_id),
                            &actor,
                            &envelope,
                            &bytes,
                            installed_at_ms,
                        )?
                    }
                    AnswerKey::NeedsBookkeeping => {
                        needs_bookkeeping = true;
                        continue;
                    }
                    AnswerKey::RecordsOnly => {
                        discard_records_only_answer(tx, &request_id)?;
                        continue;
                    }
                    AnswerKey::Rejected => false,
                };
                if !settled {
                    reject(tx, &request_id)?;
                }
            }
            Ok(needs_bookkeeping)
        })
        .map_err(store_error)
    }
}
