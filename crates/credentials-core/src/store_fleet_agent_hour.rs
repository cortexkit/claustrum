//! Head cards with an hour that starts at approval, and how long their answers can arrive.

use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    hour_grant, Decision, GrantPayload, Holder, RecordFacts, SecretDestination, SecretKind,
    SubjectKind,
};
use cortexkit_fleet_records::{fingerprint, Computers, Record};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};

use crate::agent_secret::{SecretError, SecretScope};
use crate::fleet_record_guard::{
    new_record_id, AgentPermissionDuration, BuiltSecretPermission, FleetRecordGuard,
    SecretPermissionInput, SECRET_ACTIONS,
};
use crate::store::{
    fleet_records::secrets::decode_destination, fleet_store::CURRENT_FLEET_SETTING,
};

/// THRESHOLD: the most unanswered head cards kept after their question deadline.
pub(super) const ANSWER_ONLY_CARD_LIMIT: i64 = 256;

macro_rules! has_hour {
    ($table:literal) => {
        concat!(
            "json_type(CAST(",
            $table,
            ".request_body AS TEXT), '$.grant.hour') IS NOT NULL"
        )
    };
}
pub(in crate::store) use has_hour;

struct HourSource {
    id: String,
    record: Vec<u8>,
    payload: Vec<u8>,
    destination: SecretDestination,
    fleet: String,
    computer: String,
    agent: String,
    name: String,
    deadline: i64,
}

struct MatchedHour {
    start: u64,
    end: i64,
    deliver_until_ms: i64,
    payload_digest: String,
}

#[derive(Deserialize)]
pub(super) struct HourContainer<'a> {
    #[serde(borrow)]
    pub record: &'a RawValue,
    pub payload: String,
}

impl HourSource {
    fn load(tx: &Connection, request: &str, reserved: &str) -> rusqlite::Result<Option<Self>> {
        tx.query_row(
            "SELECT p.record_id, p.record, p.payload, p.destination, c.fleet_id, c.computer_id,
                    c.head_agent_id, c.secret_name, c.expires_at_ms
               FROM secret_agent_cards c
               JOIN secret_agent_card_generations g ON g.computer_id=c.computer_id
                AND g.agent_id=c.head_agent_id AND g.secret_name=c.secret_name AND g.incarnation=c.incarnation
               JOIN secret_prepared_records p ON p.request_id=c.request_id AND p.generation=g.generation
              WHERE c.request_id=?1 AND c.active=1 AND c.attempts>0 AND c.settled_card_id IS NULL
                AND c.fleet_id=(SELECT value FROM settings WHERE name=?3)
                AND json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id')=?2
                AND p.record_id=json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.from')
                AND p.active=1 AND p.flow_install_id IS NULL AND p.credential_id IS NULL
                AND p.binding_name=c.secret_name AND p.incarnation=c.incarnation
                AND NOT EXISTS (SELECT 1 FROM secret_prepared_cancellations WHERE record_id=p.record_id)",
            params![request, reserved, CURRENT_FLEET_SETTING],
            |r| Ok(Self {
                id: r.get(0)?, record: r.get(1)?, payload: r.get(2)?,
                destination: decode_destination(r, 3)?, fleet: r.get(4)?, computer: r.get(5)?,
                agent: r.get(6)?, name: r.get(7)?, deadline: r.get(8)?,
            }),
        ).optional()
    }

    /// Validate the complete unsigned content. Authentication is the guard's job, so this
    /// also works before the vault knows which approval keys are available.
    fn matches(&self, reserved: &str, record: &[u8], payload: &[u8]) -> Option<MatchedHour> {
        let Record::Grant(base) = Record::decode(&self.record).ok()? else {
            return None;
        };
        let Record::Grant(delivered) = Record::decode(record).ok()? else {
            return None;
        };
        let Computers::Listed(computers) = &base.computers else {
            return None;
        };
        let base_issued = i64::try_from(base.issued_at_ms).ok()?;
        let issued = i64::try_from(delivered.issued_at_ms).ok()?;
        if base.id != self.id
            || base.id == reserved
            || delivered.id != reserved
            || base.fleet_id != self.fleet
            || base.issuer != "claustrum"
            || computers.as_slice() != [self.computer.as_str()]
            || issued < base_issued
            || issued >= self.deadline
        {
            return None;
        }
        let source = GrantPayload::decode(
            &self.payload,
            RecordFacts {
                id: &base.id,
                computers,
                payload_digest: &base.payload_digest,
                issued_at_ms: base_issued,
            },
        )
        .ok()?;
        let [row] = source.rows() else {
            return None;
        };
        let destination = row.subject().destination.as_ref()?;
        let [action] = row.actions() else {
            return None;
        };
        if source.issuer() != base.issuer
            || source.decision() != Decision::Use
            || source.expires_at_ms().is_some()
            || !source.replaces().is_empty()
            || !matches!(row.holder(), Holder::Agent { agent_id, workers: Some(false) } if agent_id == &self.agent)
            || row.subject().kind != SubjectKind::Secret
            || row.subject().id != self.name
            || destination.kind != self.destination.kind
            || destination.kind == SecretKind::LocalProgram
            || destination.r#use != self.destination.r#use
            || destination.machine_id != self.destination.machine_id
            || row.resource().is_some()
            || row.methods().is_some()
            || !row.groups().is_empty()
            || !(action == &SECRET_ACTIONS.only_use
                || (destination.kind == SecretKind::SiteLogin && action == &SECRET_ACTIONS.sign_in))
        {
            return None;
        }
        let (expected, expected_payload) = hour_grant(&base, &source, reserved, issued).ok()?;
        let hour = MatchedHour {
            start: expected.issued_at_ms,
            end: expected_payload.expires_at_ms()?,
            deliver_until_ms: i64::try_from(expected.deliver_until_ms).ok()?,
            payload_digest: expected.payload_digest.clone(),
        };
        (Record::Grant(expected).canonical_bytes().ok()? == record
            && expected_payload.canonical_bytes() == payload)
            .then_some(hour)
    }
}

/// A delivery can wait for an outstanding card, but it does not prepare a record or pick
/// a choice. Deadline observation must run first: if there are too many overdue cards,
/// the oldest one closes and may be the card this delivery concerns.
pub(super) fn outstanding_delivery(
    tx: &Transaction<'_>,
    reserved: &str,
    record: &[u8],
    payload: &[u8],
    now: i64,
) -> rusqlite::Result<bool> {
    let request: Option<String> = tx
        .query_row(
            "SELECT request_id FROM secret_agent_cards c WHERE active=1 AND attempts>0
           AND settled_card_id IS NULL AND COALESCE(answer_until_ms, expires_at_ms)>?2
           AND json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id')=?1",
            params![reserved, now],
            |r| r.get(0),
        )
        .optional()?;
    let Some(request) = request else {
        return Ok(false);
    };
    Ok(HourSource::load(tx, &request, reserved)?
        .and_then(|source| source.matches(reserved, record, payload))
        .is_some_and(|hour| now < hour.end))
}

/// A pending hour has two boundaries that can change its answer without a store write.
/// Start with the sent cards, so unrelated held records never load a container here.
pub(super) fn held_deadlines(
    tx: &Transaction<'_>,
    now: i64,
    mut deadline: impl FnMut(u64),
) -> rusqlite::Result<()> {
    let mut stmt = tx.prepare(
        "SELECT c.request_id, h.record_id, p.record, a.expires_at_ms,
                CASE WHEN c.settled_card_id IS NULL THEN (
                     SELECT k.container FROM fleet_record_containers k
                      WHERE k.record_id=h.record_id AND k.record_digest=h.record_digest
                      LIMIT 1) END
           FROM secret_agent_cards c CROSS JOIN fleet_held_records h
             ON h.record_id=json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id')
            AND h.phase='held'
           LEFT JOIN secret_prepared_records p ON p.request_id=c.request_id
            AND p.record_id=h.record_id AND p.record_digest=h.record_digest
           LEFT JOIN secret_pending_answers a ON a.card_id=c.settled_card_id AND a.request_id=c.request_id
            AND a.answered_choice_id='grant:' || h.record_id AND a.container_hash IS NOT NULL
          WHERE c.active=1 AND c.attempts>0 AND (
                (c.settled_card_id IS NULL AND COALESCE(c.answer_until_ms, c.expires_at_ms)>?1)
                OR (c.settled_card_id IS NOT NULL AND p.record IS NOT NULL AND a.expires_at_ms>?1))",
    )?;
    let mut rows = stmt.query([now])?;
    while let Some(row) = rows.next()? {
        if let (Some(record), Some(end)) = (
            row.get::<_, Option<Vec<u8>>>(2)?,
            row.get::<_, Option<i64>>(3)?,
        ) {
            // Settlement already checked the canonical record and saved its signed end.
            let Record::Grant(grant) =
                Record::decode(&record).map_err(|_| rusqlite::Error::InvalidQuery)?
            else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            deadline(grant.issued_at_ms);
            deadline(u64::try_from(end).map_err(|_| rusqlite::Error::InvalidQuery)?);
        } else if let Some(container) = row.get::<_, Option<Vec<u8>>>(4)? {
            let request: String = row.get(0)?;
            let reserved: String = row.get(1)?;
            let Ok(wire) = serde_json::from_slice::<HourContainer<'_>>(&container) else {
                continue;
            };
            let Ok(payload) = BASE64_URL_SAFE_NO_PAD.decode(wire.payload) else {
                continue;
            };
            if let Some(hour) = HourSource::load(tx, &request, &reserved)?
                .and_then(|source| {
                    source.matches(&reserved, wire.record.get().as_bytes(), &payload)
                })
                .filter(|hour| now < hour.end)
            {
                deadline(hour.start);
                deadline(u64::try_from(hour.end).map_err(|_| rusqlite::Error::InvalidQuery)?);
            }
        }
    }
    Ok(())
}

/// Does the guard already hold an answer to this active card with `grant.hour`? This lookup does
/// not authenticate a signature: even an answer still waiting for keys must prevent a resend.
pub(in crate::store) fn guard_has_answer(tx: &Connection, request: &str) -> rusqlite::Result<bool> {
    let reserved: Option<String> = tx
        .query_row(
            "SELECT json_extract(CAST(request_body AS TEXT), '$.grant.hour.grant_id')
           FROM secret_agent_cards WHERE request_id=?1 AND active=1 AND attempts>0",
            [request],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let Some(reserved) = reserved else {
        return Ok(false);
    };
    let matched: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM fleet_accepted_grants WHERE grant_id IN (
                     SELECT record_id FROM secret_prepared_records WHERE request_id=?1
                     UNION ALL SELECT ?2))
             OR EXISTS (SELECT 1 FROM secret_prepared_records p JOIN fleet_held_records h
                         ON h.record_id=p.record_id AND h.record_digest=p.record_digest
                         WHERE p.request_id=?1 AND p.record_id!=?2 AND h.phase='held')",
        params![request, reserved],
        |r| r.get(0),
    )?;
    if matched {
        return Ok(true);
    }
    let Some(source) = HourSource::load(tx, request, &reserved)? else {
        return Ok(false);
    };
    let mut held = tx.prepare(
        "SELECT c.container FROM fleet_held_records h JOIN fleet_record_containers c
            USING(record_id, record_digest) WHERE h.record_id=?1 AND h.phase='held'",
    )?;
    for container in held.query_map([&reserved], |r| r.get::<_, Vec<u8>>(0))? {
        let container = container?;
        if let Ok(wire) = serde_json::from_slice::<HourContainer<'_>>(&container) {
            if let Ok(payload) = BASE64_URL_SAFE_NO_PAD.decode(wire.payload) {
                if source
                    .matches(&reserved, wire.record.get().as_bytes(), &payload)
                    .is_some()
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(super) enum EndFiling {
    Unsupported,
    FailedRetry,
}

pub(super) fn end_filing(
    tx: &Transaction<'_>,
    request: &str,
    now: i64,
    attempts: u64,
    reason: EndFiling,
) -> rusqlite::Result<()> {
    if attempts != 0 && guard_has_answer(tx, request)? {
        return Ok(());
    }
    tx.execute(
        concat!(
            "UPDATE secret_agent_cards AS c SET active=0, recovery_attempted=(attempts>0)
              WHERE c.request_id=?1 AND c.attempts=?3 AND c.active=1 AND c.expires_at_ms>?2
                AND c.settled_card_id IS NULL AND c.answer_until_ms IS NULL AND ",
            has_hour!("c"),
            " AND (NOT ?4 OR (c.card_id IS NULL AND (c.attempts=0 OR c.recovery_attempted=1)))
                AND EXISTS (SELECT 1 FROM secret_prepared_records p
                    JOIN secret_agent_card_generations g ON g.computer_id=c.computer_id
                     AND g.agent_id=c.head_agent_id AND g.secret_name=c.secret_name
                     AND g.incarnation=c.incarnation AND g.generation=p.generation
                   WHERE p.request_id=c.request_id AND p.active=1
                     AND p.record_id=json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.from'))"
        ),
        params![request, now, super::sql_i64(attempts)?, matches!(reason, EndFiling::Unsupported)],
    )?;
    Ok(())
}

/// Copy the saved secret binding from the card's Fonso-only permanent option to the exact hour
/// bytes, without granting use.
/// The answer hash and deactivation of all other choices are written in this transaction.
pub(super) fn materialize_answer(
    tx: &Transaction<'_>,
    request: &str,
    reserved: &str,
    record: &[u8],
    payload: &[u8],
    now: i64,
) -> rusqlite::Result<Option<i64>> {
    let Some(source) = HourSource::load(tx, request, reserved)? else {
        return Ok(None);
    };
    let Some(hour) = source
        .matches(reserved, record, payload)
        .filter(|hour| now < hour.end)
    else {
        return Ok(None);
    };
    let saved = tx.execute(
        "INSERT INTO secret_prepared_records
             (record_id, record_digest, payload_digest, record, payload, deliver_until_ms,
              request_id, generation, incarnation, binding_name, destination, covered)
         SELECT ?1, ?2, ?3, ?4, ?5, ?6, request_id, generation, incarnation, binding_name, destination, covered
           FROM secret_prepared_records WHERE record_id=?7 AND active=1",
        params![reserved, fingerprint(record), hour.payload_digest, record, payload, hour.deliver_until_ms, source.id],
    )?;
    if saved != 1 {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(Some(hour.end))
}

/// Keep sent head questions available for late observation, not for new answers. A feed row
/// or record delivery visits just its own card, so one settlement can free a place before the
/// next record is processed. A sweep or prepare visits all cards.
pub(super) fn observe_deadline(
    tx: &Transaction<'_>,
    now: i64,
    request: Option<&str>,
) -> rusqlite::Result<()> {
    let marked = tx.execute(
        concat!(
            "UPDATE secret_agent_cards AS c SET answer_until_ms = (
                 SELECT MAX(p.deliver_until_ms) + 1 FROM secret_prepared_records p
                  WHERE p.request_id=c.request_id AND p.active=1)
              WHERE c.active=1 AND c.attempts>0 AND c.settled_card_id IS NULL
                AND c.answer_until_ms IS NULL AND c.expires_at_ms<=?1
                AND (?2 IS NULL OR c.request_id=?2) AND ",
            has_hour!("c"),
            " AND EXISTS (SELECT 1 FROM secret_prepared_records p
                           WHERE p.request_id=c.request_id AND p.active=1)"
        ),
        params![now, request],
    )?;
    if marked > 0 {
        tx.execute(
            "UPDATE secret_agent_cards SET active=0 WHERE request_id IN (
                 SELECT request_id FROM secret_agent_cards WHERE active=1
                   AND settled_card_id IS NULL AND answer_until_ms IS NOT NULL
                  ORDER BY expires_at_ms DESC, request_id DESC LIMIT -1 OFFSET ?1)",
            [ANSWER_ONLY_CARD_LIMIT],
        )?;
    }
    // The limit may have closed this very card. Keep its mark even on the closed row so a
    // clock set back cannot make it a candidate for another filing attempt.
    tx.execute(
        "UPDATE secret_agent_cards AS c SET active=0 WHERE c.active=1
           AND c.settled_card_id IS NULL AND c.answer_until_ms IS NOT NULL
           AND (?2 IS NULL OR c.request_id=?2)
           AND (c.answer_until_ms<=?1 OR NOT EXISTS (
                SELECT 1 FROM secret_prepared_records p JOIN secret_agent_card_generations g
                  ON g.computer_id=c.computer_id AND g.agent_id=c.head_agent_id
                 AND g.secret_name=c.secret_name AND g.incarnation=c.incarnation
                 AND g.generation=p.generation
                 WHERE p.request_id=c.request_id AND p.active=1
                   AND p.record_id=json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.from')))",
        params![now, request],
    )?;
    Ok(())
}

pub(super) enum HourChoice<'a> {
    Prepared,
    AtAnswer { reserved: Option<&'a str> },
}

impl<'a> HourChoice<'a> {
    pub(super) fn from_saved_body(body: &'a Value) -> Option<Self> {
        match body["grant"].get("hour") {
            None => Some(Self::Prepared),
            Some(hour) => Some(Self::AtAnswer {
                reserved: Some(hour.get("grant_id")?.as_str()?),
            }),
        }
    }
}

/// What the card of a head asks for. All its lasting choices sign the same action.
pub(super) struct HeadAsks<'a> {
    pub fleet: &'a str,
    pub agent_id: &'a str,
    pub name: &'a str,
    pub scope: &'a SecretScope,
    pub workers: bool,
    pub sign_in: bool,
}

pub(super) struct HeadChoices {
    pub alternatives: Vec<BuiltSecretPermission>,
    hour: Option<Value>,
}

impl HeadChoices {
    pub(super) fn write_to(&self, grant: &mut Value, statement_b64url: &str) {
        grant["local_statement_b64url"] = json!(statement_b64url);
        grant["alternatives"] = self
            .alternatives
            .iter()
            .map(|alternative| {
                json!({
                    "record_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.record_bytes),
                    "payload_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.payload_bytes),
                })
            })
            .collect();
        if let Some(hour) = &self.hour {
            grant["hour"] = hour.clone();
        }
    }
}

impl HeadAsks<'_> {
    pub(super) fn choices(
        &self,
        guard: &FleetRecordGuard,
        now: i64,
        hour: HourChoice<'_>,
    ) -> Result<HeadChoices, SecretError> {
        let input = |duration| SecretPermissionInput::Agent {
            name: self.name,
            agent_id: self.agent_id,
            duration,
            destination: self.scope,
            sign_in: self.sign_in,
        };
        let mut alternatives = Vec::new();
        let prepared = matches!(hour, HourChoice::Prepared);
        if prepared {
            alternatives.push(guard.build_secret_permission(
                self.fleet,
                now,
                vec![],
                input(AgentPermissionDuration::Hour),
            )?);
        }
        for workers in std::iter::once(false).chain(self.workers.then_some(true)) {
            let input = input(AgentPermissionDuration::Permanent { workers });
            alternatives.push(if prepared {
                guard.build_secret_permission(self.fleet, now, vec![], input)?
            } else {
                guard.build_head_card_permanent_permission(self.fleet, now, input)?
            });
        }
        let hour = match hour {
            HourChoice::Prepared => None,
            HourChoice::AtAnswer { reserved } => {
                let id = match reserved {
                    Some(id) => id.to_owned(),
                    None => new_record_id().map_err(|_| SecretError::StoreError)?,
                };
                if alternatives.iter().any(|choice| choice.record_id == id) {
                    return Err(SecretError::StoreError);
                }
                Some(json!({"grant_id": id, "from": alternatives[0].record_id}))
            }
        };
        Ok(HeadChoices { alternatives, hour })
    }
}
