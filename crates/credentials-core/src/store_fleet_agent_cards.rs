//! Durable filing for fleet agent approval cards. A broker settlement alone grants nothing.

use super::super::{
    fleet_records::{computer_was_removed, secrets::SecretPin, FleetRecordTransaction},
    fleet_store::CURRENT_FLEET_SETTING,
    get_sql_uint,
    lost_cards::CardTable,
    rusqlite_err, sha256_hex_of_bytes, sql_i64, EncryptedStore,
};
use super::{phone, use_secret::Record};
use crate::{
    agent_secret::{
        fleet_approval_statement, fleet_local_approval_statement, request_id, AskingScope,
        LocalUse, SecretError, SecretScope, SecretUse, SecretUseRefusal, UseRefusalReason,
        UseTarget, SECRET_PENDING_LIFETIME_LIMIT_MS, USE_SECRET_PENDING_LIFETIME_LIMIT_MS,
    },
    fleet_record_guard::{
        AgentPermissionDuration, BuiltSecretPermission, FleetRecordGuard, SecretPermissionInput,
        VerifiedAgentStamp,
    },
};
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

#[path = "store_fleet_agent_answers.rs"]
mod answers;
pub(in crate::store) use answers::CardItem;
#[path = "store_fleet_agent_card_asks.rs"]
mod asks;
pub(in crate::store) use asks::{CardAsks, CountedCard};
#[path = "store_secret_card_cleanup.rs"]
mod cleanup;
pub(in crate::store) use cleanup::NEVER_CLEANED;
#[path = "store_fleet_agent_card_sign_in.rs"]
mod sign_in;
#[path = "store_fleet_agent_card_waits.rs"]
mod waits;

#[cfg(test)]
#[path = "store_fleet_ssh_card_tests.rs"]
mod ssh_card_tests;

/// The card that a call without a permission waits for. A repeat of the call gets the same
/// card while it is open, so another `request_id` means that the earlier one is over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCard {
    pub request_id: String,
    /// When the card stops being open: its deadline or, while the person's answer is being
    /// checked, the end of the time in which that answer can still give the permission.
    pub expires_at_ms: i64,
}

impl OpenCard {
    /// The `approval_required` reply of a fleet vault. It names the card's request and end,
    /// or neither when no card was saved, and never carries the statement: the vault files
    /// the card itself.
    pub fn approval_required(card: Option<&Self>) -> Value {
        match card {
            Some(card) => json!({"status":"approval_required", "request_id":card.request_id,
                "expires_at_ms":card.expires_at_ms}),
            None => json!({"status":"approval_required"}),
        }
    }
}

/// What a card asks to use: an agent secret at its destination, or an enrolled SSH key.
pub(super) enum CardSubject<'a> {
    Secret(&'a Record),
    SshKey {
        incarnation: &'a str,
        fingerprint: &'a str,
    },
}

impl CardSubject<'_> {
    fn incarnation(&self) -> &str {
        match self {
            Self::Secret(secret) => &secret.incarnation,
            Self::SshKey { incarnation, .. } => incarnation,
        }
    }

    fn statement(
        &self,
        id: &str,
        member: &str,
        call: &SecretUse,
        expiry: i64,
    ) -> Result<Value, SecretError> {
        match (self, &call.target) {
            (Self::Secret(secret), _) => fleet_approval_statement(
                id,
                member,
                &secret.incarnation,
                call,
                &secret.scope,
                expiry,
            ),
            (
                Self::SshKey {
                    incarnation,
                    fingerprint,
                },
                UseTarget::LocalProgram(local),
            ) => fleet_local_approval_statement(
                id,
                member,
                incarnation,
                call,
                local,
                Some(fingerprint),
                expiry,
            ),
            (Self::SshKey { .. }, _) => Err(SecretError::InvalidParams),
        }
    }

    /// The local-program use as a grant for this subject stores it.
    fn stored_local_use(&self, name: &str, local: &LocalUse) -> String {
        match self {
            Self::Secret(_) => local.members().to_string(),
            Self::SshKey { fingerprint, .. } => ssh_local_use(local, name, fingerprint),
        }
    }

    /// The destination a local answer's grant is bound to: the secret's use fields, or the
    /// key's id, incarnation and fingerprint, which signing recomputes from the enrolled key.
    fn filing_destination(&self, name: &str) -> String {
        match self {
            Self::Secret(secret) => secret.scope.use_fields().to_string(),
            Self::SshKey {
                incarnation,
                fingerprint,
            } => ssh_destination(name, incarnation, fingerprint),
        }
    }
}

/// The settlement destination of a fleet SSH grant.
pub(super) fn ssh_destination(name: &str, incarnation: &str, fingerprint: &str) -> String {
    json!({"credential_id":name,"incarnation":incarnation,"fingerprint":fingerprint}).to_string()
}

/// The reviewed use a fleet SSH grant stores: the request members plus the key, in the
/// shape a legacy SSH grant stores them.
pub(super) fn ssh_local_use(local: &LocalUse, name: &str, fingerprint: &str) -> String {
    let mut members = local.members();
    members["key"] = json!({"credential_id":name,"fingerprint":fingerprint});
    members.to_string()
}

/// What the card of a head asks for. All its lasting choices sign the same action.
struct HeadAsks<'a> {
    fleet: &'a str,
    agent_id: &'a str,
    name: &'a str,
    scope: &'a SecretScope,
    /// Whether the card also offers a permission that covers the head's workers.
    workers: bool,
    sign_in: bool,
    /// Whether the card stays open for a day.
    waits_a_day: bool,
}

impl HeadAsks<'_> {
    /// The unsigned record of each lasting choice, in the order of the card.
    fn alternatives(
        &self,
        guard: &FleetRecordGuard,
        now: i64,
    ) -> Result<Vec<BuiltSecretPermission>, SecretError> {
        [
            AgentPermissionDuration::Hour,
            AgentPermissionDuration::Permanent { workers: false },
        ]
        .into_iter()
        .chain(
            self.workers
                .then_some(AgentPermissionDuration::Permanent { workers: true }),
        )
        .map(|duration| {
            let input = SecretPermissionInput::Agent {
                name: self.name,
                agent_id: self.agent_id,
                duration,
                destination: self.scope,
                sign_in: self.sign_in,
            };
            if self.waits_a_day {
                guard.build_secret_permission_for_a_day(self.fleet, now, input)
            } else {
                guard.build_secret_permission(self.fleet, now, vec![], input)
            }
        })
        .collect()
    }
}

fn encoded_alternatives(alternatives: &[BuiltSecretPermission]) -> Value {
    alternatives
        .iter()
        .map(|alternative| {
            json!({
                "record_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.record_bytes),
                "payload_b64url": BASE64_URL_SAFE_NO_PAD.encode(&alternative.payload_bytes),
            })
        })
        .collect()
}

/// Store the statement and all unsigned alternatives in the transaction that found no live grant.
/// The forwarded approval path cannot settle fleet requests. Only a head's card, which never
/// asks for a local program, reads `stamp`.
///
/// Returns the card the call waits for, new or already open, or `None` when none was saved:
/// the group of computers has no name yet, or the caller's stamp is older than one already
/// seen. A pending card for the same request is reused until it expires, also while its
/// answer is being checked. At the pending limits, the oldest request that no call waits for
/// any more ends, and its card is taken back. If there is none, and for a minute after the
/// person declined (with the reason `declined`, whatever else is open), no card is filed and
/// the answer is `pending_limit`, so an `approval_required` that names a card never stands for one nobody
/// can see. A computer that was removed from the person's account files no card either.
///
/// Keep a pending card's filed bytes intact: direct approval can refuse an old issuer with
/// `wrong_computer`, while feed settlement still checks the answer against the original
/// statement digest.
#[allow(clippy::too_many_arguments)]
pub(super) fn prepare(
    tx: &Transaction<'_>,
    records: &FleetRecordTransaction<'_, '_>,
    guard: &FleetRecordGuard,
    stamp: Option<VerifiedAgentStamp<'_>>,
    asking: &AskingScope,
    call: &SecretUse,
    subject: CardSubject<'_>,
    now: i64,
) -> rusqlite::Result<Result<Option<OpenCard>, SecretUseRefusal>> {
    // Admission may have read forwarded mode just before the vault switched to fleet.
    let Some(agent) = call.agent_id.as_deref() else {
        return Ok(Err(SecretError::NotFound.into()));
    };
    if records.computer_was_removed()? {
        return Ok(Err(SecretUseRefusal::not_found(
            UseRefusalReason::ComputerRemoved,
        )));
    }
    let fleet = records.current_fleet()?;
    if fleet.is_empty() {
        return Ok(Ok(None));
    }
    let incarnation = subject.incarnation();
    let local_program = matches!(call.target, UseTarget::LocalProgram(_));
    let head = if local_program {
        None
    } else {
        stamp.and_then(|stamp| stamp.preparation_agent_id())
    };
    let machine = guard.machine_id();
    let epoch = sql_i64(asking.epoch)?;
    let latest: Option<i64> = tx.query_row(
        "SELECT MAX(epoch) FROM (
            SELECT asking_epoch AS epoch FROM secret_agent_cards
             WHERE asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3
            UNION ALL
            SELECT highest_epoch FROM secret_head_stamps WHERE owner=?1 AND scope_ref=?2 AND ?3='head'
         )",
        params![asking.owner, asking.scope_ref, asking.kind],
        |r| r.get(0),
    )?;
    if latest.is_some_and(|latest| epoch < latest) {
        return Ok(Ok(None));
    }
    answers::close_ended_answers(tx, now)?;
    // A head card whose local answer still awaits its signature check stays current.
    tx.execute(
        "UPDATE secret_agent_cards SET active=0 WHERE active=1 AND (
           (asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3 AND asking_epoch<?4)
           OR COALESCE(answer_until_ms,expires_at_ms)<=?5 OR fleet_id!=?6
           OR (head_agent_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM secret_prepared_records p
                 WHERE p.request_id=secret_agent_cards.request_id AND p.active=1)
               AND NOT EXISTS (
                SELECT 1 FROM secret_pending_answers a
                 WHERE a.request_id=secret_agent_cards.request_id AND a.envelope IS NOT NULL)))",
        params![
            asking.owner,
            asking.scope_ref,
            asking.kind,
            epoch,
            now,
            fleet
        ],
    )?;
    if let UseTarget::LocalProgram(local) = &call.target {
        let reviewed = subject.stored_local_use(&call.name, local);
        let open = answers::open_local_card(tx, machine, asking, call, incarnation, &reviewed)?;
        if open.is_some() {
            return Ok(Ok(open));
        }
    } else {
        // The open card of a join already asks to keep a permission that covers this caller.
        if let Some(stamp) = stamp {
            for (open, row) in records.asked_secret_rows(&call.name, incarnation, now)? {
                if stamp.matches(records, &row)? {
                    return Ok(Ok(Some(open)));
                }
            }
        }
        let prior: Option<(OpenCard, bool)> = tx.query_row(
            "SELECT request_id, COALESCE(answer_until_ms,expires_at_ms), asking_owner=?5 AND asking_ref=?6 AND asking_kind=?7
                                AND asking_epoch=?8 AND coverage=?9
               FROM secret_agent_cards WHERE active=1 AND computer_id=?1 AND secret_name=?2
                AND incarnation=?3 AND head_agent_id IS ?4
                AND (?4 IS NOT NULL OR (asking_owner=?5 AND asking_ref=?6 AND asking_kind=?7 AND local_program=0))",
            params![machine, call.name, incarnation, head, asking.owner, asking.scope_ref,
                asking.kind, epoch, call.coverage],
            |r| Ok((OpenCard { request_id: r.get(0)?, expires_at_ms: r.get(1)? }, r.get(2)?)),
        ).optional()?;
        match prior {
            Some((open, true)) => return Ok(Ok(Some(open))),
            Some((other, false)) => close(tx, &other.request_id)?,
            None => {}
        }
    }
    if answers::declined_just_now(tx, machine, agent, &call.name, incarnation, now)? {
        return Ok(Err(SecretUseRefusal::declined()));
    }
    let open = tx
        .prepare(
            "SELECT request_id, asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3,
                    settled_card_id IS NOT NULL
               FROM secret_agent_cards WHERE active=1 ORDER BY request_id",
        )?
        .query_map(
            params![asking.owner, asking.scope_ref, asking.kind],
            |r| {
                Ok(CountedCard {
                    request_id: r.get(0)?,
                    same_scope: r.get(1)?,
                    answered: r.get(2)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let gives_way = match records.vault().agent_card_asks.room(&open) {
        Ok(gives_way) => gives_way,
        Err(error) => return Ok(Err(error.into())),
    };

    let member = match phone::self_member(tx) {
        Ok(member) => member,
        Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
        Err(error) => return Ok(Err(error.into())),
    };
    let id = request_id(now).map_err(|_| rusqlite_err("request id generation failed"))?;
    // The card of a head gets the longer end when it is sent, if Approvals can show it then.
    let lifetime = if local_program || head.is_some() {
        SECRET_PENDING_LIFETIME_LIMIT_MS
    } else {
        USE_SECRET_PENDING_LIFETIME_LIMIT_MS
    };
    let Some(mut expiry) = now.checked_add(lifetime) else {
        return Ok(Err(SecretError::InvalidParams.into()));
    };
    let mut alternatives = Vec::new();
    if let Some(head) = head {
        let CardSubject::Secret(secret) = &subject else {
            return Ok(Err(SecretError::InvalidParams.into()));
        };
        let asks = HeadAsks {
            fleet: &fleet,
            agent_id: head,
            name: &call.name,
            scope: &secret.scope,
            workers: call.coverage == "agent_and_workers",
            sign_in: false,
            waits_a_day: false,
        };
        alternatives = match asks.alternatives(guard, now) {
            Ok(alternatives) => alternatives,
            Err(error) => return Ok(Err(error.into())),
        };
        for built in &alternatives {
            expiry = expiry.min(built.deliver_until_ms);
        }
    }
    let statement = match subject.statement(&id, &member, call, expiry) {
        Ok(statement) => statement,
        Err(error) => return Ok(Err(error.into())),
    };
    if let Some(oldest) = gives_way {
        close(tx, &oldest)?;
    }
    let bytes = encode(&statement)?;
    let statement_b64url = BASE64_URL_SAFE_NO_PAD.encode(&bytes);
    let body = if let Some(head) = head {
        let generation: u64 = tx.query_row(
            "INSERT INTO secret_agent_card_generations (computer_id,agent_id,secret_name,incarnation,generation)
                VALUES (?1,?2,?3,?4,1) ON CONFLICT DO UPDATE SET generation=generation+1 RETURNING generation",
            params![machine, head, call.name, incarnation],
            |r| get_sql_uint(r, 0),
        )?;
        let dedup_key = sha256_hex_of_bytes(&encode(&json!([
            machine,
            head,
            call.name,
            incarnation,
            generation
        ]))?);
        let pin = SecretPin::Secret(incarnation.to_owned());
        for alternative in &alternatives {
            records.save_secret_preparation(
                alternative,
                &pin,
                &call.name,
                None,
                None,
                Some((&id, generation)),
            )?;
        }
        json!({"kind":"grant", "dedup_key":dedup_key, "grant":{
            "alternatives": encoded_alternatives(&alternatives),
            "local_choices":["once","session"], "local_statement_b64url":statement_b64url,
        }})
    } else {
        json!({"kind":"secret_use", "dedup_key":id, "secret_use":{"items":[{
            "request_id":id, "statement_b64url":statement_b64url,
        }]}})
    };
    tx.execute(
        "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode,filing_destination)
             VALUES (?1,?2,?3,?4,'fleet',?5)",
        params![id, bytes, sha256_hex_of_bytes(&bytes), expiry, subject.filing_destination(&call.name)],
    )?;
    tx.execute(
        "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,head_agent_id,secret_name,incarnation,
             asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program)
           VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
        params![id, fleet, machine, head, call.name, incarnation, asking.owner, asking.kind,
            asking.scope_ref, epoch, call.coverage, encode(&body)?, expiry, local_program],
    )?;
    Ok(Ok(Some(OpenCard {
        request_id: id,
        expires_at_ms: expiry,
    })))
}

fn encode(value: &Value) -> rusqlite::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| rusqlite_err("fleet card encoding failed"))
}

/// Replace the statement, the body and the end of a card that nobody has seen yet, and return
/// the body to send.
fn rewrite(
    tx: &Transaction<'_>,
    id: &str,
    statement: &Value,
    body: &Value,
    expires_at_ms: i64,
) -> rusqlite::Result<Vec<u8>> {
    let statement = encode(statement)?;
    let body = encode(body)?;
    tx.execute(
        "UPDATE secret_filed_requests SET statement_bytes=?2, statement_sha256=?3, request_expires_at_ms=?4
          WHERE request_id=?1",
        params![id, statement, sha256_hex_of_bytes(&statement), expires_at_ms],
    )?;
    tx.execute(
        "UPDATE secret_agent_cards SET request_body=?2, expires_at_ms=?3 WHERE request_id=?1",
        params![id, body, expires_at_ms],
    )?;
    Ok(body)
}

fn close(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE secret_agent_cards SET active=0 WHERE request_id=?1 AND active=1",
        [id],
    )?;
    Ok(())
}

/// Approvals has closed this card, so nothing is left to take back or to find again.
fn forget_closed_card(tx: &Transaction<'_>, id: &str, card_id: &str) -> rusqlite::Result<()> {
    tx.execute(
        "DELETE FROM secret_agent_card_withdrawals WHERE card_id=?1",
        [card_id],
    )?;
    tx.execute(
        "UPDATE secret_agent_cards SET card_id=NULL,recovery_attempted=1 WHERE request_id=?1 AND card_id=?2",
        params![id, card_id],
    )?;
    Ok(())
}

/// `attempts` stays, so the next attempt sends the same bytes and reads the feed around it.
/// `recovery_attempted=1` says that Approvals holds no card whose id is unknown here: if the
/// request ends before the next attempt, nothing is sent for it.
pub(in crate::store) const CARDS: CardTable = CardTable {
    table: "secret_agent_cards",
    request: "request_id",
    card_id: "card_id",
    // The card of a head is over once none of its lasting choices can be signed any more.
    open: "active=1 AND settled_card_id IS NULL AND expires_at_ms>?1
            AND (head_agent_id IS NULL OR EXISTS (SELECT 1 FROM secret_prepared_records p
                  WHERE p.request_id=secret_agent_cards.request_id AND p.active=1))",
    records: Some(
        "SELECT p.record_id FROM secret_prepared_records p
          WHERE p.request_id=secret_agent_cards.request_id",
    ),
    set_unsent: "recovery_attempted=1",
    end: |tx, id, card_id, _| {
        close(tx, id)?;
        forget_closed_card(tx, id, card_id)
    },
};

impl FleetRecordTransaction<'_, '_> {
    /// Whether the person has answered the head's open card for this secret and the answer
    /// is still on its way.
    pub(crate) fn agent_card_answered(
        &self,
        computer: &str,
        agent_id: &str,
        name: &str,
        incarnation: &str,
    ) -> rusqlite::Result<bool> {
        self.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_agent_cards WHERE active=1 AND computer_id=?1
                AND head_agent_id=?2 AND secret_name=?3 AND incarnation=?4 AND settled_card_id IS NOT NULL)",
            [computer, agent_id, name, incarnation],
            |r| r.get(0),
        )
    }

    /// The card of a join takes the place of the head's own unanswered card.
    pub(crate) fn close_agent_card(
        &self,
        computer: &str,
        agent_id: &str,
        name: &str,
        incarnation: &str,
    ) -> rusqlite::Result<()> {
        self.connection().execute(
            "UPDATE secret_agent_cards SET active=0 WHERE active=1 AND computer_id=?1
                AND head_agent_id=?2 AND secret_name=?3 AND incarnation=?4 AND settled_card_id IS NULL",
            [computer, agent_id, name, incarnation],
        )?;
        Ok(())
    }
}

pub struct AgentCardAttempt {
    pub body: Value,
    pub retry: bool,
}

fn store_error(_: impl std::error::Error) -> SecretError {
    SecretError::StoreError
}

impl EncryptedStore {
    /// Close cards past their deadline, note a finished feed read and, when it is due, delete
    /// one step of long closed cards.
    pub fn sweep_agent_card_filings(&self, now: i64, feed_read: bool) -> Result<(), SecretError> {
        let clean = self.closed_card_step_due(now);
        let finished = self
            .fenced_write(|tx| {
                tx.execute(
                    "UPDATE secret_agent_cards SET active=0 WHERE active=1 AND
                    (COALESCE(answer_until_ms,expires_at_ms)<=?1 OR
                     fleet_id IS NOT (SELECT value FROM settings WHERE name=?2))",
                    params![now, CURRENT_FLEET_SETTING],
                )?;
                answers::close_ended_answers(tx, now)?;
                if feed_read {
                    tx.execute(
                        "UPDATE secret_agent_cards SET retry_feed_owed=0 WHERE retry_feed_owed=1",
                        [],
                    )?;
                }
                Ok(clean && cleanup::step(tx, now)?)
            })
            .map_err(store_error)?;
        if finished {
            self.closed_card_step_done(now);
        }
        Ok(())
    }

    pub fn agent_card_filing_candidates(&self, now: i64) -> Result<Vec<String>, SecretError> {
        self.store.with_conn(|conn| {
            let mut rows = conn.prepare(
                "SELECT request_id FROM secret_agent_cards WHERE expires_at_ms>?1 AND card_id IS NULL
                    AND settled_card_id IS NULL AND (active=1 OR (attempts>0 AND recovery_attempted=0))
                 ORDER BY active, request_id",
            )?;
            let ids = rows.query_map([now], |r| r.get(0))?.collect();
            ids
        }).map_err(store_error)
    }

    /// Claim one attempt to send a card, and get the body to send. `sign_in` says that
    /// Approvals and every app of the person can show a card whose yes also covers pressing a
    /// website's sign-in button. `waits_a_day` says that Approvals can show a card with
    /// prepared permissions after one of them ran out. Both decide at the first attempt. Every
    /// later one repeats the same bytes, whatever they say then.
    pub fn claim_agent_card_filing(
        &self,
        id: &str,
        now: i64,
        feed_read: bool,
        sign_in: bool,
        waits_a_day: bool,
    ) -> Result<Option<AgentCardAttempt>, SecretError> {
        self.fenced_write(|tx| {
            // A card saved before this computer was removed from the account isn't shown any
            // more. One that Approvals may already have is still followed. An open card with
            // `recovery_attempted` is one that Approvals has lost. This attempt clears the
            // mark, because from now on Approvals may have the card again.
            let removed = computer_was_removed(tx)?;
            let claimed = tx.query_row(
                "UPDATE secret_agent_cards
                    SET attempts=attempts+1, recovery_attempted=(active=0)
                  WHERE request_id=?1 AND expires_at_ms>?2 AND card_id IS NULL AND settled_card_id IS NULL
                    AND (attempts=0 OR ?3) AND ((attempts>0 AND recovery_attempted=0) OR NOT ?5) AND (
                        (active=1 AND fleet_id=(SELECT value FROM settings WHERE name=?4))
                        OR (active=0 AND attempts>0 AND recovery_attempted=0))
                  RETURNING request_body, attempts>1",
                params![id, now, feed_read, CURRENT_FLEET_SETTING, removed],
                |r| Ok((r.get::<_,Vec<u8>>(0)?, r.get::<_,bool>(1)?)),
            ).optional()?;
            let Some((mut bytes, retry)) = claimed else { return Ok(None); };
            if !retry {
                super::approval::record_counting_keys(tx, id)?;
                if sign_in {
                    if let Some(changed) = sign_in::ask_to_sign_in(self, tx, id, now)? {
                        bytes = changed;
                    }
                }
                if waits_a_day {
                    if let Some(changed) = waits::wait_a_day(self, tx, id, now)? {
                        bytes = changed;
                    }
                }
            }
            let body = serde_json::from_slice(&bytes).map_err(|_| rusqlite_err("fleet card body corrupt"))?;
            Ok(Some(AgentCardAttempt { body, retry }))
        }).map_err(store_error)
    }

    /// Record the reply before doing more feed I/O. A retry must cross the feed again
    /// before withdrawing anything: another card may have settled while the RPC was in flight.
    pub fn record_agent_card_filing(
        &self,
        id: &str,
        card_id: Option<&str>,
        retry: bool,
        definitive_failure: bool,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            if let Some(card_id) = card_id {
                tx.execute(
                    "UPDATE secret_agent_cards SET card_id=?2, retry_feed_owed=?3 WHERE request_id=?1",
                    params![id, card_id, retry],
                )?;
                tx.execute(
                    "INSERT OR IGNORE INTO secret_agent_card_withdrawals (card_id,request_id)
                       SELECT ?2,request_id FROM secret_agent_cards
                        WHERE request_id=?1 AND settled_card_id IS NOT NULL AND settled_card_id!=?2",
                    params![id, card_id],
                )?;
            } else if definitive_failure {
                close(tx, id)?;
                tx.execute("UPDATE secret_agent_cards SET recovery_attempted=1 WHERE request_id=?1", [id])?;
            }
            Ok(())
        }).map_err(store_error)
    }

    pub fn agent_card_withdrawals(&self, now: i64) -> Result<Vec<String>, SecretError> {
        self.store.with_conn(|conn| {
            let mut rows = conn.prepare(
                "SELECT card_id FROM secret_agent_cards WHERE expires_at_ms>?1 AND active=0
                      AND card_id IS NOT NULL AND settled_card_id IS NULL AND retry_feed_owed=0
                 UNION
                 SELECT w.card_id FROM secret_agent_card_withdrawals w
                  JOIN secret_agent_cards c USING(request_id) WHERE c.expires_at_ms>?1 AND c.retry_feed_owed=0",
            )?;
            let ids = rows.query_map([now], |r| r.get(0))?.collect();
            ids
        }).map_err(store_error)
    }

    pub fn confirm_agent_card_withdrawal(&self, card_id: &str) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            tx.execute("DELETE FROM secret_agent_card_withdrawals WHERE card_id=?1", [card_id])?;
            tx.execute(
                "UPDATE secret_agent_cards SET card_id=NULL, recovery_attempted=1 WHERE active=0 AND card_id=?1",
                [card_id],
            )?;
            Ok(())
        }).map_err(store_error)
    }
}

pub(in crate::store) fn feed_needed(conn: &Connection, now: i64) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_agent_cards WHERE expires_at_ms>?1
                        AND (active=1 OR (attempts>0 AND (card_id IS NOT NULL OR recovery_attempted=0))))",
        [now],
        |r| r.get(0),
    )
}

/// Track whether Approvals has settled the card, without giving its answer authority.
/// The answer is matched against the chosen alternative or local choice in this
/// transaction; `FleetRecordGuard` must still accept the chosen record, or the local
/// choice's signature must still verify, before anything is granted.
pub(in crate::store) fn observe_feed_record(
    tx: &Transaction<'_>,
    record: &Value,
    now: i64,
) -> rusqlite::Result<()> {
    let Some(card_id) = record["elicitation_id"]
        .as_str()
        .filter(|id| !id.is_empty())
    else {
        return Ok(());
    };
    let statement = match record["kind"].as_str() {
        Some("grant") => record.pointer("/grant/local_statement_b64url"),
        Some("secret_use")
            if record["secret_use"]["items"]
                .as_array()
                .is_some_and(|items| items.len() == 1) =>
        {
            record.pointer("/secret_use/items/0/statement_b64url")
        }
        _ => None,
    };
    let statement = statement
        .and_then(Value::as_str)
        .and_then(|b64| BASE64_URL_SAFE_NO_PAD.decode(b64).ok());
    let own: Option<(String, Option<String>, Option<String>, i64)> = tx.query_row(
        "SELECT c.request_id,c.card_id,c.settled_card_id,c.expires_at_ms FROM secret_agent_cards c
            JOIN secret_filed_requests f USING(request_id)
           WHERE c.attempts>0 AND (c.card_id=?1 OR (f.statement_sha256=?2 AND f.statement_bytes=?3))",
        params![card_id, statement.as_deref().map(sha256_hex_of_bytes), statement],
        |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
    ).optional()?;
    let Some((id, filed, settled, expiry)) = own else {
        return Ok(());
    };
    match record["state"].as_str() {
        Some("answered") => {
            if settled.is_some() {
                // A second settlement cannot replace the first or cause another filing.
                return Ok(());
            }
            let until = answers::commit(tx, &id, card_id, record, now)?.unwrap_or(expiry);
            tx.execute(
                "UPDATE secret_agent_cards SET settled_card_id=?2,answer_until_ms=?3 WHERE request_id=?1",
                params![id, card_id, until],
            )?;
            if let Some(other) = filed.filter(|filed| filed != card_id) {
                tx.execute(
                    "INSERT OR IGNORE INTO secret_agent_card_withdrawals (card_id,request_id) VALUES (?1,?2)",
                    params![other,id],
                )?;
            }
        }
        Some("expired" | "withdrawn") => {
            if settled.is_none() {
                close(tx, &id)?;
            }
            forget_closed_card(tx, &id, card_id)?;
        }
        _ => {}
    }
    Ok(())
}
