//! Durable filing for fleet agent approval cards. A broker settlement alone grants nothing.

use super::super::{
    fleet_records::{
        computer_was_removed,
        secrets::{secret_permission_schema_present, SecretPin},
        FleetRecordTransaction, RecordKey,
    },
    fleet_store::CURRENT_FLEET_SETTING,
    get_sql_uint,
    lost_cards::CardTable,
    rusqlite_err, sha256_hex_of_bytes, sql_i64, EncryptedStore,
};
use super::{phone, use_secret::Record};
use crate::{
    agent_secret::{
        fleet_approval_statement, fleet_local_approval_statement, request_id, AskingScope,
        LocalUse, SecretError, SecretUse, SecretUseRefusal, UseRefusalReason, UseTarget,
        SECRET_PENDING_LIFETIME_LIMIT_MS, USE_SECRET_PENDING_LIFETIME_LIMIT_MS,
    },
    fleet_record_guard::{FleetRecordGuard, VerifiedAgentStamp},
};
use base64::{prelude::BASE64_URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

#[path = "store_fleet_agent_answers.rs"]
mod answers;
pub(in crate::store) use answers::declined_just_now;
pub(in crate::store) use answers::CardItem;
#[path = "store_fleet_agent_card_asks.rs"]
mod asks;
pub(in crate::store) use asks::{CardAsks, CountedCard};
#[path = "store_secret_card_cleanup.rs"]
mod cleanup;
pub(in crate::store) use cleanup::NEVER_CLEANED;
#[path = "store_fleet_agent_hour.rs"]
mod hour;
pub(in crate::store) use hour::{guard_has_answer, has_hour};
#[path = "store_fleet_agent_card_sign_in.rs"]
mod sign_in;
use hour::{HeadAsks, HourChoice};

#[cfg(test)]
#[path = "store_fleet_ssh_card_tests.rs"]
mod ssh_card_tests;

#[cfg(test)]
#[path = "store_fleet_agent_hour_recordings_tests.rs"]
mod hour_recordings_tests;

/// The card that a call without a permission waits for. A repeat of the call gets the same
/// card while it is open, so another `request_id` means that the earlier one is over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenCard {
    pub request_id: String,
    /// The question deadline. Older card formats may instead report how long the person's
    /// answer can still give permission while that answer is being checked.
    pub expires_at_ms: i64,
}

struct PriorWebsiteCard {
    open: OpenCard,
    same_asker: bool,
    past_question: bool,
    covered: Option<String>,
    destination: Option<String>,
}

/// The format to use only if a fleet head needs a new card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FleetCardMode {
    Old,
    GrantHour,
    /// Ask for readiness before saving a new head card.
    Unknown,
}

/// A caller that can wait asynchronously may defer a new local question briefly.
pub struct FleetCardPolicy {
    pub(super) mode: FleetCardMode,
    pub(super) wait_for_shared_fleet: bool,
}

impl From<FleetCardMode> for FleetCardPolicy {
    fn from(mode: FleetCardMode) -> Self {
        Self {
            mode,
            wait_for_shared_fleet: false,
        }
    }
}

impl FleetCardMode {
    pub fn wait_for_shared_fleet(self) -> FleetCardPolicy {
        FleetCardPolicy {
            mode: self,
            wait_for_shared_fleet: true,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CardPreparation {
    Done(Option<OpenCard>),
    NeedsCardMode,
    SharedPaused,
}

pub(super) enum WebsiteCardMatch<'a> {
    Reuse { head: Option<&'a str> },
    Close,
}

/// A question for the same website-key use, including a local question that outlasted the
/// pause that led to it. Only an eligible caller can reuse its own head's question.
#[allow(clippy::too_many_arguments)]
pub(super) fn matching_website_card(
    tx: &Transaction<'_>,
    (fleet, machine): (&str, &str),
    asking: &AskingScope,
    call: &SecretUse,
    record: &Record,
    kind: WebsiteCardMatch<'_>,
    now: i64,
) -> rusqlite::Result<Option<OpenCard>> {
    let epoch = sql_i64(asking.epoch)?;
    if latest_asking_epoch(tx, asking)?.is_some_and(|latest| epoch < latest) {
        return Ok(None);
    }
    let (head, close) = match kind {
        WebsiteCardMatch::Reuse { head } => (head, false),
        WebsiteCardMatch::Close => (None, true),
    };
    let mut query = tx.prepare(concat!(
        "SELECT c.request_id, CASE WHEN ",
        has_hour!("c"),
        " THEN c.expires_at_ms
                       ELSE COALESCE(c.answer_until_ms,c.expires_at_ms) END,
                 f.filing_destination, c.covered
           FROM secret_agent_cards c JOIN secret_filed_requests f USING (request_id)
          WHERE c.active=1 AND c.fleet_id=?1 AND c.computer_id=?2 AND c.secret_name=?3
            AND c.incarnation=?4 AND c.local_program=0
            AND c.asking_owner=?5 AND c.asking_ref=?6 AND c.asking_kind=?7
            AND c.asking_epoch=?8 AND c.coverage=?9
            AND COALESCE(c.answer_until_ms,c.expires_at_ms)>?10
            AND (c.settled_card_id IS NOT NULL OR c.answer_until_ms IS NULL)
            AND (NOT ?12 OR c.settled_card_id IS NULL)
            AND (c.head_agent_id IS NULL
              OR (c.head_agent_id=?11
                AND (EXISTS (SELECT 1 FROM secret_prepared_records p
                             WHERE p.request_id=c.request_id AND p.active=1)
                  OR EXISTS (SELECT 1 FROM secret_pending_answers a
                             WHERE a.request_id=c.request_id AND a.envelope IS NOT NULL))))
          ORDER BY c.head_agent_id IS NOT NULL, c.request_id",
    ))?;
    let mut rows = query.query(params![
        fleet,
        machine,
        call.name,
        record.incarnation,
        asking.owner,
        asking.scope_ref,
        asking.kind,
        epoch,
        call.coverage,
        now,
        head,
        close,
    ])?;
    while let Some(row) = rows.next()? {
        let destination: Option<String> = row.get(2)?;
        let covered = crate::store::secret_coverage::covered_column(row, 3)?;
        if crate::store::secret_coverage::check_local(
            tx,
            &record.incarnation,
            &record.scope,
            destination.as_deref(),
            covered.as_deref(),
            Some(&call.target),
        )?
        .allows_use()
        {
            return Ok(Some(OpenCard {
                request_id: row.get(0)?,
                expires_at_ms: row.get(1)?,
            }));
        }
    }
    Ok(None)
}

fn latest_asking_epoch(
    tx: &Transaction<'_>,
    asking: &AskingScope,
) -> rusqlite::Result<Option<i64>> {
    tx.query_row(
        "SELECT MAX(epoch) FROM (
            SELECT asking_epoch AS epoch FROM secret_agent_cards
             WHERE asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3
            UNION ALL
            SELECT highest_epoch FROM secret_head_stamps WHERE owner=?1 AND scope_ref=?2 AND ?3='head'
         )",
        params![asking.owner, asking.scope_ref, asking.kind],
        |r| r.get(0),
    )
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

/// Store the statement and all unsigned alternatives in the transaction that found no live grant.
/// The forwarded approval path cannot settle fleet requests. Only a head's card, which never
/// asks for a local program, reads `stamp`.
///
/// Returns the card the call waits for, new or already open, or `None` when none was saved:
/// the group of computers has no name yet, or the caller's stamp is older than one already
/// seen. A pending card for the same request is reused while its answer can still apply.
/// A card whose hour starts at approval always reports its question deadline, even if it stays current
/// to check a settled grant. It no longer takes a place among open cards after that deadline.
///
/// At a limit, the oldest unanswered card that nobody waits for gives way. If there is no
/// such card, the caller gets `pending_limit`. The same refusal carries `declined` for one
/// minute after a decline. A computer removed from the account files no new card either.
///
/// Keep a pending card's filed bytes intact: direct approval can refuse an old issuer with
/// `wrong_computer`, while feed settlement still checks the answer against the original
/// statement digest. While shared use is paused, a new website-key card is local only and
/// must not close a head card, since its shared answer may still be in transit.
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
    mode: FleetCardMode,
    website_key_paused: Option<bool>,
) -> rusqlite::Result<Result<CardPreparation, SecretUseRefusal>> {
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
        return Ok(Ok(CardPreparation::Done(None)));
    }
    let incarnation = subject.incarnation();
    let local_program = matches!(call.target, UseTarget::LocalProgram(_));
    let head = if local_program {
        None
    } else {
        stamp.and_then(|stamp| stamp.preparation_agent_id())
    };
    if head.is_some() && website_key_paused.is_none() && records.fleet_is_paused(&fleet)? {
        return Ok(Ok(CardPreparation::SharedPaused));
    }
    let paused_website_key = website_key_paused == Some(true);
    let head = if paused_website_key { None } else { head };
    let probe = head.is_some() && mode == FleetCardMode::Unknown;
    let machine = guard.machine_id();
    let epoch = sql_i64(asking.epoch)?;
    if !paused_website_key {
        hour::observe_deadline(tx, now, None)?;
    }
    if latest_asking_epoch(tx, asking)?.is_some_and(|latest| epoch < latest) {
        return Ok(Ok(CardPreparation::Done(None)));
    }
    if !paused_website_key {
        answers::close_ended_answers(tx, now)?;
    }
    // A head card whose local answer still awaits its signature check stays current. One whose
    // signed record is held outlives its deadline, like in `sweep_agent_card_filings`.
    tx.execute(
        concat!(
            "UPDATE secret_agent_cards SET active=0 WHERE active=1 AND (NOT ?7 OR head_agent_id IS NULL) AND (
           (asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3 AND asking_epoch<?4)
           OR (COALESCE(answer_until_ms,expires_at_ms)<=?5 AND NOT ",
            answers::answer_is_held!("secret_agent_cards"),
            ") OR fleet_id!=?6
           OR (head_agent_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM secret_prepared_records p
                 WHERE p.request_id=secret_agent_cards.request_id AND p.active=1)
               AND NOT EXISTS (
                SELECT 1 FROM secret_pending_answers a
                 WHERE a.request_id=secret_agent_cards.request_id AND a.envelope IS NOT NULL)))"
        ),
        params![
            asking.owner,
            asking.scope_ref,
            asking.kind,
            epoch,
            now,
            fleet,
            paused_website_key,
        ],
    )?;
    let mut replaced = None;
    let mut probe_exclusion = None;
    if let UseTarget::LocalProgram(local) = &call.target {
        let reviewed = subject.stored_local_use(&call.name, local);
        let open = answers::open_local_card(tx, machine, asking, call, incarnation, &reviewed)?;
        if open.is_some() {
            return Ok(Ok(CardPreparation::Done(open)));
        }
    } else {
        // The open card of a join already asks to keep a permission that covers this caller.
        if let (true, Some(stamp), CardSubject::Secret(secret)) =
            (!paused_website_key, stamp, &subject)
        {
            for (open, row) in records.asked_secret_rows(
                &call.name,
                incarnation,
                now,
                &secret.scope,
                &call.target,
            )? {
                if stamp.matches(records, &row)? {
                    return Ok(Ok(CardPreparation::Done(Some(open))));
                }
            }
        }
        let prior = tx.query_row(
            concat!("SELECT request_id, CASE WHEN ", has_hour!("c"), " THEN expires_at_ms
                          ELSE COALESCE(answer_until_ms,expires_at_ms) END,
                    asking_owner=?5 AND asking_ref=?6 AND asking_kind=?7 AND asking_epoch=?8 AND coverage=?9,
                    (settled_card_id IS NULL AND answer_until_ms IS NOT NULL)
                       OR COALESCE(answer_until_ms,expires_at_ms)<=?10,
                    c.covered, f.filing_destination
                FROM secret_agent_cards c JOIN secret_filed_requests f USING (request_id)
                WHERE active=1 AND computer_id=?1 AND secret_name=?2
                AND incarnation=?3 AND head_agent_id IS ?4
                 AND (?4 IS NOT NULL OR (asking_owner=?5 AND asking_ref=?6 AND asking_kind=?7 AND local_program=0))"),
            params![machine, call.name, incarnation, head, asking.owner, asking.scope_ref,
                asking.kind, epoch, call.coverage, now],
            |r| Ok(PriorWebsiteCard {
                open: OpenCard { request_id: r.get(0)?, expires_at_ms: r.get(1)? },
                same_asker: r.get(2)?,
                past_question: r.get(3)?,
                covered: crate::store::secret_coverage::covered_column(r, 4)?,
                destination: r.get(5)?,
            }),
        ).optional()?;
        match prior {
            // A card past its question deadline can still have an answer in transit or waiting
            // for verification. Replace it only once the new card is certain.
            Some(prior) if prior.past_question => {
                replaced = Some(prior.open.request_id);
            }
            Some(prior) => {
                let covers_use = match &subject {
                    CardSubject::Secret(secret) if prior.same_asker => {
                        crate::store::secret_coverage::check_local(
                            tx,
                            incarnation,
                            &secret.scope,
                            prior.destination.as_deref(),
                            prior.covered.as_deref(),
                            Some(&call.target),
                        )?
                        .allows_use()
                    }
                    _ => false,
                };
                if covers_use {
                    return Ok(Ok(CardPreparation::Done(Some(prior.open))));
                }
                if probe {
                    probe_exclusion = Some(prior.open.request_id);
                } else {
                    close(tx, &prior.open.request_id)?;
                }
            }
            None => {}
        }
    }
    if answers::declined_just_now(tx, machine, agent, &call.name, incarnation, now)? {
        return Ok(Err(SecretUseRefusal::declined()));
    }
    let open = tx
        .prepare(concat!(
            "SELECT request_id, asking_owner=?1 AND asking_ref=?2 AND asking_kind=?3,
                    settled_card_id IS NOT NULL OR (?6 AND head_agent_id IS NOT NULL)
               FROM secret_agent_cards c WHERE active=1 AND COALESCE(answer_until_ms,expires_at_ms)>?4
                  AND (expires_at_ms>?4 OR NOT ", has_hour!("c"), ")
                  AND (settled_card_id IS NOT NULL OR answer_until_ms IS NULL)
                 AND request_id IS NOT ?5
               ORDER BY request_id"
        ))?
        .query_map(
            params![
                asking.owner,
                asking.scope_ref,
                asking.kind,
                now,
                probe_exclusion,
                paused_website_key,
            ],
            |r| {
                Ok(CountedCard {
                    request_id: r.get(0)?,
                    same_scope: r.get(1)?,
                    protected: r.get(2)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let gives_way = match records.vault().agent_card_asks.room(&open, now, probe) {
        Ok(gives_way) => gives_way,
        Err(error) => return Ok(Err(error.into())),
    };

    let member = match phone::self_member(tx) {
        Ok(member) => member,
        Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
        Err(error) => return Ok(Err(error.into())),
    };
    if probe {
        return Ok(Ok(CardPreparation::NeedsCardMode));
    }
    let id = request_id(now).map_err(|_| rusqlite_err("request id generation failed"))?;
    let grant_hour = head.is_some() && mode == FleetCardMode::GrantHour;
    let lifetime = card_lifetime_ms(local_program, head.is_some() && !grant_hour);
    let Some(mut expiry) = now.checked_add(lifetime) else {
        return Ok(Err(SecretError::InvalidParams.into()));
    };
    let choices = if let Some(head) = head {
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
        };
        let hour = if grant_hour {
            HourChoice::AtAnswer { reserved: None }
        } else {
            HourChoice::Prepared
        };
        let choices = match asks.choices(guard, now, hour) {
            Ok(choices) => choices,
            Err(error) => return Ok(Err(error.into())),
        };
        for built in &choices.alternatives {
            expiry = expiry.min(built.deliver_until_ms);
        }
        Some(choices)
    } else {
        None
    };
    let statement = match subject.statement(&id, &member, call, expiry) {
        Ok(statement) => statement,
        Err(error) => return Ok(Err(error.into())),
    };
    if let Some(oldest) = gives_way {
        close(tx, &oldest)?;
    }
    let bytes = encode(&statement)?;
    if let Some(replaced) = replaced {
        close(tx, &replaced)?;
    }
    let statement_b64url = BASE64_URL_SAFE_NO_PAD.encode(&bytes);
    let covered = match &subject {
        CardSubject::Secret(secret) => {
            crate::store::secret_coverage::snapshot(tx, incarnation, &secret.scope, None)?
        }
        CardSubject::SshKey { .. } => None,
    };
    let body = if let (Some(head), Some(choices)) = (head, choices) {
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
        for alternative in &choices.alternatives {
            records.save_secret_preparation_with_review(
                alternative,
                &pin,
                &call.name,
                None,
                None,
                Some((&id, generation)),
                crate::store::fleet_records::secrets::PreparationReview::Copied(covered.as_deref()),
            )?;
        }
        let mut grant = json!({
            "alternatives": null, "local_choices": ["once", "session"], "local_statement_b64url": null,
        });
        choices.write_to(&mut grant, &statement_b64url);
        json!({"kind":"grant", "dedup_key":dedup_key, "grant":grant})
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
             asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program,sudo_start_id,covered)
           VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
        params![id, fleet, machine, head, call.name, incarnation, asking.owner, asking.kind,
            asking.scope_ref, epoch, call.coverage, encode(&body)?, expiry, local_program,
            call.target.sudo_start_id(), covered],
    )?;
    Ok(Ok(CardPreparation::Done(Some(OpenCard {
        request_id: id,
        expires_at_ms: expiry,
    }))))
}

/// How long a card waits for its answer. A program or an SSH connection waits for a minute or
/// two at most, so nobody wants its question hours later.
///
/// A head card with a `prepared` hour also waits ten minutes, since its hour starts at filing.
/// A card whose hour starts at the yes can wait a day without offering a choice that has ended.
fn card_lifetime_ms(local_program: bool, prepared: bool) -> i64 {
    if local_program || prepared {
        SECRET_PENDING_LIFETIME_LIMIT_MS
    } else {
        USE_SECRET_PENDING_LIFETIME_LIMIT_MS
    }
}

fn encode(value: &Value) -> rusqlite::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| rusqlite_err("fleet card encoding failed"))
}

pub(super) fn close(tx: &Transaction<'_>, id: &str) -> rusqlite::Result<()> {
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
    open: "active=1 AND settled_card_id IS NULL AND answer_until_ms IS NULL AND expires_at_ms>?1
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
    pub(crate) fn held_hour_deadlines(
        &self,
        now: u64,
        deadline: impl FnMut(u64),
    ) -> rusqlite::Result<()> {
        let tx = self.transaction();
        if !secret_permission_schema_present(tx)? {
            return Ok(());
        }
        let Ok(now) = i64::try_from(now) else {
            return Ok(());
        };
        hour::held_deadlines(tx, now, deadline)
    }

    /// The exact container pinned by a new-format card for this record and digest.
    /// The boolean says whether the choice was the reserved hour rather than a permanent grant.
    pub(crate) fn pinned_card_answer(
        &self,
        key: &RecordKey,
    ) -> rusqlite::Result<Option<(String, bool)>> {
        Ok(self
            .new_format_answer(key)?
            .map(|(_, hash, hour)| (hash, hour)))
    }

    /// Only the exact bytes referred to by a local card are being considered as its answer.
    pub(crate) fn pending_card_answer_request(
        &self,
        key: &RecordKey,
        hash: &str,
    ) -> rusqlite::Result<Option<String>> {
        let tx = self.transaction();
        if !secret_permission_schema_present(tx)? {
            return Ok(None);
        }
        tx.query_row(
            "SELECT a.request_id FROM secret_pending_answers a
               JOIN secret_prepared_records p USING(request_id)
               JOIN secret_agent_cards c USING(request_id)
              WHERE p.record_id = ?1 AND p.record_digest = ?2 AND a.container_hash = ?3
                AND a.answered_choice_id = 'grant:' || p.record_id AND c.active = 1",
            params![key.id, key.digest, hash],
            |r| r.get(0),
        )
        .optional()
    }

    pub(crate) fn discard_records_only_card_answer(
        &self,
        request_id: &str,
        key: &RecordKey,
        hash: &str,
    ) -> rusqlite::Result<()> {
        answers::discard_records_only_answer(self.transaction(), request_id)?;
        self.drop_invalid_signature(key, hash)
    }

    pub(crate) fn records_only_answer_key(&self, fingerprint: &str) -> rusqlite::Result<bool> {
        super::approval::records_only_answer_key(self.connection(), fingerprint)
    }

    pub(crate) fn key_may_answer(
        &self,
        request_id: &str,
        fingerprint: &str,
    ) -> rusqlite::Result<bool> {
        super::approval::key_may_answer(self.connection(), request_id, fingerprint)
    }

    pub(crate) fn answering_key(&self, fingerprint: &str) -> rusqlite::Result<bool> {
        super::approval::answering_generation(self.connection(), fingerprint)
            .map(|generation| generation.is_some())
    }

    pub(crate) fn reject_card_answer(&self, request_id: &str) -> rusqlite::Result<()> {
        answers::reject(self.transaction(), request_id)
    }

    /// A bad signature concerns one container; a final record refusal concerns every
    /// signature on these record bytes. Neither is evidence against another digest.
    pub(crate) fn void_pinned_card_answer(
        &self,
        key: &RecordKey,
        rejected_hash: Option<&str>,
    ) -> rusqlite::Result<()> {
        if let Some((request, hash, _)) = self.new_format_answer(key)? {
            if rejected_hash.is_none_or(|rejected| rejected == hash) {
                answers::reject(self.transaction(), &request)?;
            }
        }
        Ok(())
    }

    fn new_format_answer(
        &self,
        key: &RecordKey,
    ) -> rusqlite::Result<Option<(String, String, bool)>> {
        let tx = self.transaction();
        if !secret_permission_schema_present(tx)? {
            return Ok(None);
        }
        tx.query_row(
            concat!(
                "SELECT a.request_id, a.container_hash,
                        p.record_id IS json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id')
                   FROM secret_prepared_records p JOIN secret_agent_cards c USING(request_id)
                   JOIN secret_pending_answers a USING(request_id)
                  WHERE p.record_id=?1 AND p.record_digest=?2 AND c.active=1
                    AND a.answered_choice_id='grant:' || p.record_id AND a.container_hash IS NOT NULL AND ",
                has_hour!("c")
            ),
            params![key.id, key.digest],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).optional()
    }

    pub(crate) fn matches_outstanding_hour(
        &self,
        key: &RecordKey,
        record: &[u8],
        payload: &[u8],
        now: u64,
    ) -> rusqlite::Result<bool> {
        let tx = self.transaction();
        if !secret_permission_schema_present(tx)? {
            return Ok(false);
        }
        hour::outstanding_delivery(tx, &key.id, record, payload, sql_i64(now)?)
    }

    /// Visit the card this record concerns before the guard holds or evaluates the record.
    /// The hour's grant ID in the request body can find an outstanding card, but it does not
    /// prove a grant was prepared.
    pub(crate) fn observe_agent_card_delivery(
        &self,
        key: &RecordKey,
        fleet: &str,
        now: u64,
    ) -> rusqlite::Result<()> {
        let tx = self.transaction();
        if !secret_permission_schema_present(tx)? {
            return Ok(());
        }
        let now = sql_i64(now)?;
        let request: Option<String> = tx.query_row(
            concat!(
                "SELECT c.request_id FROM secret_agent_cards c WHERE c.active=1 AND c.attempts>0
                   AND c.settled_card_id IS NULL AND (c.expires_at_ms<=?4 OR c.answer_until_ms IS NOT NULL)
                   AND c.fleet_id=?3 AND ",
                has_hour!("c"),
                " AND (json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id')=?1
                        OR EXISTS (SELECT 1 FROM secret_prepared_records p
                                    WHERE p.request_id=c.request_id AND p.active=1
                                      AND p.record_id=?1 AND p.record_digest=?2))"
            ),
            params![key.id, key.digest, fleet, now],
            |r| r.get(0),
        ).optional()?;
        if let Some(request) = request {
            hour::observe_deadline(tx, now, Some(&request))?;
        }
        Ok(())
    }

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
    pub attempts: u64,
}

pub struct AgentCardFilingCandidate {
    pub request_id: String,
    pub attempts: u64,
    pub has_hour: bool,
    pub unsent_login: bool,
    pub program_input: bool,
}

fn store_error(_: impl std::error::Error) -> SecretError {
    SecretError::StoreError
}

impl EncryptedStore {
    /// Close cards past their deadline whose answer isn't held for its check, note a finished feed read and, when it is due, delete
    /// one step of long closed cards.
    pub fn sweep_agent_card_filings(&self, now: i64, feed_read: bool) -> Result<(), SecretError> {
        let clean = self.closed_card_step_due(now);
        let finished = self
            .fenced_write(|tx| {
                hour::observe_deadline(tx, now, None)?;
                crate::store::secret_program_use::lifecycle::expire_program_requests(tx, now)?;
                tx.execute(
                    concat!(
                        "UPDATE secret_agent_cards SET active=0 WHERE active=1 AND
                        ((COALESCE(answer_until_ms,expires_at_ms)<=?1 AND NOT ",
                        answers::answer_is_held!("secret_agent_cards"),
                        ") OR fleet_id IS NOT (SELECT value FROM settings WHERE name=?2))"
                    ),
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

    #[cfg(any(test, feature = "test-support"))]
    pub fn agent_card_filing_candidates(&self, now: i64) -> Result<Vec<String>, SecretError> {
        Ok(self
            .agent_card_filing_plan(now)?
            .into_iter()
            .map(|card| card.request_id)
            .collect())
    }

    /// A snapshot for choosing which readiness checks to run outside the store.
    pub fn agent_card_filing_plan(
        &self,
        now: i64,
    ) -> Result<Vec<AgentCardFilingCandidate>, SecretError> {
        self.store
            .with_conn(|conn| {
                let mut rows = conn.prepare(concat!(
                    "SELECT c.request_id, c.attempts, ",
                    has_hour!("c"),
                    ",
                        c.attempts=0 AND c.local_program=0 AND EXISTS(
                          SELECT 1 FROM agent_secrets s WHERE s.name=c.secret_name
                            AND s.incarnation=c.incarnation AND s.kind='site_login'),
                         CASE WHEN c.local_program=1 AND json_valid(CAST(f.statement_bytes AS TEXT))
                              THEN json_extract(CAST(f.statement_bytes AS TEXT),'$.program') IS 'file'
                              ELSE 0 END AS program_input
                    FROM secret_agent_cards c JOIN secret_filed_requests f USING(request_id)
                    WHERE expires_at_ms>?1 AND card_id IS NULL
                    AND settled_card_id IS NULL AND answer_until_ms IS NULL
                    AND (active=1 OR (attempts>0 AND recovery_attempted=0))
                     AND (NOT program_input OR (active=1 AND EXISTS(SELECT 1 FROM secret_program_open_starts b
                               WHERE b.request_id=c.request_id AND b.approved_at_ms IS NULL)))
                 ORDER BY active, request_id",
                ))?;
                let candidates = rows
                    .query_map([now], |r| {
                        Ok(AgentCardFilingCandidate {
                            request_id: r.get(0)?,
                            attempts: get_sql_uint(r, 1)?,
                            has_hour: r.get(2)?,
                            unsent_login: r.get(3)?,
                            program_input: r.get(4)?,
                        })
                    })?
                    .collect();
                candidates
            })
            .map_err(store_error)
    }

    /// Claim one attempt to send a card, and get the body to send. `sign_in` says that
    /// Approvals and every app of the person can show a card whose yes also covers pressing a
    /// website's sign-in button. It decides about a card for a saved login at its first
    /// attempt. Every later attempt repeats the same bytes, whatever `sign_in` says then.
    pub fn claim_agent_card_filing(
        &self,
        id: &str,
        now: i64,
        feed_read: bool,
        sign_in: bool,
    ) -> Result<Option<AgentCardAttempt>, SecretError> {
        self.fenced_write(|tx| {
            // A card saved before this computer was removed from the account isn't shown any
            // more. One that Approvals may already have is still followed. An open card with
            // `recovery_attempted` is one that Approvals has lost. This attempt clears the
            // mark, because from now on Approvals may have the card again.
            let removed = computer_was_removed(tx)?;
            if guard_has_answer(tx, id)? {
                return Ok(None);
            }
            let claimed = tx.query_row(
                "UPDATE secret_agent_cards
                    SET attempts=attempts+1, recovery_attempted=(active=0)
                  WHERE request_id=?1 AND expires_at_ms>?2 AND card_id IS NULL AND settled_card_id IS NULL
                     AND answer_until_ms IS NULL
                    AND (attempts=0 OR ?3) AND ((attempts>0 AND recovery_attempted=0) OR NOT ?5) AND (
                        (active=1 AND fleet_id=(SELECT value FROM settings WHERE name=?4))
                        OR (active=0 AND attempts>0 AND recovery_attempted=0))
                   RETURNING request_body, attempts",
                params![id, now, feed_read, CURRENT_FLEET_SETTING, removed],
                |r| Ok((r.get::<_,Vec<u8>>(0)?, get_sql_uint(r, 1)?)),
            ).optional()?;
            let Some((mut bytes, attempts)) = claimed else { return Ok(None); };
            let retry = attempts > 1;
            if !retry {
                super::approval::record_counting_keys(tx, id)?;
                if sign_in {
                    if let Some(changed) = sign_in::ask_to_sign_in(self, tx, id, now)? {
                        bytes = changed;
                    }
                }
            }
            let body = serde_json::from_slice(&bytes).map_err(|_| rusqlite_err("fleet card body corrupt"))?;
            Ok(Some(AgentCardAttempt { body, retry, attempts }))
        }).map_err(store_error)
    }

    /// Retire an unsent or lost hour card after a negative readiness check. `attempts` comes
    /// from card selection, before the check. A lost filing reply is not a lost card.
    pub fn end_unsupported_hour_filing(
        &self,
        id: &str,
        now: i64,
        attempts: u64,
    ) -> Result<(), SecretError> {
        self.fenced_write(|tx| {
            hour::end_filing(tx, id, now, attempts, hour::EndFiling::Unsupported)
        })
        .map_err(store_error)
    }

    /// Retire a failed retry only after its own complete feed read, using the count from the
    /// claim rather than treating a newer attempt as failed as well.
    pub fn end_failed_hour_retry(
        &self,
        id: &str,
        now: i64,
        attempts: u64,
    ) -> Result<(), SecretError> {
        if attempts < 2 {
            return Ok(());
        }
        self.fenced_write(|tx| {
            hour::end_filing(tx, id, now, attempts, hour::EndFiling::FailedRetry)
        })
        .map_err(store_error)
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
        concat!(
            "SELECT EXISTS(SELECT 1 FROM secret_agent_cards c WHERE (expires_at_ms>?1
               AND (active=1 OR (attempts>0 AND (card_id IS NOT NULL OR recovery_attempted=0))))
               OR (active=1 AND attempts>0 AND settled_card_id IS NULL AND ",
            has_hour!("c"),
            "))"
        ),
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
    observe_record(tx, record, now, AnswerSource::Feed)
}

enum AnswerSource {
    Feed,
    Detach,
}

struct MatchedCard {
    request_id: String,
    filed: Option<String>,
    settled: Option<String>,
    expiry: i64,
    has_hour: bool,
    reserved_hour: Option<String>,
    exact_statement: bool,
}

// A filed or settled ID binds even a closed card. Only an unknown ID may fall back to the
// statement, since Approvals may have filed the card without the vault receiving its reply.
fn match_card(
    tx: &Transaction<'_>,
    card_id: &str,
    statement: Option<&[u8]>,
) -> rusqlite::Result<Option<MatchedCard>> {
    tx.query_row(
        concat!(
            "SELECT c.request_id,c.card_id,c.settled_card_id,c.expires_at_ms, ",
            has_hour!("c"),
            ", json_extract(CAST(c.request_body AS TEXT), '$.grant.hour.grant_id'),
               COALESCE(f.statement_bytes=?3,0)
             FROM secret_agent_cards c JOIN secret_filed_requests f USING(request_id)
            WHERE c.card_id=?1 OR c.settled_card_id=?1
               OR (c.attempts>0 AND f.statement_sha256=?2 AND f.statement_bytes=?3)
            ORDER BY CASE WHEN c.settled_card_id=?1 THEN 0 WHEN c.card_id=?1 THEN 1 ELSE 2 END
            LIMIT 1"
        ),
        params![card_id, statement.map(sha256_hex_of_bytes), statement],
        |r| {
            Ok(MatchedCard {
                request_id: r.get(0)?,
                filed: r.get(1)?,
                settled: r.get(2)?,
                expiry: r.get(3)?,
                has_hour: r.get(4)?,
                reserved_hour: r.get(5)?,
                exact_statement: r.get(6)?,
            })
        },
    )
    .optional()
}

fn observe_record(
    tx: &Transaction<'_>,
    record: &Value,
    now: i64,
    source: AnswerSource,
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
    let Some(card) = match_card(tx, card_id, statement.as_deref())? else {
        return Ok(());
    };
    let state = record["state"].as_str();
    let choice = record["answered_choice_id"].as_str().unwrap_or_default();
    if state == Some("answered") && card.has_hour && choice != "decline" {
        if !card.exact_statement {
            return Ok(());
        }
        // A detach reply without the press time leaves a permanent choice to the feed.
        if matches!(source, AnswerSource::Detach)
            && choice
                .strip_prefix("grant:")
                .is_some_and(|id| Some(id) != card.reserved_hour.as_deref())
            && answers::answered_at_ms(record).is_none()
        {
            return Ok(());
        }
    }
    let id = card.request_id;
    if state == Some("answered")
        && choice != "decline"
        && card.settled.is_none()
        && answers::names_records_only_key(tx, choice, record)?
    {
        tracing::warn!(target: "approvals", "ignored a saved-key card answer from a records-only key");
        return Ok(());
    }
    hour::observe_deadline(tx, now, Some(&id))?;
    match state {
        Some("answered") => {
            if card.settled.is_some() {
                // A second settlement cannot replace the first or cause another filing.
                return Ok(());
            }
            let until = answers::commit(tx, &id, card_id, record, now)?.unwrap_or(card.expiry);
            let recorded = tx.execute(
                "UPDATE secret_agent_cards SET settled_card_id=?2,answer_until_ms=?3 WHERE request_id=?1
                   AND (active=1 OR answer_until_ms IS NULL)",
                params![id, card_id, until],
            )?;
            if recorded == 0 {
                return Ok(());
            }
            if let Some(other) = card.filed.filter(|filed| filed != card_id) {
                tx.execute(
                    "INSERT OR IGNORE INTO secret_agent_card_withdrawals (card_id,request_id) VALUES (?1,?2)",
                    params![other,id],
                )?;
            }
        }
        Some("expired" | "withdrawn") => {
            if card.settled.is_none() {
                close(tx, &id)?;
            }
            forget_closed_card(tx, &id, card_id)?;
        }
        _ => {}
    }
    Ok(())
}
