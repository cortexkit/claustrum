use super::{
    card::{ProgramInputCardContext, ProgramInputCardError},
    check_start,
    lifecycle::{close_request, end_request},
    spent_program_start_forget_at_ms, OpenProgramInput, ProgramInputInspection, ProgramInputKey,
    ProgramInputPause, ProgramInputPlace, ProgramInputTarget, ProgramStart,
};
use crate::agent_secret::{
    self, AskingScope, SecretError, SecretSender, SecretUseRefusal, UseStatementMode,
};
use crate::audit::AuditOp;
use crate::program_place_reading::{ProgramFileIdentity, ProgramReading};
use crate::secret::Secret;
use crate::store::{
    fleet_records::{computer_was_removed, secrets::permission_mode_is_fleet},
    fleet_store::CURRENT_FLEET_SETTING,
    get_sql_uint, rusqlite_err, sha256_hex_of_bytes, sql_i64,
    store_agent_secrets::{fleet_agent_cards::declined_just_now, phone, serving_home_role_conn},
    EncryptedStore, OpenCard, SecretHomeRole,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};

/// A checked request. Only an unknown start needs a fresh Approvals readiness check.
pub struct ProgramInputFiling<'a> {
    pub scope: &'a AskingScope,
    pub agent_id: &'a str,
    pub key: &'a ProgramInputKey,
    pub target: &'a ProgramInputTarget,
    pub inspection: &'a ProgramInputInspection,
    pub expected_request: Option<&'a str>,
    pub ready_to_file: bool,
}

pub enum ProgramInputFilingOutcome {
    Reply(Value),
    /// Nothing was filed, because `ready_to_file` was false.
    NotReady,
    FleetCard(OpenCard),
    Retry,
    StartUsed,
    Paused(ProgramInputPause),
    Released(Secret<Vec<u8>>),
}

impl EncryptedStore {
    /// Validate a card after its ordinary envelope and statement checks. A
    /// program-input answer belongs to this start, not to the grant tables.
    pub(in crate::store) fn program_input_approval_live(
        &self,
        conn: &Connection,
        id: &str,
        statement: &Value,
        now: i64,
    ) -> rusqlite::Result<bool> {
        if !is_program_input_statement(statement)
            || statement["request_id"] != id
            || statement["durations"] != json!(["once"])
            || statement["coverage"] != "scope"
            || !phone::local_programs_enabled(conn)
            || !matches!(
                serving_home_role_conn(conn),
                SecretHomeRole::Single | SecretHomeRole::Home { .. }
            )
        {
            return Ok(false);
        }
        let Some(name) = statement["secret"]["name"].as_str() else {
            return Ok(false);
        };
        let Some((incarnation, true)) = self.program_input_key(conn, name)? else {
            return Ok(false);
        };
        let fleet = permission_mode_is_fleet(conn)?;
        let member = phone::self_member(conn).ok();
        if statement["secret"]["incarnation"] != incarnation
            || member.as_deref() != statement["member_id"].as_str()
            || member.is_none()
            || (fleet && computer_was_removed(conn)?)
        {
            return Ok(false);
        }
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM secret_program_open_starts b
                JOIN secret_filed_requests f USING(request_id)
                JOIN secret_program_places p ON p.place_id=b.place_id
               WHERE b.request_id=?1 AND f.request_expires_at_ms>?2 AND f.mode=?3
                 AND p.confirmation_id=b.confirmation_id AND p.machine_id=b.machine_id
                 AND p.incarnation=?4 AND p.confirmed_file=?5 AND p.confirmed_sha256=?6)",
            params![
                id,
                now,
                if fleet { "fleet" } else { "forwarded" },
                incarnation,
                statement["run"]["file"]
                    .as_str()
                    .or_else(|| statement["run"]["path"].as_str()),
                statement["run"]["sha256"].as_str()
            ],
            |r| r.get(0),
        )
    }

    /// Fetch the original place and the successful read for an exact retry. The
    /// caller has already checked the start's call digest.
    pub fn program_input_open_inspection(
        &self,
        id: &str,
        target: &ProgramInputTarget,
    ) -> Result<Option<OpenProgramInput>, SecretError> {
        self.store
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT place_id,confirmation_id,inspected_identity,approved_at_ms IS NOT NULL
                 FROM secret_program_open_starts WHERE request_id=?1",
                    [id],
                    |r| {
                        let (identity, rule_version) =
                            serde_json::from_slice::<(ProgramFileIdentity, u32)>(
                                &r.get::<_, Vec<u8>>(2)?,
                            )
                            .map_err(|_| rusqlite_err("invalid program inspection"))?;
                        Ok(OpenProgramInput {
                            inspection: ProgramInputInspection {
                                place: ProgramInputPlace {
                                    place_id: r.get(0)?,
                                    confirmation_id: r.get(1)?,
                                },
                                written: target.written.clone(),
                                observation: ProgramReading {
                                    file: Some(target.program.clone()),
                                    identity: Some(identity),
                                    sha256: Some(target.sha256.clone()),
                                    rule_version,
                                    refusal: None,
                                },
                                release_read: false,
                            },
                            approved: r.get(3)?,
                        })
                    },
                )
                .optional()
            })
            .map_err(|_| SecretError::StoreError)
    }

    /// Recheck the binding under the writer lease. If another call filed while
    /// we were reading, redo the file check for its chosen place, not ours.
    pub fn file_program_input(
        &self,
        filing: &ProgramInputFiling<'_>,
        clock: impl FnOnce() -> i64,
    ) -> Result<ProgramInputFilingOutcome, SecretError> {
        let (now, result) = self
            .fenced_write(|tx| {
                let now = clock();
                Ok((now, self.file_program_input_tx(tx, filing, now)?))
            })
            .map_err(|_| SecretError::StoreError)?;
        if let Ok(ProgramInputFilingOutcome::FleetCard(card)) = &result {
            self.note_agent_card_ask(Some(card), now);
        }
        result
    }

    fn file_program_input_tx(
        &self,
        tx: &Transaction<'_>,
        filing: &ProgramInputFiling<'_>,
        now: i64,
    ) -> rusqlite::Result<Result<ProgramInputFilingOutcome, SecretError>> {
        use ProgramInputFilingOutcome as Outcome;
        let ProgramInputFiling {
            scope,
            agent_id,
            key,
            target,
            inspection,
            expected_request,
            ready_to_file,
        } = *filing;
        let fleet = permission_mode_is_fleet(tx)?;
        let unready = !ready_to_file && expected_request.is_none();
        if unready && !fleet {
            return Ok(Ok(Outcome::NotReady));
        }
        if !matches!(
            serving_home_role_conn(tx),
            SecretHomeRole::Single | SecretHomeRole::Home { .. }
        ) || !phone::local_programs_enabled(tx)
        {
            return Ok(Ok(Outcome::Retry));
        }
        if fleet && computer_was_removed(tx)? {
            return Ok(Ok(Outcome::Retry));
        }
        let Some((incarnation, value)) = self.program_input_material(tx, &key.name)? else {
            return Ok(Ok(Outcome::Retry));
        };
        if incarnation != key.incarnation
            || agent_secret::validate_program_input_key(value.expose()).is_err()
        {
            return Ok(Ok(Outcome::Retry));
        }
        if let Some(pause) = self.paused_program_start(tx, fleet, scope, key, target, now)? {
            return Ok(Ok(Outcome::Paused(pause)));
        }
        if unready {
            return Ok(Ok(Outcome::NotReady));
        }
        let call_digest = target.call_digest(&key.name);
        let start = check_start(tx, scope, &target.start_id, call_digest, now)?;
        let mode = if fleet { "fleet" } else { "forwarded" };
        let place = &inspection.place;
        let observed = inspection
            .observation
            .identity()
            .ok_or_else(|| rusqlite_err("missing program identity"))?;
        let saved_identity = encode(&(observed, inspection.observation.rule_version))?;
        // A change to the value ends the binding in the same transaction as
        // the change. The general row revision also counts website-only edits.
        let binding = target.binding_digest(
            &key.name,
            &key.incarnation,
            0,
            &place.place_id,
            &place.confirmation_id,
        );
        let member = match phone::self_member(tx) {
            Ok(member) => member,
            Err(error) => return Ok(Err(error)),
        };
        match start {
            ProgramStart::Used => return Ok(Ok(Outcome::StartUsed)),
            ProgramStart::Matching { request_id }
                if Some(request_id.as_str()) == expected_request =>
            {
                let saved: Option<(bool, Vec<u8>, i64)> = tx.query_row(
                    "SELECT b.approved_at_ms IS NOT NULL,f.statement_bytes,f.request_expires_at_ms
                       FROM secret_program_open_starts b JOIN secret_filed_requests f USING(request_id)
                       WHERE request_id=?1 AND f.mode=?2
                         AND json_extract(CAST(f.statement_bytes AS TEXT),'$.member_id')=?3
                         AND machine_id=?4 AND binding_digest=?5",
                    params![request_id, mode, member, key.machine, binding.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                ).optional()?;
                let Some((approved, bytes, expiry)) = saved else {
                    end_request(tx, &request_id)?;
                    return Ok(Ok(Outcome::Retry));
                };
                if !place_is_current(tx, key, place)? {
                    end_request(tx, &request_id)?;
                    return Ok(Ok(Outcome::Retry));
                }
                if approved {
                    // A yes may arrive during a repeat that used the saved
                    // identity. Only a fresh full read may spend that yes.
                    if !inspection.release_read {
                        return Ok(Ok(Outcome::Retry));
                    }
                    self.spend_program_start(tx, filing, &request_id, expiry)?;
                    return Ok(Ok(Outcome::Released(value)));
                }
                tx.execute(
                    "UPDATE secret_program_open_starts SET inspected_identity=?2 WHERE request_id=?1",
                    params![request_id, saved_identity],
                )?;
                return Ok(Ok(approval_reply(request_id, expiry, fleet, &bytes)));
            }
            ProgramStart::Unknown if expected_request.is_none() => {}
            _ => return Ok(Ok(Outcome::Retry)),
        }
        if !place_is_current(tx, key, place)? {
            return Ok(Ok(Outcome::Retry));
        }
        let fleet_id = if fleet {
            let Some(fleet_id) = tx
                .query_row(
                    "SELECT value FROM settings WHERE name=?1 AND value!=''",
                    [CURRENT_FLEET_SETTING],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            else {
                return Ok(Ok(Outcome::Reply(OpenCard::approval_required(None))));
            };
            if declined_just_now(
                tx,
                &key.machine,
                &program_decline_agent(agent_id),
                &key.name,
                &key.incarnation,
                now,
            )? {
                let refusal = SecretUseRefusal::declined();
                let mut reply = refusal.error.body();
                reply["error"]["reason"] = json!(refusal.reason.map(|reason| reason.as_str()));
                return Ok(Ok(Outcome::Reply(reply)));
            }
            Some(fleet_id)
        } else {
            None
        };
        let epoch = sql_i64(scope.epoch)?;
        if !has_room(tx, scope, fleet, now)? {
            return Ok(Err(SecretError::PendingLimit));
        }
        let Some(expiry) = now.checked_add(agent_secret::SECRET_PENDING_LIFETIME_LIMIT_MS) else {
            return Ok(Err(SecretError::InvalidParams));
        };
        let id = agent_secret::request_id(now)
            .map_err(|_| rusqlite_err("request id generation failed"))?;
        let card = ProgramInputCardContext {
            request_id: &id,
            member_id: &member,
            mode: if fleet {
                UseStatementMode::Fleet
            } else {
                UseStatementMode::Forwarded
            },
            scope,
            agent_id: Some(agent_id),
            name: &key.name,
            incarnation: &key.incarnation,
            expires_at_ms: expiry,
        };
        let (statement, body) = match card.build(target) {
            Ok(card) => card,
            Err(ProgramInputCardError::Intent(e)) => return Ok(Err(e)),
            Err(ProgramInputCardError::Statement(_)) => return Ok(Err(SecretError::InvalidParams)),
        };
        let bytes = statement.bytes();
        let digest = sha256_hex_of_bytes(bytes);
        tx.execute(
            "INSERT INTO secret_filed_requests (request_id,statement_bytes,statement_sha256,request_expires_at_ms,mode)
             VALUES (?1,?2,?3,?4,?5)", params![id, bytes, digest, expiry, mode],
        )?;
        if let Some(fleet_id) = fleet_id {
            tx.execute(
                "INSERT INTO secret_agent_cards (request_id,fleet_id,computer_id,secret_name,incarnation,
                    asking_owner,asking_kind,asking_ref,asking_epoch,coverage,request_body,expires_at_ms,local_program)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,'scope',?10,?11,1)",
                params![id, fleet_id, key.machine, key.name, key.incarnation,
                    scope.owner, scope.kind, scope.scope_ref, epoch, encode(&body)?, expiry],
            )?;
        } else {
            super::lifecycle::expire_program_requests(tx, now)?;
            tx.execute(
                "DELETE FROM secret_pending_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2",
                params![now, member],
            )?;
            tx.execute(
                "INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,
                    mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,
                    statement_sha256,request_expires_at_ms,asking_member_id,local_use)
                 VALUES (?1,'approve',?2,?3,?4,?5,?6,?7,?8,'scope',?9,?10,?11,?12,'','{\"program\":\"file\"}')",
                params![id, key.name, key.incarnation, member, scope.owner, scope.kind, scope.scope_ref,
                    epoch, agent_id, bytes, digest, expiry],
            )?;
        }
        tx.execute(
            "INSERT INTO secret_program_open_starts (asking_owner,asking_kind,asking_ref,asking_epoch,start_id,
                request_id,call_digest,binding_digest,machine_id,place_id,confirmation_id,inspected_identity)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![scope.owner, scope.kind, scope.scope_ref, epoch, target.start_id, id, call_digest.as_slice(),
                binding.as_slice(), key.machine, place.place_id, place.confirmation_id, saved_identity],
        )?;
        Ok(Ok(approval_reply(id, expiry, fleet, bytes)))
    }

    fn spend_program_start(
        &self,
        tx: &Transaction<'_>,
        checked: &ProgramInputFiling<'_>,
        request_id: &str,
        deadline: i64,
    ) -> rusqlite::Result<()> {
        close_request(tx, request_id)?;
        let scope = checked.scope;
        tx.execute(
            "INSERT INTO secret_program_spent_starts (asking_owner,asking_kind,asking_ref,asking_epoch,start_id,forget_at_ms)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![scope.owner, scope.kind, scope.scope_ref, sql_i64(scope.epoch)?,
                checked.target.start_id, spent_program_start_forget_at_ms(deadline)],
        )?;
        let payload = encode(&json!({
            "place_id": checked.inspection.place.place_id,
            "program": "file",
            "start_id": checked.target.start_id,
            "use": "program_input",
        }))?;
        phone::audit(
            tx,
            &self.audit_key,
            AuditOp::SecretLocalRelease,
            Some(format!("secret|{}", checked.key.name)),
            SecretSender::Aft.actor(),
            &[&payload],
        )
    }
}

// NUL cannot occur in a real agent id. Sharing the cooldown table keeps its
// existing expiry cleanup, without pausing any questions about websites.
const PROGRAM_DECLINE_AGENT_PREFIX: &str = "\0program-input:";

pub(in crate::store) fn program_decline_agent(agent: &str) -> String {
    format!("{PROGRAM_DECLINE_AGENT_PREFIX}{agent}")
}

pub(in crate::store) fn is_program_input_statement(statement: &Value) -> bool {
    statement["program"] == "file" && statement["use"] == "program_input"
}

/// Store the first yes without creating or replacing a grant.
pub(in crate::store) fn claim_program_input(
    tx: &Transaction<'_>,
    id: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE secret_program_open_starts SET approved_at_ms=?2
           WHERE request_id=?1 AND approved_at_ms IS NULL",
        params![id, now],
    )?;
    Ok(())
}

fn encode(value: &impl serde::Serialize) -> rusqlite::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| rusqlite_err("program request encoding failed"))
}

fn place_is_current(
    conn: &Connection,
    key: &ProgramInputKey,
    place: &ProgramInputPlace,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_program_places WHERE place_id=?1 AND confirmation_id=?2
                          AND incarnation=?3 AND machine_id=?4)",
        params![
            place.place_id,
            place.confirmation_id,
            key.incarnation,
            key.machine
        ],
        |r| r.get(0),
    )
}

fn has_room(
    conn: &Connection,
    scope: &AskingScope,
    fleet: bool,
    now: i64,
) -> rusqlite::Result<bool> {
    let sql = if fleet {
        "SELECT COUNT(*),COALESCE(SUM(asking_owner=?1 AND asking_kind=?2 AND asking_ref=?3),0)
         FROM secret_agent_cards WHERE active=1 AND expires_at_ms>?4"
    } else {
        "SELECT COUNT(*),COALESCE(SUM(mapped_owner=?1 AND mapped_kind=?2 AND mapped_ref=?3 AND asking_member_id=''),0)
         FROM secret_pending_requests WHERE consumed=0 AND request_kind='approve' AND flow_id IS NULL
             AND request_expires_at_ms>?4"
    };
    let (total, scoped): (usize, usize) = conn.query_row(
        sql,
        params![scope.owner, scope.kind, scope.scope_ref, now],
        |r| Ok((get_sql_uint(r, 0)?, get_sql_uint(r, 1)?)),
    )?;
    Ok(total < agent_secret::MAX_SECRET_PENDING_TOTAL
        && scoped < agent_secret::MAX_SECRET_PENDING_PER_SCOPE)
}

fn approval_reply(
    id: String,
    expires_at_ms: i64,
    fleet: bool,
    bytes: &[u8],
) -> ProgramInputFilingOutcome {
    let card = OpenCard {
        request_id: id,
        expires_at_ms,
    };
    if fleet {
        return ProgramInputFilingOutcome::FleetCard(card);
    }
    let mut reply = OpenCard::approval_required(Some(&card));
    reply["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(bytes));
    ProgramInputFilingOutcome::Reply(reply)
}
