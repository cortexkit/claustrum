use super::delete_elsewhere::{
    check_pinned_elsewhere_domain, envelope_has_mixed_or_multiple_v3, pending_row_is_v3,
    ElsewhereDeleteBinding, ElsewhereDeleteTarget,
};
use super::desktop::{
    elsewhere_delete_question, Asker, DesktopPreview, DesktopSecretItem, SecretCard,
};
use super::entry_approval::{has_entry_request, has_single_entry_request};
use super::*;
use crate::agent_secret::{
    ApprovalEnvelope, ApprovalItem, DeleteStatementV3, SecretError, SecretScope,
    FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS, SECRET_ISSUE_SKEW_LIMIT_MS,
    SECRET_PENDING_LIFETIME_LIMIT_MS,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use claustrum_providers::catalog::PROVIDER_CATALOG;
use serde_json::{json, Value};

#[path = "store_secret_approval_fleet.rs"]
mod fleet;
pub(super) use fleet::{
    answering_generation, key_may_answer, record_counting_keys, record_entry_filing,
    records_only_answer_key, requested_at_ms,
};

/// THRESHOLD: how long a reply that granted something outlives the last request it answered,
/// so that a device that was offline can still learn that its answer was accepted.
pub(super) const GRANTED_REPLY_KEPT_LIMIT_MS: i64 = 86_400_000;

/// The reply that refuses every item of an envelope with one code.
fn refused_all(envelope: &ApprovalEnvelope, code: &str) -> Value {
    let results: Vec<Value> = envelope
        .items
        .iter()
        .map(|item| json!({"request_id":item.request_id,"outcome":"refused","code":code}))
        .collect();
    json!({ "results": results })
}

fn is_fleet_card(conn: &rusqlite::Connection, request_id: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM secret_agent_cards WHERE request_id=?1)",
        [request_id],
        |r| r.get(0),
    )
}

/// The first refusal code in a reply's per-item results, if any item was refused.
fn first_refusal(results: &[Value]) -> Option<String> {
    results
        .iter()
        .find(|result| result["outcome"] != "granted")
        .map(|result| {
            result["code"]
                .as_str()
                .unwrap_or("approval_invalid")
                .to_owned()
        })
}

struct Pending {
    kind: String,
    name: String,
    incarnation: String,
    member: String,
    owner: Option<String>,
    scope_kind: Option<String>,
    scope_ref: Option<String>,
    epoch: Option<u64>,
    coverage: Option<String>,
    agent_id: Option<String>,
    bytes: Vec<u8>,
    digest: String,
    expiry: i64,
    consumed: bool,
    flow_id: Option<String>,
    flow_version: Option<u64>,
    flow_code_hash: Option<String>,
    flow_install_id: Option<String>,
    methods: Option<String>,
    /// The computer whose request this is, `''` for this vault's own. Each grant the
    /// request's approval creates records the same asker.
    asking_member: String,
    local_use: Option<String>,
    sudo_start_id: Option<String>,
    flow_destination: Option<String>,
}

enum ItemMode<'a, 'tx> {
    Write(&'a rusqlite::Transaction<'tx>),
    Preview(&'a mut Option<DesktopSecretItem>),
}

fn delete_statement(
    id: &str,
    member: &str,
    name: &str,
    kind: &str,
    incarnation: &str,
    expiry: i64,
    items: Option<&[SyncResolveCandidate]>,
) -> Value {
    let mut statement = agent_secret::delete_statement(id, member, name, kind, incarnation, expiry);
    if let Some(items) = items {
        statement["v"] = json!(agent_secret::SYNC_DELETE_STATEMENT_TAG);
        statement["items"] = json!(items);
        statement["all_computers"] = json!(true);
    }
    statement
}

fn desktop_use_item(pending: &Pending, owner: &str) -> DesktopSecretItem {
    DesktopSecretItem::Use {
        name: pending.name.clone(),
        who: Asker::new(pending.agent_id.as_deref(), owner),
        workers: pending.coverage.as_deref() == Some("agent_and_workers"),
        sign_in_sites: Vec::new(),
    }
}

impl<'a, 'tx> ItemMode<'a, 'tx> {
    fn writer(
        self,
        item: impl FnOnce() -> rusqlite::Result<DesktopSecretItem>,
    ) -> rusqlite::Result<Option<&'a rusqlite::Transaction<'tx>>> {
        match self {
            Self::Write(tx) => Ok(Some(tx)),
            Self::Preview(slot) => {
                *slot = Some(item()?);
                Ok(None)
            }
        }
    }
}

fn approval_reply(
    conn: &rusqlite::Connection,
    hash: &str,
    fingerprint: &str,
    delete: bool,
    now: i64,
) -> rusqlite::Result<Option<Value>> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT reply FROM secret_approval_replies WHERE envelope_sha256=?1 AND fingerprint=?2 AND delete_op=?3 AND expires_at_ms>?4",
            rusqlite::params![hash, fingerprint, delete, now],
            |r| r.get(0),
        )
        .optional()?;
    stored
        .map(|body| {
            serde_json::from_str(&body)
                .map_err(|_| rusqlite_err("stored approval reply is unreadable"))
        })
        .transpose()
}

/// The kept reply to exactly these approval bytes on the route of `fingerprint`.
pub(super) fn kept_reply(
    conn: &rusqlite::Connection,
    bytes: &[u8],
    fingerprint: &str,
    now: i64,
) -> rusqlite::Result<Option<Value>> {
    approval_reply(
        conn,
        &phone::hex(&payload_hash(bytes)),
        fingerprint,
        false,
        now,
    )
}

/// When the stored requests that an envelope names end, whichever table holds them. Read it
/// before applying the envelope: a delete removes its own request row.
pub(super) fn request_expiries(
    conn: &rusqlite::Connection,
    envelope: &ApprovalEnvelope,
) -> rusqlite::Result<Vec<i64>> {
    let mut statement = conn.prepare(
        "SELECT request_expires_at_ms FROM secret_pending_requests WHERE request_id=?1
         UNION ALL SELECT request_expires_at_ms FROM flow_entry_requests WHERE request_id=?1
         UNION ALL SELECT request_expires_at_ms FROM secret_filed_requests WHERE request_id=?1",
    )?;
    let mut expiries = Vec::with_capacity(envelope.items.len());
    for item in &envelope.items {
        for expiry in statement.query_map([&item.request_id], |r| r.get(0))? {
            expiries.push(expiry?);
        }
    }
    Ok(expiries)
}

/// Below every shared permission while the fleet is paused. Approvals' contract gives these
/// words for a module that holds a request back instead of asking the person.
const CATCHING_UP: &str = "Doesn't count yet: this computer is still catching up with your \
                           other computers. Until then, requests wait.";

/// Below each permission paused because this computer was removed from the account.
const COMPUTER_REMOVED: &str = "Doesn't count: it was given for a CortexKit account that this \
                                computer isn't in any more.";

impl EncryptedStore {
    /// The caller must enforce provider admission; this method reads metadata only.
    pub fn secret_permissions_list(
        &self,
        agent_id: Option<&str>,
        now: i64,
    ) -> Result<Value, SecretError> {
        self.store
            .with_conn(|conn| {
                let read = conn.unchecked_transaction()?;
                let grants = self.permission_rows_in_tx(&read, agent_id, now)?;
                Ok(json!({"grants":grants}))
            })
            .map_err(|_| SecretError::StoreError)
    }

    pub(super) fn permission_rows_in_tx(
        &self,
        conn: &rusqlite::Transaction<'_>,
        agent_id: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<Vec<Value>> {
        let sign_in = crate::store::fleet_records::secrets::grant_sign_in_column(conn)?;
        let mut stmt = conn.prepare(&format!("SELECT g.grant_id,g.agent_id,g.scope_kind,g.scope_ref,s.name,s.kind,s.host,s.path_prefix,s.origin,g.duration,g.expires_at_ms,g.granted_at_ms,g.card_ref,s.location,s.scope_json,{sign_in},g.covered,g.settlement_destination FROM secret_grants g JOIN agent_secrets s ON s.incarnation=g.incarnation AND s.name=g.secret_name WHERE g.local_use IS NULL AND (g.duration='permanent' OR g.expires_at_ms>?1) AND (?2 IS NULL OR g.agent_id=?2) ORDER BY g.grant_id"))?;
        let rows = stmt.query_map(rusqlite::params![now,agent_id],|r| {
                let name: String = r.get(4)?;
                let kind: String = r.get(5)?;
                let raw: Option<String> = r.get(14)?;
                let sign_in = kind == "site_login" && r.get(15)?;
                let covered = crate::store::secret_coverage::covered_column(r, 16)?;
                let signed: Option<String> = r.get(17)?;
                let (label, covers) = reviewed_permission(conn, &name, covered.as_deref(), signed.as_deref(), sign_in)?;
                let label = if let Some(label) = label {
                    label
                } else if sign_in {
                    let sites = match &raw {
                        Some(raw) => SecretScope::from_scope_json(&kind, None, raw)
                            .map_err(|_| rusqlite_err("invalid stored secret scope"))?
                            .sites()
                            .to_vec(),
                        None => vec![r.get(8)?],
                    };
                    agent_secret::sign_in_label(&name, &sites)
                } else if let Some(raw) = raw {
                    let location: Option<String> = r.get(13)?;
                    extended_permission_scope_label(&name, &kind, location.as_deref(), &raw, false)?
                } else if kind == "agent_api_key" {
                    let (host, prefix): (String, Option<String>) = (r.get(6)?, r.get(7)?);
                    format!("use {name} on {}", agent_secret::shown_address(&host, None, prefix.as_deref()))
                } else {
                    format!("fill {name} on {}",r.get::<_,String>(8)?)
                };
                let scope_kind: String = r.get(2)?;
                let mut row = json!({"id":r.get::<_,String>(0)?,"holder":{"kind":if scope_kind=="head" {"agent"}else{"worker"},"scope_ref":r.get::<_,String>(3)?},"module":"claustrum","subject_label":name,"scope":if kind=="agent_api_key" {"api_key"}else{"site_login"},"scope_label":label,"granted_at_ms":r.get::<_,i64>(11)?});
                if let Some(agent) = r.get::<_,Option<String>>(1)? { row["agent_id"]=json!(agent);row["holder"]["agent_id"]=json!(agent); }
                if r.get::<_,String>(9)? != "permanent" { row["expires_at_ms"]=json!(r.get::<_,i64>(10)?); }
                if let Some(card) = r.get::<_,Option<String>>(12)? { row["card_ref"]=json!(card); }
                if let Some(covers) = covers { row["covers"] = covers; }
                Ok(row)
            })?.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut grants = rows;
        let mut programs = local_permission_rows(conn, agent_id, now)?;
        let records = super::super::fleet_records::FleetRecordTransaction::for_read(conn, self);
        let removed = records.computer_was_removed()?;
        // Only temporary secret and local program approvals pause with fleet grants.
        // The module and plugin permissions added below have their own rules.
        if removed && records.permission_mode_is_fleet()? {
            for row in grants.iter_mut().chain(&mut programs) {
                if row.get("expires_at_ms").is_some() {
                    row["problem"] = json!({"reason":"computer_removed", "text":COMPUTER_REMOVED});
                }
            }
        }
        // Flow grants belong to an installed flow version, not to an agent, so an
        // agent-filtered listing never contains one.
        if agent_id.is_none() {
            grants.extend(flow_permission_rows(conn)?);
            // Credential grants are appended after the secret and flow rows and
            // sorted by id among themselves, so the secret and flow rows keep the
            // order they had before credential grants were listed.
            let mut credential_rows = credential_permissions::permission_rows(conn)?;
            credential_rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
            grants.extend(credential_rows);
            grants.extend(super::super::flow_entry_release::entry_permission_rows(
                conn,
            )?);
        }
        grants.extend(programs);
        let now_ms = u64::try_from(now).unwrap_or_default();
        // Bot and secret fleet rows share the `fleet:` id space and list together,
        // sorted by id. Bot rows alone come out in the order they always had.
        let mut fleet_rows =
            crate::fleet_record_guard::fleet_permission_rows(&records, agent_id, now_ms)?;
        fleet_rows.extend(crate::fleet_record_guard::fleet_secret_permission_rows(
            &records, agent_id, now_ms,
        )?);
        fleet_rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        // Catching up doesn't help a removed computer, so its removal is what to say.
        let problem = if removed {
            Some(json!({"reason": "computer_removed", "text": COMPUTER_REMOVED}))
        } else if records.fleet_is_paused(&records.current_fleet()?)? {
            Some(json!({"reason": "catching_up", "text": CATCHING_UP}))
        } else {
            None
        };
        if let Some(problem) = problem {
            for row in &mut fleet_rows {
                row["problem"] = problem.clone();
            }
        }
        grants.extend(fleet_rows);
        Ok(grants)
    }

    /// Shared sink for admitted provider callers; the actor is supplied by the route boundary.
    pub fn secret_permissions_revoke(
        &self,
        id: &str,
        actor: &str,
        now: i64,
    ) -> Result<Value, SecretError> {
        self.secret_permissions_revoke_on_machine(id, actor, now, None)
    }

    /// Fleet rows bind their revoke intent to the daemon's authenticated machine ID.
    pub fn secret_permissions_revoke_on_machine(
        &self,
        id: &str,
        actor: &str,
        now: i64,
        machine: Option<&str>,
    ) -> Result<Value, SecretError> {
        if crate::fleet_record_guard::is_fleet_permission_id(id) {
            // A secret row takes the signed secret removal; any other `fleet:` id is a bot
            // row, revoked exactly as before.
            if let Some(reply) = self
                .fenced_write(|tx| self.revoke_fleet_secret_row_tx(tx, id, actor, now, machine))
                .map_err(|_| SecretError::StoreError)?
            {
                return reply;
            }
            let ended = self
                .with_fleet_record_transaction_at(
                    || u64::try_from(now).unwrap_or_default(),
                    |tx, now| tx.revoke_local_fleet_row(id, machine, now),
                )
                .map_err(|_| SecretError::StoreError)?;
            return Ok(match ended {
                None => json!({"outcome":"not_found"}),
                Some(ids) if ids.is_empty() => json!({"outcome":"revoked"}),
                Some(ids) => json!({"outcome":"revoked", "ended":ids}),
            });
        }
        self.fenced_write(|tx| self.revoke_grant_tx(tx, id, actor, now, machine, None))
            .map_err(|_| SecretError::StoreError)?
    }

    pub(super) fn secret_delete_request_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        name: &str,
        now: i64,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        let member = match phone::self_member(tx) {
            Ok(m) => m,
            Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
            Err(e) => return Ok(Err(e)),
        };
        let secret: Option<(String, String)> = tx
            .query_row(
                "SELECT kind,incarnation FROM agent_secrets WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((kind, incarnation)) = secret else {
            return Ok(Err(SecretError::NotFound));
        };
        // A synced name whose versions disagree is refused before a statement is
        // issued, on every carrier that asks for one. The answer to an earlier
        // statement still checks again, since values can diverge in between.
        let items = match self.secret_sync_items_from_snapshot(tx, name)? {
            None => None,
            Some(Ok(items)) => Some(items),
            Some(Err(StoreOpError::SyncUpdateNeeded)) => {
                return Ok(Err(SecretError::SyncUpdateNeeded))
            }
            Some(Err(_)) => return Ok(Err(SecretError::SyncConflictUnresolved)),
        };
        tx.execute("DELETE FROM secret_pending_requests WHERE consumed!=0 OR request_expires_at_ms<=?1 OR member_id!=?2",rusqlite::params![now,member])?;
        // Keep earlier statements until expiration so a signed stale request
        // still identifies the name and refuses the entire delete batch.
        let prior = {
            let mut query = tx.prepare("SELECT request_id,statement_bytes,request_expires_at_ms FROM secret_pending_requests WHERE request_kind='delete' AND incarnation=?1 ORDER BY request_expires_at_ms DESC, request_id DESC")?;
            let mut rows = query.query([&incarnation])?;
            let mut prior = None;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let bytes: Vec<u8> = row.get(1)?;
                let expiry = row.get(2)?;
                let current = delete_statement(
                    &id,
                    &member,
                    name,
                    &kind,
                    &incarnation,
                    expiry,
                    items.as_deref(),
                );
                if serde_json::from_slice::<Value>(&bytes).ok().as_ref() == Some(&current) {
                    prior = Some((id, bytes, expiry));
                    break;
                }
            }
            prior
        };
        let (id, bytes, expiry) = if let Some(prior) = prior {
            prior
        } else {
            let id = agent_secret::request_id(now)
                .map_err(|_| rusqlite_err("request id generation failed"))?;
            let expiry = now + SECRET_PENDING_LIFETIME_LIMIT_MS;
            let statement = delete_statement(
                &id,
                &member,
                name,
                &kind,
                &incarnation,
                expiry,
                items.as_deref(),
            );
            let bytes = serde_json::to_vec(&statement)
                .map_err(|_| rusqlite_err("statement encoding failed"))?;
            let digest = phone::hex(&payload_hash(&bytes));
            tx.execute("INSERT INTO secret_pending_requests (request_id,request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms) VALUES (?1,'delete',?2,?3,?4,?5,?6,?7)",rusqlite::params![id,name,incarnation,member,bytes,digest,expiry])?;
            (id, bytes, expiry)
        };
        Ok(Ok(
            json!({"status":"approval_required","request_id":id,"statement_b64url":URL_SAFE_NO_PAD.encode(bytes),"expires_at_ms":expiry}),
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn secret_approval_tx(
        &self,
        tx: &rusqlite::Transaction<'_>,
        fingerprint: &str,
        authority: super::desktop::ApprovalAuthority<'_>,
        bytes: &[u8],
        card_ref: Option<&str>,
        delete: bool,
        now: i64,
    ) -> rusqlite::Result<Result<Value, SecretError>> {
        let envelope = match authority.secret(bytes, fingerprint) {
            Ok(e) => e,
            Err(e) => return Ok(Err(e)),
        };
        let member = match phone::self_member(tx) {
            Ok(m) => Some(m),
            Err(SecretError::StoreError) => return Err(rusqlite_err("member lookup failed")),
            Err(_) => None,
        };
        let hash = phone::hex(&payload_hash(bytes));
        let single_entry = !delete && has_single_entry_request(tx, &envelope)?;
        let fleet_signature = match authority {
            super::desktop::ApprovalAuthority::FleetDevice { signature, .. }
            | super::desktop::ApprovalAuthority::ThisComputer { signature, .. } => Some(signature),
            _ => None,
        };
        let paired_batch = !delete
            && envelope.items.len() > 1
            && (fleet_signature.is_some()
                || matches!(authority, super::desktop::ApprovalAuthority::Paired { .. }));
        // An exact resend answers with the first reply: its requests are consumed,
        // so re-running the items would hide grants that already exist. A paired
        // device's signature was checked before consulting replies. A fleet device's envelope is only parsed so far;
        // its resend still reads back only a reply committed for the same envelope bytes
        // and the same authenticated route, before any mode check, so an outcome
        // committed before the switch stays readable. Replies retain the route's
        // fingerprint.
        // The lookup comes before the issue window, which limits only new envelopes: a
        // kept reply can outlive the window, up to the end of the requests it answered.
        if !single_entry {
            tx.execute(
                "DELETE FROM secret_approval_replies WHERE expires_at_ms<=?1",
                [now],
            )?;
        }
        let issued_at_ms = envelope.issued_at_ms as i64;
        let in_window = now.abs_diff(issued_at_ms) <= SECRET_ISSUE_SKEW_LIMIT_MS as u64;
        // A fleet signature is not checked yet, so after the window a device whose signing
        // key was withdrawn gets the ordinary refusal instead of the kept reply.
        let withheld = !in_window
            && fleet_signature.is_some()
            && fleet::signing_key_withdrawn(tx, &envelope.device_fingerprint)?;
        if !withheld {
            if let Some(reply) = approval_reply(tx, &hash, fingerprint, delete, now)? {
                return Ok(Ok(reply));
            }
        }
        let latest_request_expiry = request_expiries(tx, &envelope)?.into_iter().max();
        // Delete envelopes stay on the per-vault registered key and take no fleet checks. Only
        // a fleet vault's own commit chooses the fleet authority, in this transaction.
        let fleet = !delete && crate::store::fleet_records::secrets::permission_mode_is_fleet(tx)?;
        if fleet_signature.is_some() && !fleet {
            return Ok(Err(SecretError::ApprovalInvalid));
        }
        let actor = authority.actor(fingerprint);
        // Only replies to envelopes whose signature verified, or that carry no signature
        // by design, answer a later exact resend.
        let mut verified = fleet_signature.is_none();
        let reply = 'reply: {
            // A v3 delete item must stand alone, classified from its stored request row
            // before expiry, consumption or any per-item sync check. Like every per-item
            // refusal below, it keeps this route's reply bookkeeping.
            if envelope_has_mixed_or_multiple_v3(tx, &envelope)? {
                break 'reply refused_all(&envelope, "approval_invalid");
            }
            if fleet {
                let signed = fleet_signature.map(|signature| (bytes, signature));
                match fleet::envelope_check(
                    tx,
                    &envelope,
                    member.as_deref(),
                    signed,
                    &mut verified,
                )? {
                    Ok(()) => {}
                    Err(fleet::Refusal::Error(error)) => return Ok(Err(error)),
                    Err(fleet::Refusal::Code(code)) => break 'reply refused_all(&envelope, code),
                }
                // An envelope commits all its items or none.
                tx.execute_batch("SAVEPOINT secret_fleet_envelope")?;
            }
            if delete {
                // Validate every reviewed set before applying any item in the batch.
                for item in &envelope.items {
                    let mut sync_refusal = None;
                    self.secret_approval_item_tx(
                        tx,
                        ItemMode::Preview(&mut None),
                        item,
                        &envelope,
                        member.as_deref(),
                        &hash,
                        &actor,
                        None,
                        true,
                        now,
                        &mut sync_refusal,
                    )?;
                    if let Some(refusal) = sync_refusal {
                        return Ok(Err(refusal));
                    }
                }
            }
            let mut results = Vec::with_capacity(envelope.items.len());
            for item in &envelope.items {
                if fleet && is_fleet_card(tx, &item.request_id)? {
                    let checked =
                        super::fleet_agent_cards::CardItem::check(tx, item, &envelope, now)?;
                    let code = match checked {
                        Some(card)
                            if card.local_program() && !phone::local_programs_enabled(tx) =>
                        {
                            "secret_local_programs_disabled"
                        }
                        Some(card)
                            if self.claim_fleet_card(
                                tx, &card, card_ref, &actor, &envelope, bytes, now,
                            )? =>
                        {
                            results.push(json!({"request_id":item.request_id,"outcome":"granted"}));
                            continue;
                        }
                        _ => "approval_invalid",
                    };
                    results.push(
                        json!({"request_id":item.request_id,"outcome":"refused","code":code}),
                    );
                    continue;
                }
                if single_entry || (paired_batch && has_entry_request(tx, item)?) {
                    let checked = match self.check_entry_approval(
                        tx,
                        &envelope,
                        item,
                        member.as_deref(),
                        PROVIDER_CATALOG,
                        now,
                    )? {
                        Ok(checked) => checked.check_fleet_fence(self, tx, now)?,
                        Err(error) => Err(error),
                    };
                    match checked {
                        Ok(checked) => {
                            checked.apply(tx, &self.audit_key, &hash, &actor, card_ref, now)?;
                            results.push(json!({"request_id":item.request_id,"outcome":"granted"}));
                        }
                        Err(error) => {
                            // Keep the existing whole-reply domain errors for a single entry.
                            if single_entry && error.approval_item_code().is_none() {
                                if fleet {
                                    tx.execute_batch("RELEASE secret_fleet_envelope")?;
                                }
                                return Ok(Ok(error.body()));
                            }
                            let body = error.body();
                            let code = body["error"]["code"]
                                .as_str()
                                .ok_or_else(|| rusqlite_err("missing flow entry refusal code"))?;
                            results.push(
                            json!({"request_id":item.request_id,"outcome":"refused","code":code}),
                        );
                        }
                    }
                    continue;
                }
                let local_item: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM secret_pending_requests WHERE request_id=?1 AND local_use IS NOT NULL)", [&item.request_id], |r| r.get(0))?;
                if local_item && !phone::local_programs_enabled(tx) {
                    results.push(json!({"request_id":item.request_id,"outcome":"refused","code":"secret_local_programs_disabled"}));
                    continue;
                }
                let accepted = self.secret_approval_item_tx(
                    tx,
                    ItemMode::Write(tx),
                    item,
                    &envelope,
                    member.as_deref(),
                    &hash,
                    &actor,
                    card_ref,
                    delete,
                    now,
                    &mut None,
                )?;
                if accepted {
                    results.push(json!({"request_id":item.request_id,"outcome":"granted"}));
                } else {
                    results.push(json!({"request_id":item.request_id,"outcome":"refused","code":"approval_invalid"}));
                }
            }
            if fleet {
                if let Some(code) = first_refusal(&results) {
                    tx.execute_batch(
                        "ROLLBACK TO secret_fleet_envelope; RELEASE secret_fleet_envelope",
                    )?;
                    break 'reply refused_all(&envelope, &code);
                }
                tx.execute_batch("RELEASE secret_fleet_envelope")?;
            }
            json!({"results":results})
        };
        // An approver whose reply was lost may resend only much later, so a reply that granted
        // something outlives every request the envelope names. Each such envelope used up a
        // request, which bounds the long-lived rows. Any other reply is
        // kept only for the issue window: its approver could otherwise add rows without end by
        // signing new envelopes that name one live request.
        if in_window && verified {
            if single_entry {
                tx.execute(
                    "DELETE FROM secret_approval_replies WHERE expires_at_ms<=?1",
                    [now],
                )?;
            }
            let window_end = issued_at_ms.saturating_add(SECRET_ISSUE_SKEW_LIMIT_MS);
            let granted = reply["results"]
                .as_array()
                .is_some_and(|results| results.iter().any(|item| item["outcome"] == "granted"));
            let expires_at_ms =
                latest_request_expiry
                    .filter(|_| granted)
                    .map_or(window_end, |expiry| {
                        expiry
                            .saturating_add(GRANTED_REPLY_KEPT_LIMIT_MS)
                            .max(window_end)
                    });
            tx.execute(
                "INSERT INTO secret_approval_replies (envelope_sha256,fingerprint,delete_op,reply,expires_at_ms) VALUES (?1,?2,?3,?4,?5)",
                rusqlite::params![hash, fingerprint, delete, reply.to_string(), expires_at_ms],
            )?;
        }
        Ok(Ok(reply))
    }

    pub(super) fn secret_desktop_preview(
        &self,
        conn: &rusqlite::Transaction<'_>,
        fingerprint: &str,
        authority: desktop::ApprovalAuthority<'_>,
        bytes: &[u8],
        delete: bool,
        now: i64,
    ) -> rusqlite::Result<Result<DesktopPreview, SecretError>> {
        let envelope = match authority.secret(bytes, fingerprint) {
            Ok(envelope) => envelope,
            Err(error) => return Ok(Err(error)),
        };
        let member = match phone::self_member(conn) {
            Ok(member) => member,
            Err(error) => return Ok(Err(error)),
        };
        let hash = phone::hex(&payload_hash(bytes));
        if let Some(reply) = approval_reply(conn, &hash, fingerprint, delete, now)? {
            return Ok(Ok(DesktopPreview::Replay(reply)));
        }
        // A v3 delete item must stand alone, classified from its stored request row before
        // expiry, consumption or per-item sync checks. Desktop previews store nothing.
        if envelope_has_mixed_or_multiple_v3(conn, &envelope)? {
            return Ok(Ok(DesktopPreview::Reply(refused_all(
                &envelope,
                "approval_invalid",
            ))));
        }
        if let [item] = envelope.items.as_slice() {
            if pending_row_is_v3(conn, &item.request_id)? {
                return match self
                    .check_v3_delete_item_preview(conn, item, &envelope, delete, &member, now)?
                {
                    Ok(target) => {
                        let text =
                            elsewhere_delete_question(target.name(), target.computer(), None);
                        Ok(Ok(DesktopPreview::Summary {
                            text,
                            card: Some(SecretCard {
                                items: Vec::new(),
                                duration: envelope.duration.clone(),
                                elsewhere: Some(target),
                            }),
                        }))
                    }
                    Err(SecretError::ApprovalInvalid) => Ok(Ok(DesktopPreview::Reply(
                        refused_all(&envelope, "approval_invalid"),
                    ))),
                    Err(error) => Ok(Err(error)),
                };
            }
        }
        let fleet =
            !delete && crate::store::fleet_records::secrets::permission_mode_is_fleet(conn)?;
        if fleet {
            // The local trusted Desktop signs nothing, so its commit skips only the key book.
            match fleet::envelope_check(conn, &envelope, Some(&member), None, &mut false)? {
                Ok(()) => {}
                Err(fleet::Refusal::Error(error)) => return Ok(Err(error)),
                Err(fleet::Refusal::Code(code)) => {
                    return Ok(Ok(DesktopPreview::Reply(refused_all(&envelope, code))));
                }
            }
        }
        match envelope.items.as_slice() {
            [item] if !delete && has_entry_request(conn, item)? => {
                return Ok(Ok(
                    match self.check_entry_approval(
                        conn,
                        &envelope,
                        item,
                        Some(&member),
                        PROVIDER_CATALOG,
                        now,
                    )? {
                        Ok(checked) => DesktopPreview::summary(checked.summary()),
                        Err(error) => DesktopPreview::Reply(match error.approval_item_code() {
                            Some(code) => refused_all(&envelope, code),
                            None => error.body(),
                        }),
                    },
                ));
            }
            _ => {}
        }
        let mut items = Vec::with_capacity(envelope.items.len());
        let mut refusals = Vec::with_capacity(envelope.items.len());
        let mut first_failure = None;
        for item in &envelope.items {
            if fleet && is_fleet_card(conn, &item.request_id)? {
                let checked =
                    super::fleet_agent_cards::CardItem::check(conn, item, &envelope, now)?;
                match checked {
                    Some(card) if card.local_program() && !phone::local_programs_enabled(conn) => {
                        first_failure.get_or_insert("secret_local_programs_disabled");
                    }
                    Some(card) if card.approval_live(self, conn, now)? => {
                        items.push(DesktopSecretItem::Use {
                            name: card.name().to_owned(),
                            who: card.who(),
                            // Only a signed permission record covers workers, never this answer.
                            workers: false,
                            sign_in_sites: card.sign_in_sites(),
                        })
                    }
                    _ => {
                        first_failure.get_or_insert("approval_invalid");
                    }
                }
                continue;
            }
            let local_disabled = !phone::local_programs_enabled(conn)
                && conn.query_row("SELECT EXISTS(SELECT 1 FROM secret_pending_requests WHERE request_id=?1 AND local_use IS NOT NULL)", [&item.request_id], |r| r.get::<_, bool>(0))?;
            let mut display = None;
            let mut sync_refusal = None;
            if !local_disabled {
                self.secret_approval_item_tx(
                    conn,
                    ItemMode::Preview(&mut display),
                    item,
                    &envelope,
                    Some(&member),
                    &hash,
                    "",
                    None,
                    delete,
                    now,
                    &mut sync_refusal,
                )?;
            }
            if let Some(refusal) = sync_refusal {
                return Ok(Err(refusal));
            }
            let code = if local_disabled {
                "secret_local_programs_disabled"
            } else {
                "approval_invalid"
            };
            if display.is_none() {
                first_failure.get_or_insert(code);
            }
            items.extend(display);
            refusals.push(json!({"request_id":item.request_id,"outcome":"refused","code":code}));
        }
        if items.len() != envelope.items.len() {
            // A fleet envelope commits all its items or none, so its refusal names every item.
            let reply = match first_failure.filter(|_| fleet) {
                Some(code) => refused_all(&envelope, code),
                None => json!({ "results": refusals }),
            };
            return Ok(Ok(DesktopPreview::Reply(reply)));
        }
        let card = SecretCard {
            items,
            duration: envelope.duration,
            elsewhere: None,
        };
        Ok(Ok(DesktopPreview::Summary {
            text: card.sentence(&|_| None),
            card: Some(card),
        }))
    }

    /// Validate one v3 elsewhere-delete item for the desktop confirmation prompt without
    /// writing anything. `Err(ApprovalInvalid)` is a per-item `approval_invalid` refusal;
    /// `Err(NotFound | SyncUpdateNeeded)` is a whole-reply domain refusal. The write-side
    /// deletion is separate and never runs from this preview.
    fn check_v3_delete_item_preview(
        &self,
        conn: &rusqlite::Connection,
        item: &ApprovalItem,
        e: &ApprovalEnvelope,
        delete: bool,
        member: &str,
        now: i64,
    ) -> rusqlite::Result<Result<ElsewhereDeleteTarget, SecretError>> {
        type Row = (
            String,         // request_kind
            String,         // secret_name
            String,         // incarnation (address binding)
            String,         // member_id
            Vec<u8>,        // statement_bytes
            String,         // statement_sha256
            i64,            // request_expires_at_ms
            bool,           // consumed
            String,         // asking_member_id
            Option<String>, // flow_id
            Option<String>, // local_use
        );
        let pending: Option<Row> = conn
            .query_row(
                "SELECT request_kind,secret_name,incarnation,member_id,statement_bytes,statement_sha256,request_expires_at_ms,consumed,asking_member_id,flow_id,local_use FROM secret_pending_requests WHERE request_id=?1",
                [&item.request_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            kind,
            name,
            incarnation,
            row_member,
            bytes,
            digest,
            expiry,
            consumed,
            asking_member,
            flow_id,
            local_use,
        )) = pending
        else {
            return Ok(Err(SecretError::ApprovalInvalid));
        };
        let Ok(statement) = DeleteStatementV3::decode(&bytes) else {
            return Ok(Err(SecretError::ApprovalInvalid));
        };
        let Some(binding) = ElsewhereDeleteBinding::from_address(&incarnation) else {
            return Ok(Err(SecretError::ApprovalInvalid));
        };
        // A flow row is never a v3 delete request. Compare row expiry with the decoded
        // statement before any timing arithmetic uses that expiry.
        if flow_id.is_some() || local_use.is_some() || statement.request_expires_at_ms() != expiry {
            return Ok(Err(SecretError::ApprovalInvalid));
        }
        let issued = e.issued_at_ms as i64;
        let requested = requested_at_ms(&item.request_id, expiry);
        if !delete
            || kind != "delete"
            || e.decision != "delete"
            || e.duration != "none"
            || i64::try_from(e.grant_expires_at_ms).ok() != Some(expiry)
            || consumed
            || now >= expiry
            || digest != item.statement_sha256
            || phone::hex(&payload_hash(&bytes)) != digest
            || issued < requested - SECRET_ISSUE_SKEW_LIMIT_MS
            || issued >= expiry
            || now.abs_diff(issued) > SECRET_ISSUE_SKEW_LIMIT_MS as u64
            || member != row_member
            || statement.member_id() != row_member
            || statement.request_id() != item.request_id
            || !asking_member.is_empty()
            || binding.name() != name
            || binding.name() != statement.name()
        {
            return Ok(Err(SecretError::ApprovalInvalid));
        }
        let reviewed: Vec<SyncResolveCandidate> = statement
            .items()
            .iter()
            .map(|item| SyncResolveCandidate {
                item_id: item.item_id.clone(),
                version: item.version,
            })
            .collect();
        if let Err(error) = check_pinned_elsewhere_domain(
            conn,
            &self.key,
            &binding,
            statement.computer(),
            &reviewed,
        )? {
            return Ok(Err(error));
        }
        Ok(
            match ElsewhereDeleteTarget::from_binding(binding, statement.computer(), &reviewed) {
                Some(target) => Ok(target),
                None => Err(SecretError::ApprovalInvalid),
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn secret_approval_item_tx(
        &self,
        conn: &rusqlite::Transaction<'_>,
        mode: ItemMode<'_, '_>,
        item: &ApprovalItem,
        e: &ApprovalEnvelope,
        member: Option<&str>,
        envelope_hash: &str,
        actor: &str,
        card_ref: Option<&str>,
        delete: bool,
        now: i64,
        sync_refusal: &mut Option<SecretError>,
    ) -> rusqlite::Result<bool> {
        let pending = conn.query_row("SELECT request_kind,secret_name,incarnation,member_id,mapped_owner,mapped_kind,mapped_ref,mapped_epoch,coverage,agent_id,statement_bytes,statement_sha256,request_expires_at_ms,consumed,flow_id,flow_version,flow_code_hash,flow_install_id,methods,asking_member_id,local_use,sudo_start_id,flow_destination FROM secret_pending_requests WHERE request_id=?1",[&item.request_id],|r| Ok(Pending {kind:r.get(0)?,name:r.get(1)?,incarnation:r.get(2)?,member:r.get(3)?,owner:r.get(4)?,scope_kind:r.get(5)?,scope_ref:r.get(6)?,epoch:super::get_sql_optional_uint(r, 7)?,coverage:r.get(8)?,agent_id:r.get(9)?,bytes:r.get(10)?,digest:r.get(11)?,expiry:r.get(12)?,consumed:r.get(13)?,flow_id:r.get(14)?,flow_version:super::get_sql_optional_uint(r, 15)?,flow_code_hash:r.get(16)?,flow_install_id:r.get(17)?,methods:r.get(18)?,asking_member:r.get(19)?,local_use:r.get(20)?,sudo_start_id:r.get(21)?,flow_destination:r.get(22)?})).optional()?;
        let Some(p) = pending else {
            return Ok(false);
        };
        let issued = e.issued_at_ms as i64;
        let requested = if p.flow_id.is_some() {
            p.expiry - FLOW_SECRET_PENDING_LIFETIME_LIMIT_MS
        } else {
            requested_at_ms(&item.request_id, p.expiry)
        };
        let statement: Value = match serde_json::from_slice(&p.bytes) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        // The legacy commit path cannot create agent or local-program grants after the switch.
        // Connection, flow and delete statements do not bind the secret-use mode.
        if let Some(statement_mode) = agent_secret::use_statement_mode(&statement) {
            if statement_mode != agent_secret::UseStatementMode::Forwarded
                || crate::store::fleet_records::secrets::permission_mode_is_fleet(conn)?
            {
                return Ok(false);
            }
        }
        if p.consumed
            || now >= p.expiry
            || p.digest != item.statement_sha256
            || phone::hex(&payload_hash(&p.bytes)) != p.digest
            || issued < requested - SECRET_ISSUE_SKEW_LIMIT_MS
            || issued >= p.expiry
            || now.abs_diff(issued) > SECRET_ISSUE_SKEW_LIMIT_MS as u64
            || member != Some(p.member.as_str())
            || statement["member_id"] != p.member
            || statement["request_id"] != item.request_id
            || statement["request_expires_at_ms"] != p.expiry
            || p.kind != if delete { "delete" } else { "approve" }
            || e.decision != if delete { "delete" } else { "allow" }
        {
            return Ok(false);
        }
        // The common checks above bind the member, request and expiry. A v3 row
        // binds the name to a machine address instead of a local incarnation.
        let v3_target = if statement["v"] == agent_secret::DELETE_STATEMENT_V3 {
            let (Ok(v3), Some(binding)) = (
                DeleteStatementV3::decode(&p.bytes),
                ElsewhereDeleteBinding::from_address(&p.incarnation),
            ) else {
                return Ok(false);
            };
            if !delete
                || p.flow_id.is_some()
                || p.local_use.is_some()
                || !p.asking_member.is_empty()
                || binding.name() != p.name
                || v3.name() != p.name
            {
                return Ok(false);
            }
            Some((binding, v3))
        } else {
            if p.local_use.is_none()
                && (statement["secret"]["name"] != p.name
                    || statement["secret"]["incarnation"] != p.incarnation)
            {
                return Ok(false);
            }
            None
        };
        // The statement names an asker exactly when the pending request was forwarded.
        // Each branch below checks its exact version after loading the secret's scope.
        {
            let asker_ok = if p.asking_member.is_empty() {
                statement.get("asking_member_id").is_none()
            } else {
                statement.get("asking_member_id").and_then(|v| v.as_str())
                    == Some(p.asking_member.as_str())
            };
            if !asker_ok {
                return Ok(false);
            }
        }
        let expected_expiry = match e.duration.as_str() {
            "once" => issued.checked_add(600_000),
            "hour" => issued.checked_add(3_600_000),
            "session" => issued.checked_add(86_400_000),
            "permanent" | "version" => Some(0),
            "none" if delete => Some(p.expiry),
            _ => None,
        };
        if expected_expiry != Some(e.grant_expires_at_ms as i64) {
            return Ok(false);
        }
        if p.local_use.is_some() {
            return self.secret_local_approval_item_tx(
                conn,
                mode,
                item,
                e,
                &p,
                &statement,
                actor,
                envelope_hash,
                card_ref,
                now,
            );
        }
        // Every delete lasts `none` and names no asker. The end check above also
        // accepts other durations whose end matches, so this guard runs before either
        // delete branch, and a v3 target branches before any local row is loaded.
        if delete && (e.duration != "none" || statement.get("asking_member_id").is_some()) {
            return Ok(false);
        }
        if let Some((binding, v3)) = &v3_target {
            return self.elsewhere_delete_item_tx(
                conn,
                mode,
                item,
                binding,
                v3,
                actor,
                envelope_hash,
                sync_refusal,
            );
        }
        let row = conn.query_row("SELECT kind,state,host,path_prefix,location,origin,envelope,scope_json FROM agent_secrets WHERE name=?1 AND incarnation=?2",rusqlite::params![p.name,p.incarnation], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Vec<u8>>(6)?,r.get::<_,Option<String>>(7)?))).optional()?;
        if delete {
            let items = match statement["v"].as_str() {
                Some("ck-secret-delete-statement/v1") => None,
                Some(agent_secret::SYNC_DELETE_STATEMENT_TAG)
                    if statement["all_computers"] == true =>
                {
                    let Ok(items) = serde_json::from_value::<Vec<SyncResolveCandidate>>(
                        statement["items"].clone(),
                    ) else {
                        return Ok(false);
                    };
                    Some(items)
                }
                _ => return Ok(false),
            };
            // Sync may have replaced the incarnation since the statement was issued.
            // A retained statement identifies the stale item but cannot authorize
            // deleting the replacement or any other secret in the same batch.
            if row.is_none() {
                *sync_refusal = Some(SecretError::NotFound);
                return Ok(false);
            }
            let name = SyncName::Secret(&p.name);
            let review = match &mode {
                ItemMode::Write(tx) => {
                    self.prepare_person_sync_change_tx(tx, name, items.as_deref())
                }
                ItemMode::Preview(_) => {
                    self.check_person_sync_change_tx(conn, name, items.as_deref())
                }
            }?;
            match review {
                Ok(()) => {}
                Err(StoreOpError::SyncChangeStale) => {
                    *sync_refusal = Some(SecretError::NotFound);
                    return Ok(false);
                }
                Err(StoreOpError::SyncChangeOutdated) => {
                    *sync_refusal = Some(SecretError::StatementOutdated);
                    return Ok(false);
                }
                Err(StoreOpError::SyncUpdateNeeded) => {
                    *sync_refusal = Some(SecretError::SyncUpdateNeeded);
                    return Ok(false);
                }
                Err(StoreOpError::SyncConflictUnresolved { .. }) => {
                    *sync_refusal = Some(SecretError::SyncConflictUnresolved);
                    return Ok(false);
                }
                Err(_) => return Err(rusqlite_err("unexpected sync change refusal")),
            }
            let Some(tx) = mode.writer(|| {
                let local: i64 = conn.query_row(
                    "SELECT (SELECT COUNT(*) FROM secret_grants WHERE incarnation=?1 AND (duration='permanent' OR expires_at_ms>?2)) + (SELECT COUNT(*) FROM secret_flow_grants WHERE incarnation=?1)",
                    rusqlite::params![p.incarnation, now],
                    |row| row.get(0),
                )?;
                // Those of this computer only: every other one ends its own when the deletion
                // gets there.
                let fleet = crate::fleet_record_guard::grants_ended_with_secret(
                    &crate::store::fleet_records::FleetRecordTransaction::for_read(conn, self),
                    &p.incarnation,
                    u64::try_from(now).unwrap_or_default(),
                )?;
                let grants = local.saturating_add(i64::try_from(fleet.len()).unwrap_or(i64::MAX));
                Ok(DesktopSecretItem::Delete { name: p.name.clone(), grants, all_computers: items.is_some() })
            })? else {
                return Ok(true);
            };
            let sync = self.sync_local_before_tx(tx, SyncName::Secret(&p.name))?;
            delete_secret_rows_tx(self, tx, &p.name, &p.incarnation, now)?;
            self.sync_local_finish_tx(tx, sync)?;
            envelope_audit(
                tx,
                &self.audit_key,
                AuditOp::SecretDelete,
                &p.name,
                actor,
                envelope_hash,
            )?;
            return Ok(true);
        }
        let Some((kind, state, host, path_prefix, location, origin, blob, scope_json)) = row else {
            return Ok(false);
        };
        if state != "active"
            || !statement["durations"]
                .as_array()
                .is_some_and(|d| d.iter().any(|v| v == &e.duration))
        {
            return Ok(false);
        }
        let flow_item = p.flow_id.is_some()
            || p.flow_version.is_some()
            || p.flow_code_hash.is_some()
            || p.flow_install_id.is_some()
            || p.methods.is_some();
        if !flow_item
            && (e.duration == "version"
                || !matches!(p.scope_kind.as_deref(), Some("head" | "worker"))
                || !matches!(p.coverage.as_deref(), Some("scope" | "agent_and_workers"))
                || (p.coverage.as_deref() == Some("agent_and_workers")
                    && (e.duration != "permanent" || p.scope_kind.as_deref() != Some("head"))))
        {
            return Ok(false);
        }
        let scope = match agent_secret::SecretScope::from_columns(
            &kind,
            host.as_deref(),
            path_prefix.as_deref(),
            location.as_deref(),
            origin.as_deref(),
            scope_json.as_deref(),
        ) {
            Ok(scope) => scope,
            Err(_) => {
                if let ItemMode::Write(tx) = mode {
                    self.approval_quarantine(tx, &p)?;
                }
                return Ok(false);
            }
        };
        if agent_secret::open(&self.key, &p.incarnation, &p.name, &scope, &blob).is_err() {
            if let ItemMode::Write(tx) = mode {
                self.approval_quarantine(tx, &p)?;
            }
            return Ok(false);
        }
        let Ok(reviewed) = agent_secret::SecretScope::from_use(scope.kind(), &statement["use"])
        else {
            return Ok(false);
        };
        let covered = conn.query_row(
            "SELECT covered FROM secret_pending_requests WHERE request_id = ?1",
            [&item.request_id],
            |row| crate::store::secret_coverage::covered_column(row, 0),
        )?;
        if !crate::store::secret_coverage::covers_review(
            conn,
            &p.incarnation,
            &scope,
            &reviewed,
            covered.as_deref(),
        )? {
            return Ok(false);
        }
        if flow_item {
            return self.secret_flow_approval_item_tx(
                mode,
                item,
                e,
                &p,
                &reviewed,
                actor,
                envelope_hash,
                card_ref,
                now,
            );
        }
        let (Some(owner), Some(kind), Some(scope_ref), Some(epoch), Some(coverage)) = (
            p.owner.as_deref(),
            p.scope_kind.as_deref(),
            p.scope_ref.as_deref(),
            p.epoch,
            p.coverage.as_deref(),
        ) else {
            return Ok(false);
        };
        let asking = agent_secret::AskingScope {
            owner: owner.to_owned(),
            kind: kind.to_owned(),
            scope_ref: scope_ref.to_owned(),
            epoch,
        };
        let expected = agent_secret::approval_statement_for_asker(
            &item.request_id,
            &p.member,
            &p.incarnation,
            agent_secret::AgentApprovalSubject {
                name: &p.name,
                scope: &asking,
                coverage,
                agent_id: p.agent_id.as_deref(),
            },
            &reviewed,
            p.expiry,
            &p.asking_member,
        );
        if serde_json::to_vec(&expected).map_err(|_| rusqlite_err("statement encoding failed"))?
            != p.bytes
        {
            return Ok(false);
        }
        let Some(tx) = mode.writer(|| Ok(desktop_use_item(&p, owner)))? else {
            return Ok(true);
        };
        let id = super::next_secret_grant_id(tx, now)?;
        tx.execute(
            "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
            [&item.request_id],
        )?;
        tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id,card_ref,asking_member_id,provenance,settlement_destination,covered) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,'card',?15,?16)",rusqlite::params![id,p.name,p.incarnation,p.owner,p.scope_kind,p.scope_ref,p.coverage,e.duration,super::sql_i64(e.grant_expires_at_ms)?,now,envelope_hash,p.agent_id,card_ref,p.asking_member,reviewed.use_fields().to_string(),covered])?;
        envelope_audit(
            tx,
            &self.audit_key,
            AuditOp::SecretGrantCreate,
            &p.name,
            actor,
            envelope_hash,
        )?;
        Ok(true)
    }

    /// Recheck the reviewed copies in the deletion transaction. A change to the
    /// target or its versions refuses the whole request, with no reply to replay.
    #[allow(clippy::too_many_arguments)]
    fn elsewhere_delete_item_tx(
        &self,
        conn: &rusqlite::Transaction<'_>,
        mode: ItemMode<'_, '_>,
        item: &ApprovalItem,
        binding: &ElsewhereDeleteBinding,
        statement: &DeleteStatementV3,
        actor: &str,
        envelope_hash: &str,
        sync_refusal: &mut Option<SecretError>,
    ) -> rusqlite::Result<bool> {
        let reviewed: Vec<SyncResolveCandidate> = statement
            .items()
            .iter()
            .map(|item| SyncResolveCandidate {
                item_id: item.item_id.clone(),
                version: item.version,
            })
            .collect();
        if let Err(error) = check_pinned_elsewhere_domain(
            conn,
            &self.key,
            binding,
            statement.computer(),
            &reviewed,
        )? {
            *sync_refusal = Some(error);
            return Ok(false);
        }
        let ItemMode::Write(tx) = mode else {
            return Ok(true);
        };
        self.delete_elsewhere_address_tx(
            tx,
            binding,
            actor,
            Some((envelope_hash, &item.request_id)),
        )?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn secret_local_approval_item_tx(
        &self,
        conn: &rusqlite::Connection,
        mode: ItemMode<'_, '_>,
        item: &ApprovalItem,
        e: &ApprovalEnvelope,
        p: &Pending,
        statement: &Value,
        actor: &str,
        envelope_hash: &str,
        card_ref: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<bool> {
        if !phone::local_programs_enabled(conn)
            || e.decision != "allow"
            || p.coverage.as_deref() != Some("scope")
            || !matches!(p.scope_kind.as_deref(), Some("head" | "worker"))
            || p.flow_id.is_some()
        {
            return Ok(false);
        }
        use super::secret_program_use::filing::{claim_program_input, is_program_input_statement};
        if is_program_input_statement(statement) {
            if statement["secret"]["name"] != p.name
                || statement["secret"]["incarnation"] != p.incarnation
                || e.duration != "once"
                || !self.program_input_approval_live(conn, &item.request_id, statement, now)?
            {
                return Ok(false);
            }
            let Some(tx) =
                mode.writer(|| Ok(desktop_use_item(p, p.owner.as_deref().unwrap_or_default())))?
            else {
                return Ok(true);
            };
            claim_program_input(tx, &item.request_id, now)?;
            tx.execute(
                "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
                [&item.request_id],
            )?;
            return Ok(true);
        }
        let mut members: Value =
            match serde_json::from_str(p.local_use.as_deref().expect("local pending")) {
                Ok(v) => v,
                Err(_) => return Ok(false),
            };
        let saved_key = members.as_object_mut().and_then(|v| v.remove("key"));
        let local = match agent_secret::LocalUse::from_value(&members) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        if !local.durations().contains(&e.duration.as_str()) {
            return Ok(false);
        }
        let (Some(owner), Some(kind), Some(scope_ref), Some(epoch)) =
            (&p.owner, &p.scope_kind, &p.scope_ref, p.epoch)
        else {
            return Ok(false);
        };
        let call = agent_secret::SecretUse {
            name: p.name.clone(),
            sender: agent_secret::SecretSender::Aft,
            scope: agent_secret::AskingScope {
                owner: owner.clone(),
                kind: kind.clone(),
                scope_ref: scope_ref.clone(),
                epoch,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: p.agent_id.clone(),
            target: agent_secret::UseTarget::LocalProgram(local.clone()),
        };
        let key_fp = if local.is_ssh() {
            let Some(record) = self.enrolled_ssh(conn, &p.name, &local, None)? else {
                return Ok(false);
            };
            if record.incarnation != p.incarnation
                || saved_key
                    != Some(json!({"credential_id":p.name,"fingerprint":record.fingerprint}))
            {
                return Ok(false);
            }
            Some(record.fingerprint)
        } else {
            if saved_key.is_some() {
                return Ok(false);
            }
            let record = match self.check_secret_use(conn, &call)? {
                Ok(r) => r,
                Err(_) => return Ok(false),
            };
            if record.incarnation != p.incarnation {
                return Ok(false);
            }
            None
        };
        let expected = match agent_secret::local_approval_statement(
            &item.request_id,
            &p.member,
            &p.incarnation,
            &call,
            &local,
            key_fp.as_deref(),
            p.expiry,
            &p.asking_member,
        ) {
            Ok(statement) => statement,
            Err(_) => return Ok(false),
        };
        if *statement != expected {
            return Ok(false);
        }
        let Some(tx) = mode.writer(|| Ok(desktop_use_item(p, owner)))? else {
            return Ok(true);
        };
        let mut granted = if e.duration == "once" {
            local.members()
        } else {
            local.triple()
        };
        if let Some(fp) = key_fp {
            granted["key"] = json!({"credential_id":p.name,"fingerprint":fp});
        }
        let id = super::next_secret_grant_id(tx, now)?;
        tx.execute(
            "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
            [&item.request_id],
        )?;
        tx.execute("INSERT INTO secret_grants (grant_id,secret_name,incarnation,scope_owner,scope_kind,scope_ref,coverage,duration,expires_at_ms,granted_at_ms,envelope_sha256,agent_id,card_ref,asking_member_id,local_use,provenance,sudo_start_id) VALUES (?1,?2,?3,?4,?5,?6,'scope',?7,?8,?9,?10,?11,?12,?13,?14,'card',?15)", rusqlite::params![id,p.name,p.incarnation,p.owner,p.scope_kind,p.scope_ref,e.duration,super::sql_i64(e.grant_expires_at_ms)?,now,envelope_hash,p.agent_id,card_ref,p.asking_member,granted.to_string(),p.sudo_start_id])?;
        envelope_audit(
            tx,
            &self.audit_key,
            AuditOp::SecretGrantCreate,
            &p.name,
            actor,
            envelope_hash,
        )?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    fn secret_flow_approval_item_tx(
        &self,
        mode: ItemMode<'_, '_>,
        item: &ApprovalItem,
        e: &ApprovalEnvelope,
        p: &Pending,
        scope: &agent_secret::SecretScope,
        actor: &str,
        envelope_hash: &str,
        card_ref: Option<&str>,
        now: i64,
    ) -> rusqlite::Result<bool> {
        if e.duration != "version"
            || p.owner.is_some()
            || p.scope_kind.is_some()
            || p.scope_ref.is_some()
            || p.epoch.is_some()
            || p.coverage.is_some()
            || p.agent_id.is_some()
        {
            return Ok(false);
        }
        let (Some(flow_id), Some(version), Some(code_hash), Some(install_id)) = (
            &p.flow_id,
            p.flow_version,
            &p.flow_code_hash,
            &p.flow_install_id,
        ) else {
            return Ok(false);
        };
        let flow = agent_secret::FlowIdentity {
            flow_id: flow_id.clone(),
            version,
            code_hash: code_hash.clone(),
            install_id: install_id.clone(),
        };
        // Extended statements reserve both v3 tags. Forwarded requests also retain
        // the v2 reservations; local requests may still use a v2 tag as their flow id.
        if (!scope.is_flat() && agent_secret::flow_id_is_v3_statement_tag(&flow.flow_id))
            || (!p.asking_member.is_empty()
                && agent_secret::flow_id_is_v2_statement_tag(&flow.flow_id))
        {
            return Ok(false);
        }
        let methods: Option<Vec<String>> =
            match p.methods.as_deref().map(serde_json::from_str).transpose() {
                Ok(methods) => methods,
                Err(_) => return Ok(false),
            };
        if let Some(methods) = &methods {
            if agent_secret::sorted_flow_methods(methods).as_ref() != Ok(methods) {
                return Ok(false);
            }
        }
        let destination = p.flow_destination.as_deref();
        if destination.is_some_and(|destination| {
            !matches!(scope, agent_secret::SecretScope::ApiKey { .. })
                || crate::store::secret_coverage::parse_local_destination(scope.kind(), destination)
                    .as_ref()
                    != Some(scope)
        }) {
            return Ok(false);
        }
        let expected = match agent_secret::flow_approval_statement_for_asker(
            &item.request_id,
            &p.member,
            &p.incarnation,
            &p.name,
            &flow,
            scope,
            methods.as_deref(),
            p.expiry,
            &p.asking_member,
        ) {
            Ok(statement) => statement,
            Err(_) => return Ok(false),
        };
        // The caller already checked the reviewed scope against the row with the request's incarnation.
        if serde_json::to_vec(&expected).ok().as_deref() != Some(p.bytes.as_slice()) {
            return Ok(false);
        }
        let Some(tx) = mode.writer(|| {
            Ok(DesktopSecretItem::Flow {
                name: p.name.clone(),
                flow: flow.flow_id.clone(),
            })
        })?
        else {
            return Ok(true);
        };
        let id = super::next_secret_grant_id(tx, now)?;
        tx.execute(
            "UPDATE secret_pending_requests SET consumed=1 WHERE request_id=?1",
            [&item.request_id],
        )?;
        let version = super::sql_i64(flow.version)?;
        if destination.is_some() {
            tx.execute(
                "DELETE FROM secret_flow_grants WHERE secret_name=?1 AND flow_id=?2 AND flow_version=?3
                 AND flow_code_hash=?4 AND flow_install_id=?5 AND asking_member_id=?6",
                rusqlite::params![p.name, flow.flow_id, version, flow.code_hash, flow.install_id, p.asking_member],
            )?;
        }
        tx.execute("INSERT INTO secret_flow_grants (grant_id,secret_name,incarnation,flow_id,flow_version,flow_code_hash,flow_install_id,methods,granted_at_ms,envelope_sha256,card_ref,asking_member_id,provenance,covered,destination) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'card',(SELECT covered FROM secret_pending_requests WHERE request_id = ?13),?14)",rusqlite::params![id,p.name,p.incarnation,flow.flow_id,version,flow.code_hash,flow.install_id,p.methods,now,envelope_hash,card_ref,p.asking_member,item.request_id,destination])?;
        envelope_audit(
            tx,
            &self.audit_key,
            AuditOp::SecretGrantCreate,
            &p.name,
            actor,
            envelope_hash,
        )?;
        Ok(true)
    }

    fn approval_quarantine(
        &self,
        tx: &rusqlite::Transaction<'_>,
        p: &Pending,
    ) -> rusqlite::Result<()> {
        // A failed quarantine audit must undo only the flip, not change an item's opaque refusal.
        tx.execute_batch("SAVEPOINT secret_quarantine")?;
        let result = (|| {
            tx.execute(
                "UPDATE agent_secrets SET state='corrupt' WHERE incarnation=?1 AND state='active'",
                [&p.incarnation],
            )?;
            phone::audit(
                tx,
                &self.audit_key,
                AuditOp::SecretQuarantine,
                Some(format!("secret|{}", p.name)),
                "vault",
                &[p.incarnation.as_bytes()],
            )
        })();
        if result.is_err() {
            tx.execute_batch("ROLLBACK TO secret_quarantine")?;
        }
        tx.execute_batch("RELEASE secret_quarantine")
    }
}

/// Delete every row owned by one secret incarnation, and end this computer's fleet
/// permissions for it. Each caller writes the audit appropriate to its own authorization
/// path.
pub(in crate::store) fn delete_secret_rows_tx(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<()> {
    delete_secret_rows(store, tx, name, incarnation, false, now)
}

pub(in crate::store) fn delete_synced_secret_rows_tx(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    incarnation: &str,
    now: i64,
) -> rusqlite::Result<()> {
    delete_secret_rows(store, tx, name, incarnation, true, now)
}

fn delete_secret_rows(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    incarnation: &str,
    retain_delete_requests: bool,
    now: i64,
) -> rusqlite::Result<()> {
    end_secret_permissions_tx(store, tx, name, incarnation, retain_delete_requests, now)?;
    tx.execute(
        "DELETE FROM agent_secrets WHERE incarnation=?1",
        [incarnation],
    )?;
    // Diagnostics belong to the secret's subject, not to a credential of the same name.
    tx.execute(
        "DELETE FROM auth_events WHERE credential_id=?1",
        [format!("secret|{name}")],
    )?;
    Ok(())
}

pub(in crate::store) fn end_secret_permissions_tx(
    store: &EncryptedStore,
    tx: &rusqlite::Transaction<'_>,
    name: &str,
    incarnation: &str,
    retain_delete_requests: bool,
    now: i64,
) -> rusqlite::Result<()> {
    crate::store::fleet_records::secrets::invalidate_secret_incarnation(tx, name, incarnation)?;
    // Not every caller knows this computer's machine id, so the revoke queue adds it before
    // it hands the record over.
    crate::fleet_record_guard::remove_deleted_secret_grants(
        &crate::store::fleet_records::FleetRecordTransaction::for_read(tx, store),
        incarnation,
        None,
        u64::try_from(now).unwrap_or_default(),
    )?;
    for table in ["secret_grants", "secret_flow_grants"] {
        tx.execute(
            &format!("DELETE FROM {table} WHERE incarnation=?1"),
            [incarnation],
        )?;
    }
    if crate::store::read_schema_version(tx)? >= crate::store::SECRET_PROGRAM_PLACES_SCHEMA_VERSION
    {
        crate::store::secret_program_use::lifecycle::end_incarnation_requests(tx, incarnation)?;
        tx.execute(
            "DELETE FROM secret_program_places WHERE incarnation=?1",
            [incarnation],
        )?;
    }
    // Keep signed delete statements recognizable until the normal expiry sweep.
    // Their old incarnation prevents them from authorizing the replacement.
    tx.execute(
        "DELETE FROM secret_pending_requests WHERE incarnation=?1 AND (NOT ?2 OR request_kind!='delete')",
        rusqlite::params![incarnation, retain_delete_requests],
    )?;
    Ok(())
}

pub(super) fn envelope_audit(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    op: AuditOp,
    name: &str,
    actor: &str,
    hash: &str,
) -> rusqlite::Result<()> {
    append_audit_tx(
        tx,
        key,
        &AuditRecord {
            op,
            credential_id: Some(use_secret::secret_subject(name)),
            payload_hash: Some(hash.to_owned()),
            actor: actor.to_owned(),
            alarm: None,
        },
    )
    .map(|_| ())
}

/// Local grants keep the approved target and key fingerprint even when a remembered
/// SSH grant no longer stores the command. Only those target fields enter the label.
fn local_permission_scope(
    local: &Value,
    duration: &str,
) -> rusqlite::Result<(&'static str, String)> {
    let text = |value: &Value, key: &str| {
        value[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| rusqlite_err("invalid stored local grant"))
    };
    let user = text(&local["target"], "user")?;
    agent_secret::validate_local_user(&user)
        .map_err(|_| rusqlite_err("invalid stored local target"))?;
    let duration_label = match duration {
        "once" => "once",
        "hour" => "for one hour",
        "session" => "for this session",
        _ => return Err(rusqlite_err("invalid stored local duration")),
    };
    match (local["program"].as_str(), local["use"].as_str()) {
        (Some("sudo"), Some("sudo_password")) if duration == "once" => Ok((
            "local_sudo",
            format!("run sudo as {user} on this computer, {duration_label}"),
        )),
        (Some("ssh"), Some("ssh_sign")) => {
            let host = text(&local["target"], "host")?;
            let port = local["target"]["port"]
                .as_u64()
                .and_then(|port| u16::try_from(port).ok())
                .filter(|port| *port != 0)
                .ok_or_else(|| rusqlite_err("invalid stored local port"))?;
            crate::record::AgentSshTarget {
                user: Some(user.clone()),
                host: host.clone(),
                port: Some(port),
            }
            .validate()
            .map_err(|_| rusqlite_err("invalid stored local target"))?;
            let fingerprint = text(&local["key"], "fingerprint")?;
            Ok(("local_ssh_sign", format!("sign SSH logins to {user}@{host}, port {port}, with key {fingerprint}, {duration_label}")))
        }
        _ => Err(rusqlite_err("invalid stored local grant")),
    }
}

fn local_permission_rows(
    conn: &rusqlite::Connection,
    agent_id: Option<&str>,
    now: i64,
) -> rusqlite::Result<Vec<Value>> {
    conn.prepare("SELECT g.grant_id,g.agent_id,g.scope_kind,g.scope_ref,g.secret_name,g.duration,g.expires_at_ms,g.granted_at_ms,g.card_ref,g.local_use FROM secret_grants g WHERE g.local_use IS NOT NULL AND g.expires_at_ms>?1 AND (?2 IS NULL OR g.agent_id=?2) AND (EXISTS (SELECT 1 FROM agent_secrets s WHERE s.name=g.secret_name AND s.incarnation=g.incarnation) OR EXISTS (SELECT 1 FROM credentials c WHERE c.credential_id=g.secret_name AND c.incarnation=g.incarnation)) ORDER BY g.grant_id")?
        .query_map(rusqlite::params![now, agent_id], |r| {
            let raw: String = r.get(9)?;
            let local: Value = serde_json::from_str(&raw)
                .map_err(|_| rusqlite_err("invalid stored local grant"))?;
            let duration: String = r.get(5)?;
            let (scope, label) = local_permission_scope(&local, &duration)?;
            let scope_kind: String = r.get(2)?;
            let mut row = json!({
                "id":r.get::<_,String>(0)?,
                "holder":{"kind":if scope_kind=="head" {"agent"}else{"worker"},"scope_ref":r.get::<_,String>(3)?},
                "module":"claustrum",
                "subject_label":r.get::<_,String>(4)?,
                "scope":scope,
                "scope_label":label,
                "granted_at_ms":r.get::<_,i64>(7)?,
                "expires_at_ms":r.get::<_,i64>(6)?,
            });
            if let Some(agent) = r.get::<_,Option<String>>(1)? {
                row["agent_id"] = json!(agent);
                row["holder"]["agent_id"] = json!(agent);
            }
            if let Some(card) = r.get::<_,Option<String>>(8)? {
                row["card_ref"] = json!(card);
            }
            Ok(row)
        })?
        .collect()
}

fn extended_permission_scope_label(
    name: &str,
    kind: &str,
    location: Option<&str>,
    raw: &str,
    flow: bool,
) -> rusqlite::Result<String> {
    let scope = match SecretScope::from_scope_json(kind, location, raw) {
        Ok(scope) => scope,
        // The permission stays listed, so the person can still remove it.
        Err(_) if SecretScope::address_refused(kind, None, None, location, None, Some(raw)) => {
            return Ok(agent_secret::refused_address_label(name))
        }
        Err(_) => return Err(rusqlite_err("invalid stored secret scope")),
    };
    // A flow's permission covers only what its card showed.
    let scope = match flow.then(|| scope.for_unrecorded_automation()).flatten() {
        Some(narrowed) => narrowed,
        None => scope,
    };
    match scope {
        SecretScope::ApiKey {
            host, path_prefix, ..
        } => Ok(format!(
            "use {name} on {}",
            agent_secret::shown_address(&host, None, path_prefix.as_deref())
        )),
        SecretScope::ApiKeyRules { rules, .. } => {
            let targets = rules
                .iter()
                .map(agent_secret::SecretRule::shown)
                .collect::<Vec<_>>()
                .join(", ");
            Ok(format!("use {name} on {targets}"))
        }
        SecretScope::SiteLoginOrigins { origins } => {
            Ok(format!("fill {name} on {}", origins.join(", ")))
        }
        _ => Err(rusqlite_err("expected extended secret scope")),
    }
}

fn reviewed_permission(
    conn: &rusqlite::Connection,
    name: &str,
    covered: Option<&str>,
    destination: Option<&str>,
    sign_in: bool,
) -> rusqlite::Result<(Option<String>, Option<Value>)> {
    let Some((incarnation, scope)) =
        crate::store::fleet_records::secrets::secret_scope(conn, name)?
    else {
        return Ok((None, None));
    };
    let view = crate::store::secret_coverage::listed_local(
        conn,
        &incarnation,
        &scope,
        destination,
        covered,
    )?;
    let label = view.scope().and_then(|scope| {
        if sign_in && scope.is_site_login() {
            Some(agent_secret::sign_in_label(name, scope.sites()))
        } else {
            crate::fleet_record_guard::secret_scope_label(name, &scope)
        }
    });
    Ok((label, view.covers(&scope, None)))
}

/// One `permissions.list` row per live flow grant.
///
/// A flow grant has no wall-clock expiry and no agent, so it carries no `expires_at_ms`
/// and no `agent_id`. Its holder is the installed flow version that owns it, which the
/// phone and desktop permission pages render from these three fields plus the secret's
/// name and kind. `methods` describes how an API key may be used, so a site login, which
/// has no method at all, omits the key rather than sending an empty list.
fn flow_permission_rows(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Value>> {
    conn.prepare("SELECT g.grant_id,g.flow_id,g.flow_version,g.flow_install_id,s.name,s.kind,s.host,s.path_prefix,COALESCE(s.origin,''),g.methods,g.granted_at_ms,g.card_ref,s.location,s.scope_json,g.covered,g.destination FROM secret_flow_grants g JOIN agent_secrets s ON s.incarnation=g.incarnation AND s.name=g.secret_name ORDER BY g.grant_id")?
        .query_map([], |r| {
            let name: String = r.get(4)?;
            let kind: String = r.get(5)?;
            let api_key = kind == "agent_api_key";
            let covered = crate::store::secret_coverage::covered_column(r, 14)?;
            let destination: Option<String> = r.get(15)?;
            let (label, covers) = reviewed_permission(conn, &name, covered.as_deref(), destination.as_deref(), false)?;
            let label = if let Some(label) = label {
                label
            } else if let Some(destination) = destination {
                crate::store::secret_coverage::parse_local_destination(&kind, &destination)
                    .and_then(|scope| crate::fleet_record_guard::secret_scope_label(&name, &scope))
                    .unwrap_or_else(|| format!("use {name}"))
            } else if let Some(raw) = r.get::<_,Option<String>>(13)? {
                let location: Option<String> = r.get(12)?;
                extended_permission_scope_label(&name, &kind, location.as_deref(), &raw, true)?
            } else if api_key {
                let (host, prefix): (String, Option<String>) = (r.get(6)?, r.get(7)?);
                format!("use {name} on {}", agent_secret::shown_address(&host, None, prefix.as_deref()))
            } else {
                format!("fill {name} on {}", r.get::<_,String>(8)?)
            };
            let version: u64 = super::get_sql_uint(r, 2)?;
            let mut row = json!({
                "id":r.get::<_,String>(0)?,
                "holder":{"kind":"flow", "flow_id":r.get::<_,String>(1)?, "flow_version":version, "flow_install_id":r.get::<_,String>(3)?},
                "module":"claustrum",
                "subject_label":name,
                "scope":if api_key {"api_key"} else {"site_login"},
                "scope_label":label,
                "granted_at_ms":r.get::<_,i64>(10)?,
            });
            if api_key {
                let methods: Option<String> = r.get(9)?;
                match methods {
                    Some(methods) => {
                        row["methods"] = serde_json::from_str(&methods).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(e))
                        })?;
                    }
                    // A stored API-key grant always records the methods it was approved
                    // for; a missing list cannot be shown as "any method", so it is an error.
                    None => return Err(rusqlite_err("api key flow grant without methods")),
                }
            }
            if let Some(card) = r.get::<_,Option<String>>(11)? {
                row["card_ref"] = json!(card);
            }
            if let Some(mut covers) = covers {
                if let Some(methods) = row.get("methods") {
                    covers["methods"] = methods.clone();
                }
                row["covers"] = covers;
            }
            Ok(row)
        })?
        .collect()
}

pub(super) fn revoke(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    id: &str,
    actor: &str,
    now: i64,
) -> rusqlite::Result<Value> {
    let outcome = revoke_local_permission(tx, key, id, actor, LocalRevoke::Foreground(now))?;
    Ok(json!({"outcome":outcome}))
}

use super::super::grant_revoke::{LocalRevoke, RevokeOutcome};

pub(in crate::store) fn revoke_local_permission(
    tx: &rusqlite::Transaction<'_>,
    key: &[u8; 32],
    id: &str,
    actor: &str,
    mode: LocalRevoke,
) -> rusqlite::Result<RevokeOutcome> {
    let visible_at = match mode {
        LocalRevoke::Foreground(now) => Some(now),
        LocalRevoke::Durable(_) => None,
    };
    let row: Option<(String, String, i64)> = tx
        .query_row(
            "SELECT secret_name, incarnation, granted_at_ms FROM secret_grants WHERE grant_id = ?1
         AND (?2 IS NULL OR duration = 'permanent' OR expires_at_ms > ?2)",
            rusqlite::params![id, visible_at],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((name, incarnation, granted_at_ms)) = row else {
        let flow: Option<(String, String, String, u64, i64)> = tx
            .query_row(
                "SELECT secret_name, incarnation, flow_id, flow_version, granted_at_ms
                 FROM secret_flow_grants WHERE grant_id = ?1",
                [id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        super::get_sql_uint(r, 3)?,
                        r.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((name, incarnation, flow_id, flow_version, granted_at_ms)) = flow else {
            if let LocalRevoke::Durable(requested_at_ms) = mode {
                let newer = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM flow_entry_grants
                     WHERE grant_id = ?1 AND granted_at_ms > ?2)",
                    rusqlite::params![id, requested_at_ms],
                    |row| row.get::<_, bool>(0),
                )?;
                if newer {
                    return Ok(RevokeOutcome::KeptRegranted);
                }
            }
            if super::super::flow_entry_release::revoke_entry_grant(tx, key, id, actor)? {
                return Ok(RevokeOutcome::Revoked);
            }
            return credential_permissions::revoke(tx, key, id, actor, mode);
        };
        if mode.keeps(granted_at_ms) {
            return Ok(RevokeOutcome::KeptRegranted);
        }
        let flow_version = flow_version.to_string();
        tx.execute("DELETE FROM secret_flow_grants WHERE grant_id=?1", [id])?;
        phone::audit(
            tx,
            key,
            AuditOp::SecretGrantRevoke,
            Some(use_secret::secret_subject(&name)),
            actor,
            &[
                id.as_bytes(),
                incarnation.as_bytes(),
                flow_id.as_bytes(),
                flow_version.as_bytes(),
            ],
        )?;
        return Ok(RevokeOutcome::Revoked);
    };
    if mode.keeps(granted_at_ms) {
        return Ok(RevokeOutcome::KeptRegranted);
    }
    tx.execute("DELETE FROM secret_grants WHERE grant_id=?1", [id])?;
    phone::audit(
        tx,
        key,
        AuditOp::SecretGrantRevoke,
        Some(use_secret::secret_subject(&name)),
        actor,
        &[id.as_bytes(), incarnation.as_bytes()],
    )?;
    Ok(RevokeOutcome::Revoked)
}
#[cfg(test)]
mod v2_approval_tests {
    use super::*;
    use crate::{secret::Secret, store::taxonomy_tests::rig};
    use p256::ecdsa::{signature::Signer, SigningKey};
    use std::sync::Arc;

    mod local_use_tests {
        use super::*;
        use agent_secret::{LocalUse, SecretSshSign, SshUserauth, UseTarget};
        const KEY: &str = "signing:local-login";
        const MEMBER_PAIRING: &str = "pair-M";

        fn grant_forwarding(store: &EncryptedStore) {
            store
                .create_member_grant_audited(
                    V2_ASKER,
                    crate::federation::MemberGrantOperation::SecretUse,
                    &crate::federation::MemberGrantSelector::None,
                    MEMBER_PAIRING,
                )
                .unwrap();
        }

        fn setup(tag: &str) -> (crate::test_support::TestTempDir, Arc<EncryptedStore>) {
            let (root, store) = v2_setup(tag);
            store
                .set_secret_local_programs_audited(
                    true,
                    AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
                )
                .unwrap();
            let scope = SecretScope::from_input(
                "local_program",
                &json!({"program":"sudo","use":"sudo_password","targets":[{"user":"root"}]}),
                None,
            )
            .unwrap();
            let incarnation = "000000000000000000000000000000ab";
            let blob = agent_secret::seal(
                &store.key,
                incarnation,
                "sudo-pw",
                &scope,
                &agent_secret::SecretMaterial::LocalProgram(Secret::new("pässwörd".into())),
            )
            .unwrap();
            store.fenced_write(|tx| tx.execute("INSERT INTO agent_secrets (name,kind,incarnation,state,record_version,key_id,envelope,created_at_ms,scope_json) VALUES ('sudo-pw','local_program',?1,'active',1,?2,?3,?4,?5)", rusqlite::params![incarnation,store.key_id.to_hex(),blob,V2_NOW,scope.scope_json().unwrap()]).map(|_| ())).unwrap();
            let der =
                ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
                    .unwrap();
            let pem = format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                base64::engine::general_purpose::STANDARD.encode(der.as_ref())
            );
            store
                .create(
                    KEY,
                    &VaultRecord::new_static(
                        CredentialKind::SigningKey,
                        "test",
                        pem.into_bytes(),
                        None,
                    ),
                )
                .unwrap();
            allow(&store);
            (root, store)
        }

        fn allow(store: &EncryptedStore) {
            store
                .set_agent_ssh_audited(
                    KEY,
                    Some(crate::record::AgentSsh {
                        targets: vec![crate::record::AgentSshTarget {
                            user: None,
                            host: "ssh.test".into(),
                            port: None,
                        }],
                    }),
                    "admin",
                )
                .unwrap();
        }

        fn sudo(command: &str) -> agent_secret::SecretUse {
            let mut call = v2_call();
            call.name = "sudo-pw".into();
            call.target = UseTarget::LocalProgram(LocalUse::from_value(&json!({"program":"sudo","use":"sudo_password","target":{"user":"root"},"command":command,"workdir":"/home/u","purpose":"update","expects":"password prompt","undoable":"no"})).unwrap());
            call
        }

        fn ssh(
            store: &EncryptedStore,
            command: &str,
            user: &str,
            host: &str,
            port: u16,
        ) -> SecretSshSign {
            let public = crate::signing::public_key_ed25519(
                std::str::from_utf8(store.get(KEY).unwrap().payload.expose()).unwrap(),
            )
            .unwrap();
            let mut blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20".to_vec();
            for pair in public.public_key_hex.as_bytes().as_chunks::<2>().0 {
                blob.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
            fn push(out: &mut Vec<u8>, b: &[u8]) {
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
            let mut data = vec![];
            push(&mut data, b"session");
            data.push(50);
            for b in [user.as_bytes(), b"ssh-connection", b"publickey"] {
                push(&mut data, b);
            }
            data.push(1);
            push(&mut data, b"ssh-ed25519");
            push(&mut data, &blob);
            let call = v2_call();
            SecretSshSign { key:KEY.into(), sender:agent_secret::SecretSender::Aft, scope:call.scope, worker_parent:None, coverage:"scope".into(), agent_id:call.agent_id, local_use:LocalUse::from_value(&json!({"program":"ssh","use":"ssh_sign","target":{"user":user,"host":host,"port":port},"command":command,"workdir":"/home/u"})).unwrap(), data:SshUserauth::parse(data).unwrap() }
        }

        fn count(store: &EncryptedStore, query: &str) -> i64 {
            store
                .store
                .with_conn(|c| c.query_row(query, [], |r| r.get(0)))
                .unwrap()
        }
        fn request(store: &EncryptedStore, call: &SecretSshSign) -> Value {
            store.secret_ssh_sign(call, || V2_NOW).unwrap().reply
        }

        #[test]
        fn local_ssh_forwarded_statement_stays_v1_and_fleet_uses_no_legacy_grant_or_card() {
            let (_root, store) = setup("ssh-fleet-mode");
            let call = ssh(&store, "ssh deploy@ssh.test", "deploy", "ssh.test", 22);
            let legacy = request(&store, &call);
            let bytes = URL_SAFE_NO_PAD
                .decode(legacy["statement_b64url"].as_str().unwrap())
                .unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(
                agent_secret::use_statement_mode(&value),
                Some(agent_secret::UseStatementMode::Forwarded)
            );
            assert_eq!(value["v"], "ck-secret-local-use-statement/v1");
            assert_eq!(value["durations"], json!(["once", "hour", "session"]));
            assert!(value.get("mode").is_none());
            assert_eq!(
                v2_approve(&store, &legacy, "once")["results"][0]["outcome"],
                "granted"
            );

            // A request already on the forwarded path can cross the switch before it gets
            // the writer fence. Even a leftover valid legacy grant cannot sign in fleet mode.
            store
                .fenced_write(|tx| {
                    tx.execute("UPDATE secret_permission_state SET mode='fleet'", [])
                })
                .unwrap();
            for command in ["ssh deploy@ssh.test", "ssh another-command"] {
                let call = ssh(&store, command, "deploy", "ssh.test", 22);
                assert_eq!(
                    request(&store, &call),
                    json!({"status":"approval_required"})
                );
            }
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 1);
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_pending_requests WHERE consumed=0"
                ),
                0
            );
            assert_eq!(
                count(&store, "SELECT count(*) FROM secret_filed_requests"),
                0
            );
        }

        fn signed_envelope(requests: &[Value], duration: &str) -> (Vec<u8>, Vec<u8>) {
            let envelope = v2_envelope(requests.iter().map(v2_item).collect(), duration, V2_NOW);
            let bytes = serde_json::to_vec(&envelope).unwrap();
            let sig: p256::ecdsa::Signature = v2_signer().sign(&bytes);
            (bytes, sig.to_der().as_bytes().to_vec())
        }

        fn sudo_start(id: &str) -> agent_secret::SecretUse {
            let mut call = sudo("apt upgrade");
            let UseTarget::LocalProgram(local) = call.target else {
                unreachable!()
            };
            call.target = UseTarget::LocalProgram(
                local
                    .with_sudo_start_id(agent_secret::SudoStartId::parse(id).unwrap())
                    .unwrap(),
            );
            call
        }

        #[test]
        fn sudo_start_home_keeps_unused_and_reverse_order_approvals_separate_after_restart() {
            let (root, store) = setup("sudo-start-home");
            let legacy = sudo("apt upgrade");
            let first = sudo_start("11111111111111111111111111111111");
            let second = sudo_start("22222222222222222222222222222222");
            let third = sudo_start("33333333333333333333333333333333");
            let request =
                |store: &EncryptedStore, call| store.secret_use(call, || V2_NOW).unwrap().reply;
            let approve = |reply: &Value| {
                assert_eq!(
                    v2_approve(&store, reply, "once")["results"][0]["outcome"],
                    "granted"
                );
            };

            let a = request(&store, &first);
            assert_eq!(request(&store, &first), a);
            let b = request(&store, &second);
            assert_ne!(a["request_id"], b["request_id"]);
            approve(&b);
            approve(&a);
            // Touch ID satisfied the first command: neither grant has been spent.
            let c = request(&store, &third);
            let unbound = request(&store, &legacy);
            for pending in [&c, &unbound] {
                assert_eq!(pending["status"], "approval_required");
            }
            assert_ne!(c["request_id"], unbound["request_id"]);
            approve(&unbound);
            assert_eq!(request(&store, &third), c);
            assert_eq!(count(&store, "SELECT COUNT(*) FROM secret_grants"), 3);

            drop(store);
            let store = crate::store::taxonomy_tests::reopen(&root, 67);
            assert_eq!(request(&store, &third), c);
            assert_eq!(request(&store, &first)["status"], "released");
            let repeats = std::thread::scope(|s| {
                let a = s.spawn(|| request(&store, &first));
                let b = s.spawn(|| request(&store, &first));
                [a.join().unwrap(), b.join().unwrap()]
            });
            assert_eq!(repeats[0], repeats[1]);
            assert_eq!(repeats[0]["status"], "approval_required");
            assert_ne!(repeats[0]["request_id"], a["request_id"]);
            assert_eq!(request(&store, &second)["status"], "released");
            assert_eq!(request(&store, &legacy)["status"], "released");
            assert_eq!(request(&store, &third), c);
        }

        #[test]
        fn sudo_start_home_counts_distinct_starts_against_the_existing_quota_until_expiry() {
            let (_root, store) = setup("sudo-start-home-quota");
            let first = sudo_start(&format!("{:032x}", 0));
            let pending = store.secret_use(&first, || V2_NOW).unwrap().reply;
            for i in 1..agent_secret::MAX_SECRET_PENDING_PER_SCOPE {
                let reply = store
                    .secret_use(&sudo_start(&format!("{i:032x}")), || V2_NOW)
                    .unwrap()
                    .reply;
                assert_eq!(reply["status"], "approval_required");
                assert_ne!(reply["request_id"], pending["request_id"]);
            }
            assert_eq!(store.secret_use(&first, || V2_NOW).unwrap().reply, pending);
            let extra = sudo_start(&format!(
                "{:032x}",
                agent_secret::MAX_SECRET_PENDING_PER_SCOPE
            ));
            let expiry = pending["expires_at_ms"].as_i64().unwrap();
            assert_eq!(
                store.secret_use(&extra, || expiry - 1).err().unwrap().error,
                SecretError::PendingLimit
            );
            let new = store.secret_use(&first, || expiry).unwrap().reply;
            assert_eq!(new["status"], "approval_required");
            assert_ne!(new["request_id"], pending["request_id"]);
            assert_eq!(
                count(&store, "SELECT COUNT(*) FROM secret_pending_requests"),
                1
            );
        }
        fn submit(store: &EncryptedStore, bytes: Vec<u8>, signature: Vec<u8>) -> Value {
            store
                .secret_phone_operation(
                    V2_FP,
                    Some("pair-A"),
                    V2_NOW,
                    &crate::store::store_agent_secrets::PhoneOperation::Approve {
                        envelope: bytes,
                        signature,
                        digests: None,
                        card_ref: Some("local-card".into()),
                    },
                    || true,
                    || V2_NOW,
                )
                .unwrap()
        }

        #[test]
        fn local_sudo_permissions_list_once_until_use_or_expiry() {
            let (_root, store) = setup("local-sudo-permissions");
            let call = sudo("apt upgrade");
            let pending = store.secret_use(&call, || V2_NOW).unwrap().reply;
            assert_eq!(
                v2_approve(&store, &pending, "once")["results"][0]["outcome"],
                "granted"
            );
            let listed = store.secret_permissions_list(None, V2_NOW).unwrap();
            let rows = listed["grants"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0],
                json!({
                    "id":rows[0]["id"], "agent_id":"agent-A",
                    "holder":{"kind":"agent","scope_ref":call.scope.scope_ref,"agent_id":"agent-A"},
                    "module":"claustrum", "subject_label":"sudo-pw", "scope":"local_sudo",
                    "scope_label":"run sudo as root on this computer, once",
                    "granted_at_ms":V2_NOW, "expires_at_ms":V2_NOW+600_000, "card_ref":"card-1"
                })
            );
            assert_eq!(
                store
                    .secret_permissions_list(Some("agent-A"), V2_NOW)
                    .unwrap(),
                listed
            );
            assert_eq!(
                store
                    .secret_permissions_list(Some("other"), V2_NOW)
                    .unwrap()["grants"],
                json!([])
            );
            assert_eq!(
                store
                    .secret_permissions_list(None, V2_NOW + 600_000)
                    .unwrap()["grants"],
                json!([])
            );
            assert_eq!(
                store.secret_use(&call, || V2_NOW).unwrap().reply["status"],
                "released"
            );
            assert_eq!(
                store.secret_permissions_list(None, V2_NOW).unwrap()["grants"],
                json!([])
            );
            assert_eq!(
                store.secret_use(&call, || V2_NOW).unwrap().reply["status"],
                "approval_required"
            );
        }

        #[test]
        fn local_ssh_permissions_list_worker_session_approved_target_and_key() {
            let (_root, store) = setup("local-ssh-permissions");
            let mut call = ssh(
                &store,
                "ssh command must not be listed",
                "u",
                "ssh.test",
                2222,
            );
            call.scope.kind = "worker".into();
            call.scope.scope_ref = "worker-1".into();
            let pending = request(&store, &call);
            let statement: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(pending["statement_b64url"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            let fingerprint = statement["key"]["fingerprint"].as_str().unwrap();
            assert_eq!(
                v2_approve(&store, &pending, "session")["results"][0]["outcome"],
                "granted"
            );
            let listed = store.secret_permissions_list(None, V2_NOW).unwrap();
            let rows = listed["grants"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                rows[0],
                json!({
                    "id":rows[0]["id"], "agent_id":"agent-A",
                    "holder":{"kind":"worker","scope_ref":"worker-1","agent_id":"agent-A"},
                    "module":"claustrum", "subject_label":KEY, "scope":"local_ssh_sign",
                    "scope_label":format!("sign SSH logins to u@ssh.test, port 2222, with key {fingerprint}, for this session"),
                    "granted_at_ms":V2_NOW, "expires_at_ms":V2_NOW+86_400_000, "card_ref":"card-1"
                })
            );
            assert_eq!(
                store
                    .secret_permissions_list(Some("agent-A"), V2_NOW)
                    .unwrap(),
                listed
            );
            assert_eq!(
                store
                    .secret_permissions_list(None, V2_NOW + 86_400_000)
                    .unwrap()["grants"],
                json!([])
            );
            assert_eq!(request(&store, &call)["status"], "signed");
            assert_eq!(store.secret_permissions_list(None, V2_NOW).unwrap(), listed);
        }

        #[test]
        fn local_permissions_revoke_by_listed_id_prevents_release_and_sign() {
            for is_ssh in [false, true] {
                let (_root, store) = setup(&format!("local-permissions-revoke-{is_ssh}"));
                let sudo_call = sudo("apt upgrade");
                let ssh_call = ssh(&store, "ssh login", "u", "ssh.test", 22);
                let pending = if is_ssh {
                    request(&store, &ssh_call)
                } else {
                    store.secret_use(&sudo_call, || V2_NOW).unwrap().reply
                };
                assert_eq!(
                    v2_approve(&store, &pending, if is_ssh { "session" } else { "once" })
                        ["results"][0]["outcome"],
                    "granted"
                );
                let listed = store.secret_permissions_list(None, V2_NOW).unwrap();
                assert_eq!(listed["grants"].as_array().unwrap().len(), 1);
                let id = listed["grants"][0]["id"].as_str().unwrap();
                assert_eq!(
                    store
                        .secret_permissions_revoke(id, "provider", V2_NOW)
                        .unwrap(),
                    json!({"outcome":"revoked"})
                );
                assert_eq!(
                    store.secret_permissions_list(None, V2_NOW).unwrap()["grants"],
                    json!([])
                );
                let next = if is_ssh {
                    request(&store, &ssh_call)
                } else {
                    store.secret_use(&sudo_call, || V2_NOW).unwrap().reply
                };
                assert_eq!(next["status"], "approval_required");
                assert!(next.get("value").is_none());
                assert!(next.get("signature_b64url").is_none());
            }
        }

        #[test]
        fn sudo_cards_bind_full_members_and_release_once_with_audit() {
            let (_root, store) = setup("local-sudo-cards");
            let a = store
                .secret_use(&sudo("apt upgrade"), || V2_NOW)
                .unwrap()
                .reply;
            assert_eq!(
                store
                    .secret_use(&sudo("apt upgrade"), || V2_NOW)
                    .unwrap()
                    .reply,
                a
            );
            let b = store
                .secret_use(&sudo("apt remove"), || V2_NOW)
                .unwrap()
                .reply;
            assert_ne!(a["request_id"], b["request_id"]);
            assert_eq!(
                v2_approve(&store, &a, "hour")["results"][0]["code"],
                "approval_invalid"
            );
            assert_eq!(
                v2_approve(&store, &a, "once")["results"][0]["outcome"],
                "granted"
            );
            assert_eq!(
                store
                    .secret_use(&sudo("apt remove"), || V2_NOW)
                    .unwrap()
                    .reply,
                b
            );
            let outcome = store.secret_use(&sudo("apt upgrade"), || V2_NOW).unwrap();
            assert!(outcome.last_use.is_none());
            assert_eq!(
                outcome.reply,
                json!({"status":"released","kind":"local_program","use":"sudo_password","value":"pässwörd"})
            );
            let fresh = store
                .secret_use(&sudo("apt upgrade"), || V2_NOW)
                .unwrap()
                .reply;
            assert_eq!(fresh["status"], "approval_required");
            assert_ne!(fresh["request_id"], a["request_id"]);
            assert_eq!(count(&store, "SELECT count(*) FROM audit_log WHERE op='secret_local_release' AND credential_id='secret|sudo-pw'"), 1);
            assert_eq!(count(&store, "SELECT count(*) FROM audit_log WHERE op='secret_first_release' AND credential_id='secret|sudo-pw'"), 0);
            assert_eq!(
                store.secret_permissions_list(None, V2_NOW).unwrap()["grants"],
                json!([])
            );
        }

        #[test]
        fn ssh_once_grant_stores_no_purpose_and_matches_identical_retry() {
            let (_root, store) = setup("local-ssh-once-no-purpose");
            let call = ssh(&store, "ssh first", "u", "ssh.test", 22);
            let pending = request(&store, &call);
            let statement: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(pending["statement_b64url"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            assert!(statement.get("purpose").is_none());
            let expected = json!({"program":"ssh","use":"ssh_sign","target":{"user":"u","host":"ssh.test","port":22},"command":"ssh first","workdir":"/home/u","key":{"credential_id":KEY,"fingerprint":statement["key"]["fingerprint"]}});
            let saved = |table: &str| -> Value {
                let raw: String = store
                    .store
                    .with_conn(|c| {
                        c.query_row(
                            &format!("SELECT local_use FROM {table} WHERE secret_name=?1"),
                            [KEY],
                            |r| r.get(0),
                        )
                    })
                    .unwrap();
                serde_json::from_str(&raw).unwrap()
            };
            assert_eq!(saved("secret_pending_requests"), expected);
            assert_eq!(request(&store, &call), pending);
            assert_eq!(
                v2_approve(&store, &pending, "once")["results"][0]["outcome"],
                "granted"
            );
            assert_eq!(saved("secret_grants"), expected);
            assert_eq!(request(&store, &call)["status"], "signed");
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
            assert_eq!(request(&store, &call)["status"], "approval_required");
        }

        #[test]
        fn ssh_approval_refuses_v11_statement_with_purpose() {
            let (_root, store) = setup("local-ssh-old-purpose");
            let call = ssh(&store, "ssh first", "u", "ssh.test", 22);
            let mut pending = request(&store, &call);
            let mut statement: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(pending["statement_b64url"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap();
            statement["purpose"] = json!("login");
            let bytes = serde_json::to_vec(&statement).unwrap();
            let digest = phone::hex(&payload_hash(&bytes));
            // Persist the purpose-bearing statement and digest too, so the signed
            // envelope passes the stored-byte check and must be refused by
            // local-use statement reconstruction.
            store.store.with_conn(|c| c.execute(
                "UPDATE secret_pending_requests SET statement_bytes=?1,statement_sha256=?2 WHERE request_id=?3",
                rusqlite::params![bytes, digest, pending["request_id"].as_str().unwrap()],
            )).unwrap();
            pending["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
            pending["statement_sha256"] = json!(digest);
            let (bytes, signature) = signed_envelope(&[pending], "once");
            let reply = submit(&store, bytes, signature);
            assert_eq!(reply["results"][0]["outcome"], "refused");
            assert_eq!(reply["results"][0]["code"], "approval_invalid");
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_pending_requests WHERE consumed!=0"
                ),
                0
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM audit_log WHERE op='secret_grant_create'"
                ),
                0
            );
        }

        #[test]
        fn ssh_once_binds_members_and_remembered_grants_bind_triple_and_asker() {
            for duration in ["once", "hour", "session"] {
                let (_root, store) = setup(&format!("local-ssh-{duration}"));
                let call = ssh(&store, "ssh first", "u", "ssh.test", 22);
                let pending = request(&store, &call);
                assert_eq!(
                    v2_approve(&store, &pending, duration)["results"][0]["outcome"],
                    "granted"
                );
                let changed = ssh(&store, "ssh changed", "u", "ssh.test", 22);
                let changed_reply = request(&store, &changed);
                if duration == "once" {
                    assert_eq!(changed_reply["status"], "approval_required");
                } else {
                    assert_eq!(changed_reply["status"], "signed");
                }
                let signed = request(&store, &call);
                assert_eq!(signed["status"], "signed");
                let signature = URL_SAFE_NO_PAD
                    .decode(signed["signature_b64url"].as_str().unwrap())
                    .unwrap();
                assert_eq!(signature.len(), 64);
                ring::signature::UnparsedPublicKey::new(
                    &ring::signature::ED25519,
                    &call.data.public_key()[19..],
                )
                .verify(call.data.as_bytes(), &signature)
                .unwrap();
                assert_eq!(
                    request(&store, &ssh(&store, "ssh first", "other", "ssh.test", 22))["status"],
                    "approval_required"
                );
                assert_eq!(
                    request(&store, &ssh(&store, "ssh first", "u", "ssh.test", 23))["status"],
                    "approval_required"
                );
                assert_eq!(
                    store
                        .secret_ssh_sign_from(&call, V2_ASKER, || V2_NOW)
                        .unwrap()
                        .reply["status"],
                    "approval_required"
                );
                assert_eq!(
                    count(
                        &store,
                        "SELECT count(*) FROM audit_log WHERE op='secret_ssh_sign'"
                    ),
                    if duration == "once" { 1 } else { 2 }
                );
                assert_eq!(count(&store, "SELECT count(*) FROM audit_log WHERE op='secret_grant_create' AND credential_id='signing:local-login'"), 1);
                assert_eq!(
                    store.secret_permissions_list(None, V2_NOW).unwrap()["grants"]
                        .as_array()
                        .unwrap()
                        .len(),
                    usize::from(duration != "once")
                );
                let raw: String = store
                    .store
                    .with_conn(|c| {
                        c.query_row(
                            "SELECT local_use FROM secret_grants WHERE secret_name=?1",
                            [KEY],
                            |r| r.get(0),
                        )
                    })
                    .unwrap_or_default();
                if duration != "once" {
                    let value: Value = serde_json::from_str(&raw).unwrap();
                    assert!(value.get("command").is_none());
                    assert_eq!(value["key"]["credential_id"], KEY);
                }
            }
        }

        #[test]
        fn ssh_approval_after_deny_is_refused_without_grant() {
            let (_root, store) = setup("local-ssh-approve-denied");
            let pending = request(&store, &ssh(&store, "ssh", "u", "ssh.test", 22));
            let (bytes, signature) = signed_envelope(&[pending], "once");
            store.set_agent_ssh_audited(KEY, None, "admin").unwrap();
            let reply = submit(&store, bytes, signature);
            assert_eq!(reply["results"][0]["outcome"], "refused");
            assert_eq!(reply["results"][0]["code"], "approval_invalid");
            assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM audit_log WHERE op='secret_grant_create'"
                ),
                0
            );
        }

        #[test]
        fn local_ssh_signature_verifies_under_node_and_tampering_fails() {
            let (_root, store) = setup("local-ssh-node-verify");
            let call = ssh(&store, "ssh", "u", "ssh.test", 22);
            let pending = request(&store, &call);
            assert_eq!(
                v2_approve(&store, &pending, "once")["results"][0]["outcome"],
                "granted"
            );
            let signed = request(&store, &call);
            let script = r#"
const {createPublicKey, verify} = require('node:crypto');
const input = JSON.parse(process.argv[1]);
const raw = Buffer.from(input.public_key, 'base64url');
const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]);
const key = createPublicKey({key: spki, format: 'der', type: 'spki'});
const data = Buffer.from(input.data, 'base64url');
const signature = Buffer.from(input.signature, 'base64url');
if (!verify(null, data, key, signature)) throw new Error('vault signature did not verify');
data[0] ^= 1;
if (verify(null, data, key, signature)) throw new Error('tampered userauth verified');
console.log('2 Node Ed25519 verification checks passed');
"#;
            let input = json!({"public_key":URL_SAFE_NO_PAD.encode(&call.data.public_key()[19..]),"data":URL_SAFE_NO_PAD.encode(call.data.as_bytes()),"signature":signed["signature_b64url"]});
            let result = std::process::Command::new("node")
                .args(["-e", script, &input.to_string()])
                .output()
                .expect("Node is required for independent SSH-signature verification");
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(
                String::from_utf8(result.stdout).unwrap().trim(),
                "2 Node Ed25519 verification checks passed"
            );
        }

        #[test]
        fn mixed_approval_while_off_refuses_only_local_item_and_replays_reply() {
            let (_root, store) = setup("local-approval-off");
            let https = store.secret_use(&v2_call(), || V2_NOW).unwrap().reply;
            let local = store
                .secret_use(&sudo("apt upgrade"), || V2_NOW)
                .unwrap()
                .reply;
            let (bytes, sig) = signed_envelope(&[https, local], "once");
            store
                .set_secret_local_programs_audited(
                    false,
                    AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
                )
                .unwrap();
            let reply = submit(&store, bytes.clone(), sig.clone());
            assert_eq!(reply["results"][0]["outcome"], "granted");
            assert_eq!(
                reply["results"][1]["code"],
                "secret_local_programs_disabled"
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_grants WHERE secret_name='sudo-pw'"
                ),
                0
            );
            assert_eq!(submit(&store, bytes, sig), reply);
            assert!(matches!(
                store.secret_use(&sudo("apt upgrade"), || V2_NOW),
                Err(agent_secret::SecretUseRefusal {
                    error: SecretError::SecretLocalProgramsDisabled,
                    reason: None
                })
            ));
        }

        #[test]
        fn lost_once_signature_after_deny_and_reallow_cannot_consume_new_grant() {
            let (_root, store) = setup("local-ssh-lost-once");
            grant_forwarding(&store);
            let call = ssh(&store, "ssh", "u", "ssh.test", 22);
            let aad = b"authenticated-signature-aad";
            let receipt = use_secret::ReleaseRequest {
                requester: V2_ASKER,
                pairing_id: MEMBER_PAIRING,
                nonce: "0123456789abcdef0123456789abcdef",
                aad,
            };
            let seal = |v: &Value| {
                Ok::<_, ()>(use_secret::SealedRelease {
                    enc: vec![1],
                    ciphertext: serde_json::to_vec(v).unwrap(),
                })
            };
            let pending = store
                .secret_ssh_sign_from(&call, V2_ASKER, || V2_NOW)
                .unwrap()
                .reply;
            v2_approve(&store, &pending, "once");
            let first = store
                .secret_ssh_sign_sealed(&call, &receipt, seal, || V2_NOW)
                .unwrap()
                .unwrap();
            assert_eq!(
                store
                    .secret_ssh_sign_sealed(
                        &call,
                        &receipt,
                        |_| -> Result<_, ()> { panic!("retry must replay") },
                        || V2_NOW
                    )
                    .unwrap()
                    .unwrap(),
                first
            );
            store.set_agent_ssh_audited(KEY, None, "admin").unwrap();
            allow(&store);
            let fresh = store
                .secret_ssh_sign_from(&call, V2_ASKER, || V2_NOW)
                .unwrap()
                .reply;
            assert_eq!(
                v2_approve(&store, &fresh, "once")["results"][0]["outcome"],
                "granted"
            );
            let before = count(&store, "SELECT count(*) FROM secret_pending_requests");
            assert!(matches!(
                store.secret_ssh_sign_sealed(&call, &receipt, seal, || V2_NOW),
                Err(SecretError::NotFound)
            ));
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM secret_grants WHERE secret_name='signing:local-login'"
                ),
                1
            );
            assert_eq!(
                count(&store, "SELECT count(*) FROM secret_pending_requests"),
                before
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM audit_log WHERE op='secret_ssh_sign'"
                ),
                1
            );
            let tombstone: (String, Vec<u8>, Vec<u8>) = store
                .store
                .with_conn(|c| {
                    c.query_row(
                        "SELECT aad_sha256,enc,ciphertext FROM secret_release_receipts",
                        [],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                    )
                })
                .unwrap();
            assert_eq!(tombstone, ("invalidated".into(), vec![], vec![]));
            let fresh_receipt = use_secret::ReleaseRequest {
                nonce: "1123456789abcdef0123456789abcdef",
                ..receipt
            };
            assert!(matches!(
                store
                    .secret_ssh_sign_sealed(&call, &fresh_receipt, seal, || V2_NOW)
                    .unwrap()
                    .unwrap(),
                use_secret::ForwardedUse::Sealed(_)
            ));
        }

        #[test]
        fn ssh_revoke_and_expire_audit_bare_credential_ids() {
            let (_root, store) = setup("local-ssh-lifecycle-audit");
            let call = ssh(&store, "ssh", "u", "ssh.test", 22);
            let pending = request(&store, &call);
            v2_approve(&store, &pending, "hour");
            let id: String = store
                .store
                .with_conn(|c| c.query_row("SELECT grant_id FROM secret_grants", [], |r| r.get(0)))
                .unwrap();
            store
                .secret_permissions_revoke(&id, "admin", V2_NOW)
                .unwrap();
            let pending = request(&store, &call);
            v2_approve(&store, &pending, "hour");
            store
                .fenced_write(|tx| phone::sweep(tx, &store.audit_key, V2_NOW + 3_600_000))
                .unwrap();
            for op in [
                "secret_grant_create",
                "secret_grant_revoke",
                "secret_grant_expire",
            ] {
                let subjects: Vec<String> = store
                    .store
                    .with_conn(|c| {
                        c.prepare("SELECT credential_id FROM audit_log WHERE op=?1")?
                            .query_map([op], |r| r.get(0))?
                            .collect()
                    })
                    .unwrap();
                assert!(!subjects.is_empty());
                assert!(subjects.iter().all(|s| s == KEY), "{op}: {subjects:?}");
            }
        }

        #[test]
        fn local_targets_are_disjoint_and_flows_refuse_them() {
            let (_root, store) = setup("local-target-disjoint");
            let mut local = sudo("apt upgrade");
            local.name = "key".into();
            assert!(matches!(
                store.secret_use(&local, || V2_NOW),
                Err(agent_secret::SecretUseRefusal {
                    error: SecretError::NotFound,
                    reason: Some(agent_secret::UseRefusalReason::OtherDestination)
                })
            ));
            let mut https = v2_call();
            https.name = "sudo-pw".into();
            assert!(matches!(
                store.secret_use(&https, || V2_NOW),
                Err(agent_secret::SecretUseRefusal {
                    error: SecretError::NotFound,
                    reason: Some(agent_secret::UseRefusalReason::OtherDestination)
                })
            ));
            assert!(agent_secret::validate_flow_methods(&sudo("apt").target, None).is_err());
            let approval = agent_secret::SecretFlowApproval {
                name: "sudo-pw".into(),
                flow: v2_flow(),
                target: sudo("apt").target,
                methods: None,
            };
            assert!(matches!(
                store.secret_request_flow_approval(&approval, || V2_NOW),
                Err(SecretError::InvalidParams)
            ));
            let call = agent_secret::SecretFlowUse {
                name: "sudo-pw".into(),
                flow: v2_flow(),
                target: sudo("apt").target,
                method: None,
            };
            assert!(matches!(
                store.secret_flow_use(&call, || V2_NOW),
                Err(SecretError::InvalidParams)
            ));
        }

        #[test]
        fn local_approval_rechecks_secret_and_key_incarnations() {
            for ssh_key in [false, true] {
                let (_root, store) = setup(&format!("local-incarnation-{ssh_key}"));
                let pending = if ssh_key {
                    request(&store, &ssh(&store, "ssh", "u", "ssh.test", 22))
                } else {
                    store
                        .secret_use(&sudo("apt upgrade"), || V2_NOW)
                        .unwrap()
                        .reply
                };
                let (bytes, signature) = signed_envelope(&[pending], "once");
                store.fenced_write(|tx| {
                    if ssh_key { tx.execute("UPDATE credentials SET incarnation='ffffffffffffffffffffffffffffffff' WHERE credential_id=?1", [KEY])?; }
                    else { tx.execute("UPDATE agent_secrets SET incarnation='ffffffffffffffffffffffffffffffff' WHERE name='sudo-pw'", [])?; }
                    Ok(())
                }).unwrap();
                let reply = submit(&store, bytes, signature);
                assert_eq!(reply["results"][0]["code"], "approval_invalid");
                assert_eq!(count(&store, "SELECT count(*) FROM secret_grants"), 0);
            }
        }

        #[test]
        fn ssh_userauth_user_mismatch_with_grant_is_refused_without_consumption() {
            assert_ssh_userauth_mismatch_is_refused(true, UserauthMismatch::User);
        }

        #[test]
        fn ssh_userauth_user_mismatch_without_grant_is_refused_without_pending() {
            assert_ssh_userauth_mismatch_is_refused(false, UserauthMismatch::User);
        }

        #[test]
        fn ssh_userauth_public_key_mismatch_with_grant_is_refused_without_consumption() {
            assert_ssh_userauth_mismatch_is_refused(true, UserauthMismatch::PublicKey);
        }

        #[test]
        fn ssh_userauth_public_key_mismatch_without_grant_is_refused_without_pending() {
            assert_ssh_userauth_mismatch_is_refused(false, UserauthMismatch::PublicKey);
        }

        enum UserauthMismatch {
            User,
            PublicKey,
        }

        fn assert_ssh_userauth_mismatch_is_refused(with_grant: bool, mismatch: UserauthMismatch) {
            let mismatch_name = match &mismatch {
                UserauthMismatch::User => "user",
                UserauthMismatch::PublicKey => "public-key",
            };
            let (_root, store) = setup(&format!("ssh-userauth-{mismatch_name}-{with_grant}"));
            let mut call = ssh(&store, "ssh deploy@ssh.test", "deploy", "ssh.test", 22);
            if with_grant {
                let pending = request(&store, &call);
                assert_eq!(
                    v2_approve(&store, &pending, "once")["results"][0]["outcome"],
                    "granted"
                );
            }
            let expected_error = match mismatch {
                UserauthMismatch::User => {
                    call.data =
                        ssh(&store, "ssh deploy@ssh.test", "other-user", "ssh.test", 22).data;
                    assert_eq!(call.local_use.user(), "deploy");
                    assert_eq!(call.data.user(), "other-user");
                    SecretError::InvalidParams
                }
                UserauthMismatch::PublicKey => {
                    let original_key = call.data.public_key().to_vec();
                    let mut bytes = call.data.as_bytes().to_vec();
                    *bytes.last_mut().unwrap() ^= 1;
                    call.data = SshUserauth::parse(bytes).unwrap();
                    assert_ne!(call.data.public_key(), original_key);
                    assert_eq!(call.data.user(), call.local_use.user());
                    SecretError::NotFound
                }
            };
            let pending_before = count(&store, "SELECT count(*) FROM secret_pending_requests");
            let audit_before = count(&store, "SELECT count(*) FROM audit_log");
            let grant_snapshot = || {
                store.store.with_conn(|conn| {
                    conn.query_row(
                        "SELECT grant_id,first_released,last_use_ms FROM secret_grants WHERE secret_name=?1",
                        [KEY],
                        |r| Ok((r.get::<_, String>(0)?, r.get::<_, bool>(1)?, r.get::<_, Option<i64>>(2)?)),
                    ).optional()
                }).unwrap()
            };
            let grant_before = grant_snapshot();
            assert_eq!(grant_before.is_some(), with_grant);
            let result = store
                .secret_ssh_sign(&call, || V2_NOW)
                .map(|outcome| outcome.reply);
            assert_eq!(result, Err(expected_error));
            assert_eq!(grant_snapshot(), grant_before);
            assert_eq!(
                count(&store, "SELECT count(*) FROM secret_pending_requests"),
                pending_before
            );
            assert_eq!(
                count(&store, "SELECT count(*) FROM audit_log"),
                audit_before
            );
            assert_eq!(count(&store, "SELECT count(*) FROM audit_log WHERE op IN ('secret_ssh_sign','secret_local_release','secret_first_release')"), 0);
            let valid = ssh(&store, "ssh deploy@ssh.test", "deploy", "ssh.test", 22);
            if with_grant {
                assert_eq!(request(&store, &valid)["status"], "signed");
                assert!(grant_snapshot().is_none());
            } else {
                assert_eq!(pending_before, 0);
                assert_eq!(request(&store, &valid)["status"], "approval_required");
            }
        }

        #[test]
        fn local_ssh_invisibility_refusals_do_not_create_pending_or_release_audits() {
            let (_root, store) = setup("local-ssh-invisible");
            let mut call = ssh(&store, "ssh", "u", "ssh.test", 22);
            let mut replies = vec![];
            call.key = "signing:absent".into();
            replies.push(
                store
                    .secret_ssh_sign(&call, || V2_NOW)
                    .err()
                    .unwrap()
                    .body(),
            );
            call.key = KEY.into();
            call.local_use = ssh(&store, "ssh", "u", "other.test", 22).local_use;
            replies.push(
                store
                    .secret_ssh_sign(&call, || V2_NOW)
                    .err()
                    .unwrap()
                    .body(),
            );
            call.local_use = ssh(&store, "ssh", "u", "ssh.test", 22).local_use;
            let mut wrong_blob = call.data.as_bytes().to_vec();
            *wrong_blob.last_mut().unwrap() ^= 1;
            call.data = SshUserauth::parse(wrong_blob).unwrap();
            replies.push(
                store
                    .secret_ssh_sign(&call, || V2_NOW)
                    .err()
                    .unwrap()
                    .body(),
            );
            call = ssh(&store, "ssh", "u", "ssh.test", 22);
            store.set_agent_ssh_audited(KEY, None, "admin").unwrap();
            replies.push(
                store
                    .secret_ssh_sign(&call, || V2_NOW)
                    .err()
                    .unwrap()
                    .body(),
            );
            assert!(replies.iter().all(|r| r == &SecretError::NotFound.body()));
            assert_eq!(
                count(&store, "SELECT count(*) FROM secret_pending_requests"),
                0
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM audit_log WHERE op='secret_ssh_sign'"
                ),
                0
            );
            assert_eq!(count(&store, "SELECT SUM(repeat_count) FROM auth_events WHERE credential_id='signing:local-login' AND detail='ssh_key'"), 3);
            let events = count(&store, "SELECT SUM(repeat_count) FROM auth_events");
            store
                .set_secret_local_programs_audited(
                    false,
                    AuditCtx::admin(AuditOp::SecretLocalProgramsSet),
                )
                .unwrap();
            assert!(matches!(
                store.secret_ssh_sign(&call, || V2_NOW),
                Err(SecretError::SecretLocalProgramsDisabled)
            ));
            call.sender = agent_secret::SecretSender::Cerebellum;
            assert!(matches!(
                store.secret_ssh_sign(&call, || V2_NOW),
                Err(SecretError::NotFound)
            ));
            assert_eq!(
                count(&store, "SELECT SUM(repeat_count) FROM auth_events"),
                events
            );
        }

        #[test]
        fn local_audit_fields_and_sealing_failure_are_transactional() {
            let (_root, store) = setup("local-audit-fields");
            grant_forwarding(&store);
            let call = ssh(&store, "ssh", "u", "ssh.test", 22);
            let pending = store
                .secret_ssh_sign_from(&call, V2_ASKER, || V2_NOW)
                .unwrap()
                .reply;
            v2_approve(&store, &pending, "hour");
            let (id, incarnation): (String, String) = store
                .store
                .with_conn(|c| {
                    c.query_row("SELECT grant_id,incarnation FROM secret_grants", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                })
                .unwrap();
            let receipt = use_secret::ReleaseRequest {
                requester: V2_ASKER,
                pairing_id: MEMBER_PAIRING,
                nonce: "0123456789abcdef0123456789abcdef",
                aad: b"signed-aad",
            };
            assert_eq!(
                store
                    .secret_ssh_sign_sealed(
                        &call,
                        &receipt,
                        |_| Err::<use_secret::SealedRelease, _>("seal failed"),
                        || V2_NOW
                    )
                    .unwrap(),
                Err("seal failed")
            );
            assert_eq!(
                count(
                    &store,
                    "SELECT count(*) FROM audit_log WHERE op='secret_ssh_sign'"
                ),
                0
            );
            assert_eq!(
                count(&store, "SELECT count(*) FROM secret_release_receipts"),
                0
            );
            assert_eq!(count(&store, "SELECT first_released FROM secret_grants"), 0);
            store
                .secret_ssh_sign_from(&call, V2_ASKER, || V2_NOW)
                .unwrap();
            let triple = r#"{"program":"ssh","target":{"host":"ssh.test","port":22,"user":"u"},"use":"ssh_sign"}"#;
            let keyed_data = phone::hex(&audit::payload_fingerprint(
                &store.audit_key,
                call.data.as_bytes(),
            ));
            let mut payload = vec![];
            for field in [
                id.as_bytes(),
                incarnation.as_bytes(),
                triple.as_bytes(),
                keyed_data.as_bytes(),
                V2_ASKER.as_bytes(),
            ] {
                payload.extend_from_slice(&(field.len() as u64).to_le_bytes());
                payload.extend_from_slice(field);
            }
            let hash: String = store
                .store
                .with_conn(|c| {
                    c.query_row(
                        "SELECT payload_hash FROM audit_log WHERE op='secret_ssh_sign'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(hash, phone::hex(&payload_hash(&payload)));
            let pending = store
                .secret_use_from(&sudo("apt upgrade"), V2_ASKER, || V2_NOW)
                .unwrap()
                .reply;
            v2_approve(&store, &pending, "once");
            let (id, incarnation): (String, String) = store.store.with_conn(|c| c.query_row("SELECT grant_id,incarnation FROM secret_grants WHERE secret_name='sudo-pw'", [], |r| Ok((r.get(0)?, r.get(1)?)))).unwrap();
            store
                .secret_use_from(&sudo("apt upgrade"), V2_ASKER, || V2_NOW)
                .unwrap();
            let triple = r#"{"program":"sudo","target":{"user":"root"},"use":"sudo_password"}"#;
            let mut payload = vec![];
            for field in [
                id.as_bytes(),
                incarnation.as_bytes(),
                triple.as_bytes(),
                V2_ASKER.as_bytes(),
            ] {
                payload.extend_from_slice(&(field.len() as u64).to_le_bytes());
                payload.extend_from_slice(field);
            }
            let hash: String = store
                .store
                .with_conn(|c| {
                    c.query_row(
                        "SELECT payload_hash FROM audit_log WHERE op='secret_local_release'",
                        [],
                        |r| r.get(0),
                    )
                })
                .unwrap();
            assert_eq!(hash, phone::hex(&payload_hash(&payload)));
        }
    }

    const V2_HOME: &str = "fed-computer:22222222222222222222222222222222";
    const V2_ASKER: &str = "fed-computer:11111111111111111111111111111111";
    const V2_OTHER_ASKER: &str = "fed-computer:33333333333333333333333333333333";
    const V2_PAIRING: &str = "pair-M";
    const V2_FP: &str = "11111111111111111111111111111111";
    const V2_NOW: i64 = 1_700_000_000_000;

    fn v2_signer() -> SigningKey {
        SigningKey::from_bytes((&[7u8; 32]).into()).unwrap()
    }

    fn v2_scope() -> agent_secret::SecretScope {
        agent_secret::SecretScope::ApiKey {
            host: "x.test".into(),
            path_prefix: Some("/repos/a".into()),
            location: "header:X-Api-Key".into(),
        }
    }

    fn v2_call() -> agent_secret::SecretUse {
        agent_secret::SecretUse {
            name: "key".into(),
            sender: agent_secret::SecretSender::Aft,
            scope: agent_secret::AskingScope {
                owner: "reserved:prefrontal-core".into(),
                kind: "head".into(),
                scope_ref: "H".into(),
                epoch: 7,
            },
            worker_parent: None,
            coverage: "scope".into(),
            agent_id: Some("agent-A".into()),
            target: agent_secret::UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "x.test".into(),
                port: 443,
                path: "/repos/a/canary-token".into(),
            },
        }
    }

    fn v2_flow() -> agent_secret::FlowIdentity {
        agent_secret::FlowIdentity {
            flow_id: "daily-fetch".into(),
            version: 7,
            code_hash: "0123456789abcdef".repeat(4),
            install_id: "install-A".into(),
        }
    }

    fn v2_flow_call() -> agent_secret::SecretFlowApproval {
        agent_secret::SecretFlowApproval {
            name: "key".into(),
            flow: v2_flow(),
            target: agent_secret::UseTarget::ApiKey {
                scheme: "https".into(),
                query: None,
                host: "x.test".into(),
                port: 443,
                path: "/repos/a".into(),
            },
            methods: Some(vec!["GET".to_string()]),
        }
    }

    fn v2_flow_request_from(
        store: &EncryptedStore,
        call: &agent_secret::SecretFlowApproval,
        asker: &str,
    ) -> Result<SecretUseOutcome, SecretError> {
        if !asker.is_empty() {
            store.fenced_write(|tx| {
                tx.execute(
                    "INSERT OR IGNORE INTO member_grants (member_id,operation,selector_kind,selector,pairing_id,created_at_ms,source) VALUES (?1,'secret_use','none','',?2,?3,'operator')",
                    rusqlite::params![asker, V2_PAIRING, V2_NOW],
                ).map(|_| ())
            }).unwrap();
        }
        store.secret_request_flow_approval_from(call, asker, V2_PAIRING, || V2_NOW)
    }

    fn v2_setup(tag: &str) -> (crate::test_support::TestTempDir, Arc<EncryptedStore>) {
        let (root, store) = rig(tag, 67);
        store
            .set_federation_self_member_audited(
                V2_HOME,
                crate::audit::AuditCtx::admin(crate::audit::AuditOp::FederationSelfSet),
            )
            .unwrap();
        let scope = v2_scope();
        let incarnation = format!(
            "{:032x}",
            b"key".iter().copied().map(u64::from).sum::<u64>()
        );
        let blob = agent_secret::seal(
            &store.key,
            &incarnation,
            "key",
            &scope,
            &agent_secret::SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec())),
        )
        .unwrap();
        let (host, prefix, location, origin) = phone::columns(&scope);
        store
            .fenced_write(|tx| {
                tx.execute(
                    "INSERT INTO agent_secrets (name,kind,incarnation,state,host,path_prefix,location,origin,record_version,key_id,envelope,created_at_ms) VALUES ('key',?1,?2,'active',?3,?4,?5,?6,1,?7,?8,?9)",
                    rusqlite::params![
                        scope.kind(),
                        incarnation,
                        host,
                        prefix,
                        location,
                        origin,
                        store.key_id.to_hex(),
                        blob,
                        V2_NOW
                    ],
                )?;
                crate::store::secret_coverage::seed_rules(tx, &incarnation, &scope)
            })
            .unwrap();
        let approval_pub = v2_signer()
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        store
            .secret_phone_operation(
                V2_FP,
                Some("pair-A"),
                V2_NOW,
                &crate::store::store_agent_secrets::PhoneOperation::Register {
                    deposit_pub: vec![2; 32],
                    approval_pub,
                },
                || true,
                || V2_NOW,
            )
            .unwrap();
        (root, Arc::new(store))
    }

    fn v2_item(request: &Value) -> Value {
        let bytes = URL_SAFE_NO_PAD
            .decode(request["statement_b64url"].as_str().unwrap())
            .unwrap();
        json!({"request_id":request["request_id"],"statement_sha256":phone::hex(&payload_hash(&bytes))})
    }

    fn v2_envelope(items: Vec<Value>, duration: &str, issued: i64) -> Value {
        let expiry = match duration {
            "once" => issued + 600_000,
            "hour" => issued + 3_600_000,
            "session" => issued + 86_400_000,
            "permanent" | "version" => 0,
            _ => 0,
        };
        json!({"v":"ck-secret-use-envelope/v1","items":items,"decision":"allow","duration":duration,"grant_expires_at_ms":expiry,"device_fingerprint":V2_FP,"issued_at_ms":issued})
    }

    fn v2_approve(store: &EncryptedStore, request: &Value, duration: &str) -> Value {
        let e = v2_envelope(vec![v2_item(request)], duration, V2_NOW);
        let bytes = serde_json::to_vec(&e).unwrap();
        let signature: p256::ecdsa::Signature = v2_signer().sign(&bytes);
        store
            .secret_phone_operation(
                V2_FP,
                Some("pair-A"),
                V2_NOW,
                &crate::store::store_agent_secrets::PhoneOperation::Approve {
                    envelope: bytes,
                    signature: signature.to_der().as_bytes().to_vec(),
                    digests: None,
                    card_ref: Some("card-1".into()),
                },
                || true,
                || V2_NOW,
            )
            .unwrap()
    }

    fn v2_grant_asker(store: &EncryptedStore, table: &str) -> String {
        store
            .store
            .with_conn(|c| {
                c.query_row(&format!("SELECT asking_member_id FROM {table}"), [], |r| {
                    r.get(0)
                })
            })
            .unwrap()
    }

    #[test]
    fn forwarded_use_approval_grants_and_inherits_the_asker() {
        let (_root, store) = v2_setup("v2-appr-use-fwd");
        let request = store
            .secret_use_from(&v2_call(), V2_ASKER, || V2_NOW)
            .unwrap()
            .reply;
        assert_eq!(request["status"], "approval_required");
        let reply = v2_approve(&store, &request, "hour");
        assert_eq!(
            reply,
            json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
        );
        assert_eq!(v2_grant_asker(&store, "secret_grants"), V2_ASKER);
        // The grant releases for its asker.
        let released = store
            .secret_use_from(&v2_call(), V2_ASKER, || V2_NOW)
            .unwrap()
            .reply;
        assert_eq!(released["status"], "released");
    }

    #[test]
    fn local_use_approval_still_grants_a_v1_statement() {
        let (_root, store) = v2_setup("v2-appr-use-local");
        let request = store.secret_use(&v2_call(), || V2_NOW).unwrap().reply;
        let reply = v2_approve(&store, &request, "hour");
        assert_eq!(
            reply,
            json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
        );
        assert_eq!(v2_grant_asker(&store, "secret_grants"), "");
    }

    #[test]
    fn use_approval_refuses_asker_or_version_mismatch() {
        // Forwarded row carrying a v1 statement: version is v1 but the row is not local.
        let (_root, store) = v2_setup("v2-appr-mismatch-v1");
        let forwarded = store
            .secret_use_from(&v2_call(), V2_ASKER, || V2_NOW)
            .unwrap()
            .reply;
        let request_id = forwarded["request_id"].as_str().unwrap().to_owned();
        let v1 = agent_secret::approval_statement(
            &request_id,
            V2_HOME,
            "00000000000000000000000000000149",
            &v2_call(),
            &v2_scope(),
            V2_NOW + 600_000,
        );
        let v1_bytes = serde_json::to_vec(&v1).unwrap();
        let v1_digest = phone::hex(&payload_hash(&v1_bytes));
        store
            .store
            .with_conn(|c| {
                c.execute(
                    "UPDATE secret_pending_requests SET statement_bytes=?1,statement_sha256=?2 WHERE request_id=?3",
                    rusqlite::params![v1_bytes, v1_digest, request_id],
                )
            })
            .unwrap();
        let tampered = json!({"request_id":request_id,"statement_b64url":URL_SAFE_NO_PAD.encode(&v1_bytes),"statement_sha256":v1_digest,"status":"approval_required","expires_at_ms":V2_NOW+600_000});
        assert_eq!(
            v2_approve(&store, &tampered, "hour"),
            json!({"results":[{"request_id":request_id,"outcome":"refused","code":"approval_invalid"}]})
        );
        assert_eq!(
            store
                .store
                .with_conn(
                    |c| c.query_row("SELECT COUNT(*) FROM secret_grants", [], |r| r
                        .get::<_, i64>(0))
                )
                .unwrap(),
            0
        );

        // Forwarded row whose statement names another asker.
        let (_root, store) = v2_setup("v2-appr-mismatch-asker");
        let forwarded = store
            .secret_use_from(&v2_call(), V2_ASKER, || V2_NOW)
            .unwrap()
            .reply;
        let request_id = forwarded["request_id"].as_str().unwrap().to_owned();
        store
            .store
            .with_conn(|c| {
                c.execute(
                    "UPDATE secret_pending_requests SET asking_member_id=?1 WHERE request_id=?2",
                    rusqlite::params![V2_OTHER_ASKER, request_id],
                )
            })
            .unwrap();
        assert_eq!(
            v2_approve(&store, &forwarded, "hour"),
            json!({"results":[{"request_id":request_id,"outcome":"refused","code":"approval_invalid"}]})
        );

        // Local row carrying a v2 statement: version is v2 but the row is local.
        let (_root, store) = v2_setup("v2-appr-mismatch-v2");
        let local = store.secret_use(&v2_call(), || V2_NOW).unwrap().reply;
        let request_id = local["request_id"].as_str().unwrap().to_owned();
        let v2 = agent_secret::approval_statement_for_asker(
            &request_id,
            V2_HOME,
            "00000000000000000000000000000149",
            &v2_call(),
            &v2_scope(),
            V2_NOW + 600_000,
            V2_ASKER,
        );
        let v2_bytes = serde_json::to_vec(&v2).unwrap();
        let v2_digest = phone::hex(&payload_hash(&v2_bytes));
        store
            .store
            .with_conn(|c| {
                c.execute(
                    "UPDATE secret_pending_requests SET statement_bytes=?1,statement_sha256=?2 WHERE request_id=?3",
                    rusqlite::params![v2_bytes, v2_digest, request_id],
                )
            })
            .unwrap();
        let tampered = json!({"request_id":request_id,"statement_b64url":URL_SAFE_NO_PAD.encode(&v2_bytes),"statement_sha256":v2_digest,"status":"approval_required","expires_at_ms":V2_NOW+600_000});
        assert_eq!(
            v2_approve(&store, &tampered, "hour"),
            json!({"results":[{"request_id":request_id,"outcome":"refused","code":"approval_invalid"}]})
        );

        // Local v1 statement carrying an explicit empty asker key is not the v1 object.
        let (_root, store) = v2_setup("v2-appr-mismatch-empty");
        let local = store.secret_use(&v2_call(), || V2_NOW).unwrap().reply;
        let request_id = local["request_id"].as_str().unwrap().to_owned();
        let mut v1_with_empty_asker: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(local["statement_b64url"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        v1_with_empty_asker["asking_member_id"] = json!("");
        let bytes = serde_json::to_vec(&v1_with_empty_asker).unwrap();
        let digest = phone::hex(&payload_hash(&bytes));
        store
            .store
            .with_conn(|c| {
                c.execute(
                    "UPDATE secret_pending_requests SET statement_bytes=?1,statement_sha256=?2 WHERE request_id=?3",
                    rusqlite::params![bytes, digest, request_id],
                )
            })
            .unwrap();
        let tampered = json!({"request_id":request_id,"statement_b64url":URL_SAFE_NO_PAD.encode(&bytes),"statement_sha256":digest,"status":"approval_required","expires_at_ms":V2_NOW+600_000});
        assert_eq!(
            v2_approve(&store, &tampered, "hour"),
            json!({"results":[{"request_id":request_id,"outcome":"refused","code":"approval_invalid"}]})
        );
    }

    #[test]
    fn forwarded_flow_approval_grants_v2_and_inherits_the_asker() {
        let (_root, store) = v2_setup("v2-appr-flow-fwd");
        let request = v2_flow_request_from(&store, &v2_flow_call(), V2_ASKER)
            .unwrap()
            .reply;
        let reply = v2_approve(&store, &request, "version");
        assert_eq!(
            reply,
            json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
        );
        assert_eq!(v2_grant_asker(&store, "secret_flow_grants"), V2_ASKER);
    }

    #[test]
    fn only_forwarded_flow_approval_refuses_a_v2_tag_flow_id() {
        // Local still accepts it: the request encodes as v1 and the approval grants.
        let (_root, store) = v2_setup("v2-appr-flow-tag-local");
        let mut local_call = v2_flow_call();
        local_call.flow.flow_id = agent_secret::FLOW_STATEMENT_V2.into();
        let local = store
            .secret_request_flow_approval(&local_call, || V2_NOW)
            .unwrap()
            .reply;
        assert_eq!(
            v2_approve(&store, &local, "version"),
            json!({"results":[{"request_id":local["request_id"],"outcome":"granted"}]})
        );
        // Forwarded refuses it at the request boundary.
        assert!(matches!(
            v2_flow_request_from(&store, &local_call, V2_ASKER),
            Err(agent_secret::SecretError::InvalidParams)
        ));
        // And at the approval boundary, a smuggled row with that flow id is refused.
        let (_root, store) = v2_setup("v2-appr-flow-tag-fwd");
        let request = v2_flow_request_from(&store, &v2_flow_call(), V2_ASKER)
            .unwrap()
            .reply;
        let request_id = request["request_id"].as_str().unwrap().to_owned();
        store
            .store
            .with_conn(|c| {
                c.execute(
                    "UPDATE secret_pending_requests SET flow_id=?1 WHERE request_id=?2",
                    rusqlite::params![agent_secret::FLOW_STATEMENT_V2, request_id],
                )
            })
            .unwrap();
        assert_eq!(
            v2_approve(&store, &request, "version"),
            json!({"results":[{"request_id":request_id,"outcome":"refused","code":"approval_invalid"}]})
        );
        assert_eq!(
            store
                .store
                .with_conn(
                    |c| c.query_row("SELECT COUNT(*) FROM secret_flow_grants", [], |r| r
                        .get::<_, i64>(0))
                )
                .unwrap(),
            0
        );
    }

    mod v3_approval_tests {
        use super::*;

        fn setup(login: bool) -> (crate::test_support::TestTempDir, Arc<EncryptedStore>) {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let tag = format!(
                "v3-approval-{}",
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let (root, store) = v2_setup(&tag);
            let scope = if login {
                agent_secret::SecretScope::SiteLoginOrigins {
                    origins: vec!["https://x.test".into(), "https://y.test".into()],
                }
            } else {
                agent_secret::SecretScope::ApiKeyRules {
                    rules: vec![
                        agent_secret::SecretRule {
                            port: None,
                            host: "x.test".into(),
                            path_prefix: Some("/repos/a".into()),
                        },
                        agent_secret::SecretRule {
                            port: None,
                            host: "y.test".into(),
                            path_prefix: None,
                        },
                    ],
                    location: "header:X-Api-Key".into(),
                }
            };
            let material = if login {
                agent_secret::SecretMaterial::SiteLogin {
                    username: Secret::new("test-user".into()),
                    password: Secret::new("test-password".into()),
                    otpauth: None,
                }
            } else {
                agent_secret::SecretMaterial::ApiKey(Secret::new(b"material-canary".to_vec()))
            };
            store.fenced_write(|tx| {
                let incarnation: String = tx.query_row("SELECT incarnation FROM agent_secrets", [], |r| r.get(0))?;
                let blob = agent_secret::seal(&store.key, &incarnation, "key", &scope, &material).unwrap();
                tx.execute("UPDATE agent_secrets SET kind=?1,host=NULL,path_prefix=NULL,location=?2,origin=NULL,scope_json=?3,envelope=?4", rusqlite::params![scope.kind(), if login { None } else { Some("header:X-Api-Key") }, scope.scope_json().unwrap(), blob])?;
                tx.execute("DELETE FROM agent_secret_rules WHERE incarnation = ?1", [&incarnation])?;
                crate::store::secret_coverage::seed_rules(tx, &incarnation, &scope)
            }).unwrap();
            (root, store)
        }

        fn call(login: bool) -> agent_secret::SecretUse {
            let mut call = v2_call();
            if login {
                call.sender = agent_secret::SecretSender::Cerebellum;
                call.target = agent_secret::UseTarget::SiteLogin {
                    origin: "https://x.test".into(),
                };
            }
            call
        }

        fn flow_call(login: bool) -> agent_secret::SecretFlowApproval {
            let mut call = v2_flow_call();
            if login {
                call.target = agent_secret::UseTarget::SiteLogin {
                    origin: "https://x.test".into(),
                };
                call.methods = None;
            }
            call
        }

        fn pending(store: &EncryptedStore, login: bool, flow: bool, asker: &str) -> Value {
            let result = if flow {
                v2_flow_request_from(store, &flow_call(login), asker)
            } else {
                store
                    .secret_use_from(&call(login), asker, || V2_NOW)
                    .map_err(|refusal| refusal.error)
            };
            let request = result.unwrap().reply;
            assert_eq!(request["status"], "approval_required");
            request
        }

        fn statement(request: &Value) -> Value {
            serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(request["statement_b64url"].as_str().unwrap())
                    .unwrap(),
            )
            .unwrap()
        }

        fn rewrite(store: &EncryptedStore, request: &Value, statement: &Value) -> Value {
            let bytes = serde_json::to_vec(statement).unwrap();
            let digest = phone::hex(&payload_hash(&bytes));
            store.store.with_conn(|c| c.execute(
                "UPDATE secret_pending_requests SET statement_bytes=?1,statement_sha256=?2 WHERE request_id=?3",
                rusqlite::params![bytes, digest, request["request_id"].as_str().unwrap()],
            )).unwrap();
            let mut request = request.clone();
            request["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(bytes));
            request
        }

        fn assert_refused(store: &EncryptedStore, request: &Value, flow: bool) {
            assert_eq!(
                v2_approve(store, request, if flow { "version" } else { "hour" }),
                json!({"results":[{"request_id":request["request_id"],"outcome":"refused","code":"approval_invalid"}]})
            );
            assert_eq!(count(store, "secret_grants"), 0);
            assert_eq!(count(store, "secret_flow_grants"), 0);
        }

        fn count(store: &EncryptedStore, table: &str) -> i64 {
            store
                .store
                .with_conn(|c| {
                    c.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
                })
                .unwrap()
        }

        #[test]
        fn website_approvals_release_both_kinds_for_local_and_forwarded_askers() {
            for login in [false, true] {
                for flow in [false, true] {
                    for asker in ["", V2_ASKER] {
                        let (_root, store) = setup(login);
                        let request = pending(&store, login, flow, asker);
                        let signed = statement(&request);
                        assert_eq!(
                            signed["v"],
                            if flow && !login && asker.is_empty() {
                                "ck-secret-flow-statement/v1"
                            } else if flow && !login {
                                agent_secret::FLOW_STATEMENT_V2
                            } else if flow {
                                agent_secret::FLOW_STATEMENT_V3
                            } else {
                                agent_secret::USE_STATEMENT_V3
                            }
                        );
                        if flow && !login {
                            assert_eq!(
                                signed["use"],
                                json!({
                                    "host":"x.test", "path_prefix":"/repos/a",
                                    "location":"header:X-Api-Key", "methods":["GET"]
                                })
                            );
                        }
                        assert_eq!(
                            signed.get("asking_member_id").cloned(),
                            if asker.is_empty() {
                                None
                            } else {
                                Some(json!(asker))
                            }
                        );
                        assert_eq!(
                            v2_approve(&store, &request, if flow { "version" } else { "hour" }),
                            json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
                        );
                        assert_eq!(
                            v2_grant_asker(
                                &store,
                                if flow {
                                    "secret_flow_grants"
                                } else {
                                    "secret_grants"
                                }
                            ),
                            asker
                        );
                        let released = if flow {
                            let call = flow_call(login);
                            store.secret_flow_use_from(
                                &agent_secret::SecretFlowUse {
                                    name: call.name,
                                    flow: call.flow,
                                    target: call.target,
                                    method: if login { None } else { Some("GET".into()) },
                                },
                                asker,
                                || V2_NOW,
                            )
                        } else {
                            store
                                .secret_use_from(&call(login), asker, || V2_NOW)
                                .map_err(|refusal| refusal.error)
                        }
                        .unwrap()
                        .reply;
                        assert_eq!(released["status"], "released");
                    }
                }
            }
        }

        #[test]
        fn v3_approvals_refuse_asker_presence_and_value_mismatches() {
            for login in [false, true] {
                for flow in [false, true] {
                    for asker in ["", V2_ASKER] {
                        for replacement in [None, Some(""), Some(V2_ASKER), Some(V2_OTHER_ASKER)] {
                            if replacement == if asker.is_empty() { None } else { Some(asker) } {
                                continue;
                            }
                            let (_root, store) = setup(login);
                            let request = pending(&store, login, flow, asker);
                            let mut signed = statement(&request);
                            match replacement {
                                None => {
                                    signed.as_object_mut().unwrap().remove("asking_member_id");
                                }
                                Some(value) => signed["asking_member_id"] = json!(value),
                            }
                            let request = rewrite(&store, &request, &signed);
                            assert_refused(&store, &request, flow);
                        }
                    }
                }
            }
        }

        #[test]
        fn approvals_require_the_exact_tag_for_the_stored_scope_and_asker() {
            for extended in [false, true] {
                for flow in [false, true] {
                    for asker in ["", V2_ASKER] {
                        for tag in [
                            "ck-secret-use-statement/v1",
                            "ck-secret-use-statement/v2",
                            agent_secret::USE_STATEMENT_V3,
                            "ck-secret-flow-statement/v1",
                            agent_secret::FLOW_STATEMENT_V2,
                            agent_secret::FLOW_STATEMENT_V3,
                            "unknown/v2",
                        ] {
                            let (_root, store) = if extended {
                                setup(false)
                            } else {
                                v2_setup("exact-tag")
                            };
                            let request = pending(&store, false, flow, asker);
                            let mut signed = statement(&request);
                            if signed["v"] == tag {
                                continue;
                            }
                            signed["v"] = json!(tag);
                            let request = rewrite(&store, &request, &signed);
                            assert_refused(&store, &request, flow);
                        }
                    }
                }
            }
        }

        #[test]
        fn approvals_compare_stored_use_and_the_whole_flow_statement() {
            for login in [false, true] {
                for flow in [false, true] {
                    for asker in ["", V2_ASKER] {
                        for extra_field in [false, true] {
                            if extra_field && !flow {
                                continue;
                            }
                            let (_root, store) = setup(login);
                            let request = pending(&store, login, flow, asker);
                            let mut signed = statement(&request);
                            if extra_field {
                                signed["unsigned_extension"] = json!(true);
                            } else if login {
                                signed["use"]["origins"][1] = json!("https://z.test");
                            } else if flow {
                                signed["use"]["path_prefix"] = json!("/repos/a/narrower");
                            } else {
                                signed["use"]["rules"][1]["host"] = json!("z.test");
                            }
                            let request = rewrite(&store, &request, &signed);
                            assert_refused(&store, &request, flow);
                        }
                    }
                }
            }
        }

        #[test]
        fn extended_flow_reserved_tags_are_invalid_params_without_pending_rows() {
            for login in [false, true] {
                for asker in ["", V2_ASKER] {
                    for tag in [
                        agent_secret::USE_STATEMENT_V3,
                        agent_secret::FLOW_STATEMENT_V3,
                        agent_secret::USE_STATEMENT_V2,
                        agent_secret::FLOW_STATEMENT_V2,
                    ] {
                        let (_root, store) = setup(login);
                        let mut call = flow_call(login);
                        call.flow.flow_id = tag.into();
                        let result = v2_flow_request_from(&store, &call, asker);
                        if tag.ends_with("/v2") && asker.is_empty() {
                            let request = result.unwrap().reply;
                            let expected = if login {
                                agent_secret::FLOW_STATEMENT_V3
                            } else if asker.is_empty() {
                                "ck-secret-flow-statement/v1"
                            } else {
                                agent_secret::FLOW_STATEMENT_V2
                            };
                            assert_eq!(statement(&request)["v"], expected);
                            assert_eq!(
                                v2_approve(&store, &request, "version")["results"][0]["outcome"],
                                "granted"
                            );
                        } else {
                            assert_eq!(
                                result.err(),
                                Some(agent_secret::SecretError::InvalidParams),
                                "{login} {asker} {tag}"
                            );
                            assert_eq!(count(&store, "secret_pending_requests"), 0);
                        }
                    }
                }
            }
        }

        #[test]
        fn extended_flow_commit_refuses_reserved_tags_in_pending_rows() {
            for login in [false, true] {
                for asker in ["", V2_ASKER] {
                    for tag in [
                        agent_secret::USE_STATEMENT_V3,
                        agent_secret::FLOW_STATEMENT_V3,
                        agent_secret::USE_STATEMENT_V2,
                        agent_secret::FLOW_STATEMENT_V2,
                    ] {
                        if (asker.is_empty() && tag.ends_with("/v2"))
                            || (!login && tag.ends_with("/v3"))
                        {
                            continue;
                        }
                        let (_root, store) = setup(login);
                        let request = pending(&store, login, true, asker);
                        let mut signed = statement(&request);
                        signed["flow"]["flow_id"] = json!(tag);
                        let request = rewrite(&store, &request, &signed);
                        store
                            .store
                            .with_conn(|c| {
                                c.execute(
                            "UPDATE secret_pending_requests SET flow_id=?1 WHERE request_id=?2",
                            rusqlite::params![tag, request["request_id"].as_str().unwrap()],
                        )
                            })
                            .unwrap();
                        assert_refused(&store, &request, true);
                    }
                }
            }
        }

        #[test]
        fn corrupt_stored_scopes_quarantine_approve_items_once() {
            for login in [false, true] {
                for asker in ["", V2_ASKER] {
                    for corruption in 0..7 {
                        let (_root, store) = setup(login);
                        let agent = pending(&store, login, false, asker);
                        let flow = pending(&store, login, true, asker);
                        let use_scope = statement(&agent)["use"].clone();
                        let entries = use_scope[if login { "origins" } else { "rules" }]
                            .as_array()
                            .unwrap();
                        let corrupt = match corruption {
                            0 => "[".into(),
                            1 => format!("{} ", json!(entries)),
                            2 => "[]".into(),
                            3 => json!([entries[0]]).to_string(),
                            4 => json!([entries[0], entries[0]]).to_string(),
                            5 => json!(vec![entries[0].clone(); if login { 5 } else { 9 }])
                                .to_string(),
                            6 => json!([entries[1], entries[0]]).to_string(),
                            _ => unreachable!(),
                        };
                        store
                            .store
                            .with_conn(|c| {
                                c.execute("UPDATE agent_secrets SET scope_json=?1", [&corrupt])
                            })
                            .unwrap();
                        // Either approval branch must perform the stored decode before granting.
                        let first_flow = corruption % 2 == 0;
                        let (first, second) = if first_flow {
                            (&flow, &agent)
                        } else {
                            (&agent, &flow)
                        };
                        assert_refused(&store, first, first_flow);
                        assert_refused(&store, second, !first_flow);
                        store
                            .store
                            .with_conn(|c| {
                                let state: String =
                                    c.query_row("SELECT state FROM agent_secrets", [], |r| {
                                        r.get(0)
                                    })?;
                                let audits: i64 = c.query_row(
                                    "SELECT COUNT(*) FROM audit_log WHERE op='secret_quarantine'",
                                    [],
                                    |r| r.get(0),
                                )?;
                                assert_eq!(state, "corrupt");
                                assert_eq!(audits, 1);
                                Ok(())
                            })
                            .unwrap();
                    }
                }
            }
        }

        fn phone_operation(store: &EncryptedStore, op: &super::super::PhoneOperation) -> Value {
            store
                .secret_phone_operation(V2_FP, Some("pair-A"), V2_NOW, op, || true, || V2_NOW)
                .unwrap()
        }

        fn delete_commit(store: &EncryptedStore, request: &Value) -> Value {
            try_delete_commit(store, request).unwrap()
        }

        fn try_delete_commit(
            store: &EncryptedStore,
            request: &Value,
        ) -> Result<Value, SecretError> {
            let bytes = serde_json::to_vec(&json!({
                "v":"ck-secret-use-envelope/v1", "items":[v2_item(request)],
                "decision":"delete", "duration":"none",
                "grant_expires_at_ms":request["expires_at_ms"],
                "device_fingerprint":V2_FP, "issued_at_ms":V2_NOW,
            }))
            .unwrap();
            let signature: p256::ecdsa::Signature = v2_signer().sign(&bytes);
            store.secret_phone_operation(
                V2_FP,
                Some("pair-A"),
                V2_NOW,
                &super::super::PhoneOperation::DeleteCommit {
                    envelope: bytes,
                    signature: signature.to_der().as_bytes().to_vec(),
                },
                || true,
                || V2_NOW,
            )
        }

        #[test]
        fn signed_delete_retires_the_item_atomically_with_the_row() {
            use crate::store::sync_local::tests::{item_meta, stop_audit};
            let (_root, store) = setup(false);
            let name = SyncName::Secret("key");
            store
                .fenced_write(|tx| store.sync_local_create_tx(tx, name))
                .unwrap();
            let own = item_meta(&store, name).unwrap();
            let request = phone_operation(
                &store,
                &super::super::PhoneOperation::DeleteRequest { name: "key".into() },
            );
            stop_audit(&store, true);
            assert!(try_delete_commit(&store, &request).is_err());
            assert_eq!(item_meta(&store, name), Some(own.clone()));
            assert_eq!(count(&store, "agent_secrets"), 1);
            assert_eq!(count(&store, "sync_retired_items"), 0);
            stop_audit(&store, false);
            assert_eq!(
                delete_commit(&store, &request)["results"][0]["outcome"],
                "granted"
            );
            assert_eq!(count(&store, "agent_secrets"), 0);
            assert_eq!(item_meta(&store, name), None);
            let retired = store
                .with_raw_conn(|conn| {
                    conn.query_row("SELECT item_id, version FROM sync_retired_items", [], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                })
                .unwrap();
            assert_eq!(own, retired);
        }

        #[test]
        fn phone_v1_delete_removes_extended_rows_grants_and_pending_even_with_corrupt_scope() {
            for login in [false, true] {
                for corrupt in [false, true] {
                    let (_root, store) = setup(login);
                    for flow in [false, true] {
                        for asker in ["", V2_ASKER] {
                            let request = pending(&store, login, flow, asker);
                            assert_eq!(
                                v2_approve(&store, &request, if flow { "version" } else { "hour" })
                                    ["results"][0]["outcome"],
                                "granted"
                            );
                        }
                        pending(&store, login, flow, V2_OTHER_ASKER);
                    }
                    assert_eq!(count(&store, "secret_grants"), 2);
                    assert_eq!(count(&store, "secret_flow_grants"), 2);
                    if corrupt {
                        store
                            .store
                            .with_conn(|c| c.execute("UPDATE agent_secrets SET scope_json='['", []))
                            .unwrap();
                    }
                    let request = phone_operation(
                        &store,
                        &super::super::PhoneOperation::DeleteRequest { name: "key".into() },
                    );
                    let signed = statement(&request);
                    assert_eq!(signed["v"], "ck-secret-delete-statement/v1");
                    assert!(signed.get("asking_member_id").is_none());
                    assert!(count(&store, "secret_pending_requests") >= 3);
                    assert_eq!(
                        delete_commit(&store, &request),
                        json!({"results":[{"request_id":request["request_id"],"outcome":"granted"}]})
                    );
                    for table in [
                        "agent_secrets",
                        "secret_grants",
                        "secret_flow_grants",
                        "secret_pending_requests",
                    ] {
                        assert_eq!(count(&store, table), 0, "{table}");
                    }
                }
            }
        }

        #[test]
        fn phone_delete_keeps_its_exact_v1_tag_and_absent_asker_contract() {
            for tag in [
                "ck-secret-delete-statement/v2",
                agent_secret::USE_STATEMENT_V3,
                "ck-secret-delete-statement/v1",
            ] {
                let (_root, store) = setup(false);
                let request = phone_operation(
                    &store,
                    &super::super::PhoneOperation::DeleteRequest { name: "key".into() },
                );
                let mut signed = statement(&request);
                signed["v"] = json!(tag);
                if tag == "ck-secret-delete-statement/v1" {
                    signed["asking_member_id"] = json!(V2_ASKER);
                    store
                        .store
                        .with_conn(|c| {
                            c.execute(
                                "UPDATE secret_pending_requests SET asking_member_id=?1",
                                [V2_ASKER],
                            )
                        })
                        .unwrap();
                }
                let request = rewrite(&store, &request, &signed);
                assert_eq!(
                    delete_commit(&store, &request),
                    json!({"results":[{"request_id":request["request_id"],"outcome":"refused","code":"approval_invalid"}]})
                );
                assert_eq!(count(&store, "agent_secrets"), 1);
            }
        }
    }
}
