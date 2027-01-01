//! Local secret use against the guard's Applied records, under the vault writer fence.

use super::super::fleet_agent_cards::{
    self, ssh_destination, ssh_local_use, CardPreparation, CardSubject, FleetCardMode,
    FleetCardPolicy, OpenCard,
};
use super::*;
use crate::fleet_record_guard::{
    fleet_flow_holder_matches, FleetRecordGuard, FleetSecretUse, VerifiedAgentStamp,
};
use crate::store::fleet_records::{secrets::permission_mode_is_fleet, FleetRecordTransaction};
use agent_secret::{FlowIdentity, SecretFlowUse, SecretScope, SecretUseByTarget, UseTarget};
use rusqlite::Transaction;
use std::time::Duration;
use tokio::time::Instant;

/// THRESHOLD: give a newly observed fleet pause time to clear before asking about a website key.
const WEBSITE_KEY_PAUSE_WAIT_LIMIT: Duration = Duration::from_secs(10);

pub enum FleetAgentUse {
    ForwardedMode,
    Released(SecretUseOutcome),
    /// Validated local subject for the fleet card producer. No legacy request was filed.
    ApprovalRequired {
        name: String,
        incarnation: String,
        /// The card the call waits for, or `None` when no card was saved.
        card: Option<OpenCard>,
    },
}

/// A fleet use attempt either finishes the call or asks for the mode of a new head card.
pub enum FleetAgentUseAttempt {
    Done(FleetAgentUse),
    NeedsCardMode,
    SharedPaused,
    WaitForSharedFleet(Instant),
}

impl FleetAgentUseAttempt {
    fn done(self) -> Result<FleetAgentUse, SecretUseRefusal> {
        match self {
            Self::Done(outcome) => Ok(outcome),
            Self::NeedsCardMode => Err(SecretError::StoreError.into()),
            Self::SharedPaused | Self::WaitForSharedFleet(_) => {
                Err(SecretError::GrantRevocationsPending.into())
            }
        }
    }
}

struct CardRequest<'a> {
    asking: &'a AskingScope,
    fresh: bool,
    policy: FleetCardPolicy,
}

/// What a fleet vault holds for one SSH signature.
pub(super) enum FleetSsh {
    /// The vault is in forwarded mode, where fleet grants and cards play no part.
    ForwardedMode,
    Granted(Grant),
    /// No grant: the card the call waits for, or `None` when no card was saved.
    Asked(Option<OpenCard>),
}

impl EncryptedStore {
    pub fn fleet_agent_use(
        &self,
        machine: Option<&str>,
        stamp: VerifiedAgentStamp<'_>,
        call: &SecretUse,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_inner(
            machine,
            stamp,
            None,
            |_, _| Ok(Ok(ResolvedAgentUse::Named(call))),
            clock,
        )?
        .done()
    }

    pub fn fleet_agent_use_for_card(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUse,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_with_card_mode(
            machine,
            stamp,
            asking_scope,
            call,
            false,
            FleetCardMode::Old,
            clock,
        )?
        .done()
    }

    pub fn fleet_agent_use_by_target(
        &self,
        machine: Option<&str>,
        stamp: VerifiedAgentStamp<'_>,
        call: &SecretUseByTarget,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_by_target_inner(machine, stamp, None, call, clock)?
            .done()
    }

    pub fn fleet_agent_use_by_target_for_card(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUseByTarget,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_by_target_with_card_mode(
            machine,
            stamp,
            asking_scope,
            call,
            false,
            FleetCardMode::Old,
            clock,
        )?
        .done()
    }

    pub fn fleet_agent_use_fresh_card(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUse,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_with_card_mode(
            machine,
            stamp,
            asking_scope,
            call,
            true,
            FleetCardMode::Old,
            clock,
        )?
        .done()
    }

    pub fn fleet_agent_use_by_target_fresh_card(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUseByTarget,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUse, SecretUseRefusal> {
        self.fleet_agent_use_by_target_with_card_mode(
            machine,
            stamp,
            asking_scope,
            call,
            true,
            FleetCardMode::Old,
            clock,
        )?
        .done()
    }

    /// Ask for readiness only if use would otherwise save a new head card. Retry the whole
    /// use decision with a known mode; the first attempt reserves neither room nor a card ID.
    #[allow(clippy::too_many_arguments)]
    pub fn fleet_agent_use_with_card_mode(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUse,
        fresh_card: bool,
        policy: impl Into<FleetCardPolicy>,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUseAttempt, SecretUseRefusal> {
        self.fleet_agent_use_inner(
            Some(machine),
            stamp,
            Some(CardRequest {
                asking: asking_scope,
                fresh: fresh_card,
                policy: policy.into(),
            }),
            |_, _| Ok(Ok(ResolvedAgentUse::Named(call))),
            clock,
        )
    }

    /// The same mode negotiation for an eligible target-only key use.
    #[allow(clippy::too_many_arguments)]
    pub fn fleet_agent_use_by_target_with_card_mode(
        &self,
        machine: &str,
        stamp: VerifiedAgentStamp<'_>,
        asking_scope: &AskingScope,
        call: &SecretUseByTarget,
        fresh_card: bool,
        policy: impl Into<FleetCardPolicy>,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUseAttempt, SecretUseRefusal> {
        self.fleet_agent_use_by_target_inner(
            Some(machine),
            stamp,
            Some(CardRequest {
                asking: asking_scope,
                fresh: fresh_card,
                policy: policy.into(),
            }),
            call,
            clock,
        )
    }

    fn fleet_agent_use_by_target_inner(
        &self,
        machine: Option<&str>,
        stamp: VerifiedAgentStamp<'_>,
        card_request: Option<CardRequest<'_>>,
        call: &SecretUseByTarget,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUseAttempt, SecretUseRefusal> {
        let mut unknown = false;
        let result = self.fleet_agent_use_inner(
            machine,
            stamp,
            card_request,
            |store, tx| {
                let selected = store.select_basic_auth(tx, call)?;
                unknown = matches!(selected, Err(SecretError::NotFound));
                Ok(selected.map(|call| ResolvedAgentUse::ByTarget(Box::new(call))))
            },
            clock,
        );
        if unknown {
            self.record_secret_use_refusal(call.sender, None, "unknown_name");
            return result.map_err(|refusal| selection_refused(refusal.error));
        }
        result
    }

    fn fleet_agent_use_inner<'a>(
        &self,
        machine: Option<&str>,
        stamp: VerifiedAgentStamp<'_>,
        card_request: Option<CardRequest<'_>>,
        resolve: impl FnOnce(
            &Self,
            &Transaction<'_>,
        ) -> rusqlite::Result<Result<ResolvedAgentUse<'a>, SecretError>>,
        clock: impl Fn() -> i64,
    ) -> Result<FleetAgentUseAttempt, SecretUseRefusal> {
        if !self.secret_release_mode_is_fleet()? {
            return Ok(FleetAgentUseAttempt::Done(FleetAgentUse::ForwardedMode));
        }
        let asking_scope = card_request.as_ref().map(|request| request.asking);
        let fresh_card = card_request.as_ref().is_some_and(|request| request.fresh);
        let mut refused = None;
        let answer = self
            .fenced_write(|raw| {
                let records = FleetRecordTransaction::for_read(raw, self);
                let resolved = match resolve(self, raw)? {
                    Ok(call) => call,
                    Err(error) => return Ok(Err(error.into())),
                };
                let call = resolved.call();
                let now = clock();
                if let UseTarget::LocalProgram(local) = &call.target {
                    if let Err(error) = Self::validate_local_use_enabled(
                        call,
                        phone::local_programs_enabled(raw),
                        now,
                    ) {
                        return Ok(Err(error.into()));
                    }
                    if local.is_ssh() {
                        return Ok(Err(SecretError::InvalidParams.into()));
                    }
                }
                if call.sender == SecretSender::Basal {
                    refused = Some((
                        resolved,
                        Refusal {
                            detail: "flow_identity",
                            addressed: false,
                        },
                    ));
                    return Ok(Err(SecretError::NotFound.into()));
                }
                let record = match self.check_secret_use(raw, call)? {
                    Ok(record) => record,
                    Err(refusal) => {
                        refused = Some((resolved, refusal));
                        return Ok(Err(SecretError::NotFound.into()));
                    }
                };
                let mut card = None;
                if let Some(machine) = machine {
                    let guard = FleetRecordGuard::new(machine.into());
                    let website_key = matches!(call.target, UseTarget::ApiKey { .. })
                        && matches!(
                            record.scope,
                            SecretScope::ApiKey { .. } | SecretScope::ApiKeyRules { .. }
                        );
                    let fleet = if website_key {
                        records.current_fleet()?
                    } else {
                        String::new()
                    };
                    let local_question = website_key && !fleet.is_empty() && card_request.is_some();
                    if website_key && records.computer_was_removed()? {
                        return Ok(Err(SecretUseRefusal::not_found(
                            UseRefusalReason::ComputerRemoved,
                        )));
                    }
                    let use_now = use_time(now)?;
                    let mut shared_paused = local_question && records.fleet_is_paused(&fleet)?;
                    let candidates = if shared_paused {
                        Vec::new()
                    } else {
                        guard.fleet_secret_use_candidates(&records, use_now, |_, row| {
                            row.subject["kind"] == "secret"
                                && row.subject["id"] == call.name
                                && row.holder["kind"] == "agent"
                        })?
                    };
                    let mut selected = None;
                    let mut queue_pending = false;
                    let mut mismatched = Vec::new();
                    for state in candidates {
                        if !stamp.matches(&records, &state.row)?
                            || !state.matches_secret(&call.name, &record.incarnation, &call.target)
                        {
                            continue;
                        }
                        use grant_revoke_barrier::FleetGrantAdmission::*;
                        let admission =
                            grant_revoke_barrier::fleet_grant_admission(raw, self, &state.key)?;
                        if admission == FleetPaused {
                            shared_paused = true;
                            continue;
                        }
                        let coverage = state.coverage(&records, &record.scope, &call.target)?;
                        if coverage == crate::store::secret_coverage::Coverage::Changed {
                            if !fresh_card {
                                mismatched.push(state);
                            }
                            continue;
                        }
                        if fresh_card || !coverage.allows_use() {
                            continue;
                        }
                        if admission == QueuePending {
                            queue_pending = true;
                        } else if selected.as_ref().is_none_or(|first: &FleetSecretUse| {
                            // Prefer permission that also covers signing in, so the
                            // audit names the grant that really allowed it.
                            state.signs_in() && !first.signs_in()
                        }) {
                            selected = Some(state);
                        }
                    }
                    if local_question && !shared_paused {
                        shared_paused = records.fleet_is_paused(&fleet)?;
                    }
                    let pause_seen = if local_question {
                        self.observe_shared_pause(shared_paused)
                    } else {
                        None
                    };
                    let selected = selected.filter(|_| !shared_paused);
                    if let Some(state) = selected {
                        for state in mismatched {
                            state.hold(&records)?;
                        }
                        if let (Some(asking), false, true) =
                            (asking_scope, state.signs_in(), record.scope.is_site_login())
                        {
                            let wanted = LocalGrants::ForADayWithSignIn;
                            let local = self.release_fleet_local_grant(
                                raw, call, asking, &record, wanted, now,
                            )?;
                            if let Ok(Some(outcome)) = local {
                                return Ok(Ok(FleetAgentUseAttempt::Done(
                                    FleetAgentUse::Released(outcome),
                                )));
                            }
                        }
                        let reply = release_with_sign_in(&record, state.signs_in(), now)
                            .map_err(|_| rusqlite_err("secret release failed"))?;
                        self.commit_fleet_secret_release(
                            raw,
                            &state,
                            &record,
                            &call.name,
                            ReleaseBy::Agent(call.sender),
                            now,
                        )?;
                        if let Some(asking) = asking_scope.filter(|_| local_question) {
                            if let Some(open) = fleet_agent_cards::matching_website_card(
                                raw,
                                (&fleet, machine),
                                asking,
                                call,
                                &record,
                                fleet_agent_cards::WebsiteCardMatch::Close,
                                now,
                            )? {
                                fleet_agent_cards::close(raw, &open.request_id)?;
                            }
                        }
                        return Ok(Ok(FleetAgentUseAttempt::Done(FleetAgentUse::Released(
                            SecretUseOutcome {
                                reply,
                                last_use: None,
                            },
                        ))));
                    }
                    if let Some(request) = &card_request {
                        let local = if fresh_card {
                            Ok(None)
                        } else {
                            self.release_fleet_local_grant(
                                raw,
                                call,
                                request.asking,
                                &record,
                                LocalGrants::Any,
                                now,
                            )?
                        };
                        match local {
                            Ok(Some(outcome)) => {
                                if !shared_paused {
                                    for state in mismatched {
                                        state.hold(&records)?;
                                    }
                                }
                                return Ok(Ok(FleetAgentUseAttempt::Done(
                                    FleetAgentUse::Released(outcome),
                                )));
                            }
                            Err(error) => return Ok(Err(error.into())),
                            Ok(None) => {}
                        }
                        if shared_paused && !local_question {
                            return Ok(Ok(FleetAgentUseAttempt::SharedPaused));
                        }
                        if queue_pending {
                            return Ok(Err(SecretError::GrantRevocationsPending.into()));
                        }
                        if !shared_paused {
                            for state in mismatched {
                                state.hold(&records)?;
                            }
                        }
                        // Approvals would refuse the card, so say why instead of letting the
                        // caller wait for a card nobody can see.
                        if self.port_rule_unsupported(raw, &record.scope)? {
                            return Ok(Err(SecretError::SecretPortUnsupported.into()));
                        }
                        if local_question {
                            let head = if shared_paused {
                                stamp.preparation_agent_id()
                            } else {
                                None
                            };
                            card = fleet_agent_cards::matching_website_card(
                                raw,
                                (&fleet, machine),
                                request.asking,
                                call,
                                &record,
                                fleet_agent_cards::WebsiteCardMatch::Reuse { head },
                                now,
                            )?;
                            if let Some(open) = &card {
                                self.note_agent_card_ask(Some(open), now);
                                return Ok(Ok(FleetAgentUseAttempt::Done(
                                    FleetAgentUse::ApprovalRequired {
                                        name: call.name.clone(),
                                        incarnation: record.incarnation,
                                        card,
                                    },
                                )));
                            }
                            if request.policy.wait_for_shared_fleet {
                                if let Some(until) =
                                    pause_seen.map(|since| since + WEBSITE_KEY_PAUSE_WAIT_LIMIT)
                                {
                                    if Instant::now() < until {
                                        return Ok(Ok(FleetAgentUseAttempt::WaitForSharedFleet(
                                            until,
                                        )));
                                    }
                                }
                            }
                        }
                        match fleet_agent_cards::prepare(
                            raw,
                            &records,
                            &guard,
                            Some(stamp),
                            request.asking,
                            call,
                            CardSubject::Secret(&record),
                            now,
                            request.policy.mode,
                            local_question.then_some(shared_paused),
                        )? {
                            Ok(CardPreparation::Done(open)) => {
                                self.note_agent_card_ask(open.as_ref(), now);
                                card = open;
                            }
                            Ok(CardPreparation::NeedsCardMode) => {
                                return Ok(Ok(FleetAgentUseAttempt::NeedsCardMode));
                            }
                            Ok(CardPreparation::SharedPaused) => {
                                return Ok(Ok(FleetAgentUseAttempt::SharedPaused));
                            }
                            // Without a reason of its own, `not_found` means that the call names no
                            // agent to ask for.
                            Err(refusal)
                                if refusal.error == SecretError::NotFound
                                    && refusal.reason.is_none() =>
                            {
                                return Ok(Err(SecretUseRefusal::not_found(
                                    UseRefusalReason::NoFonso,
                                )))
                            }
                            Err(refusal) => return Ok(Err(refusal)),
                        }
                    } else {
                        if shared_paused {
                            return Ok(Ok(FleetAgentUseAttempt::SharedPaused));
                        }
                        if queue_pending {
                            return Ok(Err(SecretError::GrantRevocationsPending.into()));
                        }
                        for state in mismatched {
                            state.hold(&records)?;
                        }
                    }
                }
                // Also for a call that can't file a card: no approval would help it here.
                if card.is_none() && records.computer_was_removed()? {
                    return Ok(Err(SecretUseRefusal::not_found(
                        UseRefusalReason::ComputerRemoved,
                    )));
                }
                Ok(Ok(FleetAgentUseAttempt::Done(
                    FleetAgentUse::ApprovalRequired {
                        name: call.name.clone(),
                        incarnation: record.incarnation,
                        card,
                    },
                )))
            })
            .map_err(|_| SecretError::StoreError)?;
        if let Some((resolved, refusal)) = refused {
            return Err(self.explain_refusal(resolved.call(), refusal));
        }
        answer
    }

    /// In a fleet vault, the local `once` grant a settled SSH card left for this exact
    /// request, key and asking scope. Without one, file a local-only card through the
    /// fleet card producer and return it. Outside fleet mode this files nothing, so the
    /// forwarded path answers as before. On a computer that was removed from the person's
    /// account no grant allows a signature, and the card producer refuses the call.
    pub(super) fn fleet_ssh_grant(
        &self,
        tx: &Transaction<'_>,
        call: &SecretUse,
        (machine, asking): (&str, &AskingScope),
        key: &SshRecord,
        now: i64,
        fresh_card: bool,
    ) -> rusqlite::Result<Result<FleetSsh, SecretUseRefusal>> {
        let UseTarget::LocalProgram(local) = &call.target else {
            return Ok(Err(SecretError::InvalidParams.into()));
        };
        if !permission_mode_is_fleet(tx)? {
            return Ok(Ok(FleetSsh::ForwardedMode));
        }
        let grant = if fresh_card || computer_was_removed(tx)? {
            None
        } else {
            tx.query_row(
                "SELECT grant_id, duration, first_released FROM secret_grants
                  WHERE secret_name = ?1 AND incarnation = ?2 AND expires_at_ms > ?3
                    AND asking_member_id = '' AND coverage = 'scope' AND duration = 'once'
                    AND scope_owner = ?4 AND scope_kind = ?5 AND scope_ref = ?6
                    AND settlement_destination = ?7 AND local_use = ?8
                  ORDER BY granted_at_ms, grant_id LIMIT 1",
                rusqlite::params![
                    call.name,
                    key.incarnation,
                    now,
                    asking.owner,
                    asking.kind,
                    asking.scope_ref,
                    ssh_destination(&call.name, &key.incarnation, &key.fingerprint),
                    ssh_local_use(local, &call.name, &key.fingerprint)
                ],
                |r| {
                    Ok(Grant {
                        id: r.get(0)?,
                        duration: r.get(1)?,
                        first: r.get(2)?,
                    })
                },
            )
            .optional()?
        };
        if let Some(grant) = grant {
            return Ok(Ok(FleetSsh::Granted(grant)));
        }
        let records = FleetRecordTransaction::for_read(tx, self);
        let guard = FleetRecordGuard::new(machine.into());
        let filed = fleet_agent_cards::prepare(
            tx,
            &records,
            &guard,
            None,
            asking,
            call,
            CardSubject::SshKey {
                incarnation: &key.incarnation,
                fingerprint: &key.fingerprint,
            },
            now,
            FleetCardMode::Old,
            None,
        )?;
        Ok(filed
            .and_then(|prepared| match prepared {
                CardPreparation::Done(open) => {
                    self.note_agent_card_ask(open.as_ref(), now);
                    Ok(FleetSsh::Asked(open))
                }
                CardPreparation::NeedsCardMode | CardPreparation::SharedPaused => {
                    Err(SecretError::StoreError.into())
                }
            })
            // The callers of SSH signing get every `not_found` without a reason.
            .map_err(|refusal| match refusal.error {
                SecretError::NotFound => SecretError::NotFound.into(),
                _ => refusal,
            }))
    }

    pub fn secret_release_mode_is_fleet(&self) -> Result<bool, SecretError> {
        self.store
            .with_conn(permission_mode_is_fleet)
            .map_err(|_| SecretError::StoreError)
    }

    pub(super) fn release_fleet_flow_secret(
        &self,
        machine: Option<&str>,
        call: &SecretFlowUse,
        clock: impl Fn() -> i64,
    ) -> Result<SecretUseOutcome, SecretError> {
        let answer = self
            .fenced_write(|raw| {
                let records = FleetRecordTransaction::for_read(raw, self);
                let record = match self.check_secret_target(
                    raw,
                    &call.name,
                    SecretSender::Basal,
                    &call.target,
                )? {
                    Ok(record) => record,
                    Err(refusal) => return Ok(Err(refusal)),
                };
                let no_grant = |detail| {
                    Ok(Err(Refusal {
                        detail,
                        addressed: true,
                    }))
                };
                let Some(machine) = machine else {
                    return no_grant("flow_no_grant");
                };
                let now = clock();
                let guard = FleetRecordGuard::new(machine.into());
                let candidates =
                    guard.fleet_secret_use_candidates(&records, use_time(now)?, |_, row| {
                        row.subject["kind"] == "secret"
                            && row.subject["id"] == call.name
                            && fleet_flow_holder_matches(row, &call.flow, machine)
                    })?;
                let mut selected = None;
                let mut gated = false;
                let mut mismatched = Vec::new();
                let mut detail = "flow_no_grant";
                for state in candidates {
                    if !state.matches_secret(&call.name, &record.incarnation, &call.target) {
                        continue;
                    }
                    let matched = match (&call.method, &state.methods) {
                        (Some(method), Some(methods)) => methods.contains(method),
                        (None, None) => true,
                        _ => false,
                    };
                    if !matched {
                        detail = "flow_method";
                        continue;
                    }
                    use grant_revoke_barrier::FleetGrantAdmission::*;
                    let admission =
                        grant_revoke_barrier::fleet_grant_admission(raw, self, &state.key)?;
                    if admission == FleetPaused {
                        return Ok(Ok(None));
                    }
                    let coverage = state.coverage(&records, &record.scope, &call.target)?;
                    if coverage == crate::store::secret_coverage::Coverage::Changed {
                        mismatched.push(state);
                    } else if !coverage.allows_use() {
                        continue;
                    } else if admission == QueuePending {
                        gated = true;
                    } else if selected.is_none() {
                        selected = Some(state);
                    }
                }
                if selected.is_none() && gated {
                    return Ok(Ok(None));
                }
                for state in mismatched {
                    state.hold(&records)?;
                }
                let Some(state) = selected else {
                    return no_grant(detail);
                };
                let reply =
                    release(&record, now).map_err(|_| rusqlite_err("secret release failed"))?;
                self.commit_fleet_secret_release(
                    raw,
                    &state,
                    &record,
                    &call.name,
                    ReleaseBy::Flow(&call.flow),
                    now,
                )?;
                Ok(Ok(Some(SecretUseOutcome {
                    reply,
                    last_use: None,
                })))
            })
            .map_err(|_| SecretError::StoreError)?;
        answer
            .map_err(|refusal| {
                self.refuse_secret_target(&call.name, SecretSender::Basal, &call.target, refusal)
            })?
            .ok_or(SecretError::GrantRevocationsPending)
    }

    fn commit_fleet_secret_release(
        &self,
        raw: &Transaction<'_>,
        state: &FleetSecretUse,
        record: &Record,
        name: &str,
        caller: ReleaseBy<'_>,
        now: i64,
    ) -> rusqlite::Result<()> {
        if !state.first_released {
            let mut fields = vec![state.key.id.as_bytes(), record.incarnation.as_bytes()];
            let version;
            let sender = match caller {
                ReleaseBy::Agent(sender) => sender,
                ReleaseBy::Flow(flow) => {
                    version = flow.version.to_string();
                    fields.extend([flow.flow_id.as_bytes(), version.as_bytes()]);
                    SecretSender::Basal
                }
            };
            phone::audit(
                raw,
                &self.audit_key,
                AuditOp::SecretFirstRelease,
                Some(format!("secret|{name}")),
                sender.actor(),
                &fields,
            )?;
        }
        state.mark_released(&FleetRecordTransaction::for_read(raw, self), now)
    }
}

enum ReleaseBy<'a> {
    Agent(SecretSender),
    Flow(&'a FlowIdentity),
}

enum ResolvedAgentUse<'a> {
    Named(&'a SecretUse),
    ByTarget(Box<SecretUse>),
}

impl ResolvedAgentUse<'_> {
    fn call(&self) -> &SecretUse {
        match self {
            Self::Named(call) => call,
            Self::ByTarget(call) => call,
        }
    }
}

fn use_time(now: i64) -> rusqlite::Result<u64> {
    u64::try_from(now).map_err(|_| rusqlite_err("invalid release time"))
}
