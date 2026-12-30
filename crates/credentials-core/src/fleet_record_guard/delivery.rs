use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{Decision, GrantPayload, RecordFacts, ResourceKind, SubjectKind};
use cortexkit_fleet_records::{self as records, Computers, Grant, Kind, Record, Refusal, Signer};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::{
    answer, applied, effect, secret_delivery, secret_permission, vocabulary_support, Evaluation,
};
use crate::agent_policy::github_vocabulary::GithubActionSupport;
use crate::store::fleet_records::{
    AcceptedGrant, FleetRecordTransaction, GrantRow, RecordAnswer, RecordHeader, RecordKey,
    RecordPhase, StoredAction, StoredGroup,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    #[serde(borrow)]
    record: &'a RawValue,
    #[serde(borrow, default, deserialize_with = "present")]
    signer: Option<&'a RawValue>,
    signature: String,
    /// The digests of everything the device signed together with this grant.
    #[serde(default, deserialize_with = "present_digests")]
    digests: Option<Vec<String>>,
    #[serde(borrow, default, deserialize_with = "present")]
    payload: Option<&'a RawValue>,
}

fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<&'de RawValue>, D::Error> {
    <&RawValue>::deserialize(d).map(Some)
}

// Reads the member as a list, so `null` is an error and not an absent member.
fn present_digests<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<String>>, D::Error> {
    Vec::deserialize(d).map(Some)
}

pub(super) struct Delivery<'a> {
    pub header: RecordHeader,
    pub(super) raw: &'a [u8],
    pub(super) record: Record,
    pub(super) signer: Option<Signer>,
    pub(super) payload: Option<Vec<u8>>,
    pub(super) bad_list_digest: bool,
}

impl<'a> Delivery<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self, &'static str> {
        const BAD: &str = "record_undecodable";
        if bytes.len() > records::MAX_CONTAINER_BYTES {
            return Err(BAD);
        }
        let envelope: Envelope<'_> = serde_json::from_slice(bytes).map_err(|_| BAD)?;
        let raw = envelope.record.get().as_bytes();
        let record = Record::decode(raw).map_err(|error| match error {
            Refusal::KindUnexpected => "kind_invalid",
            _ => BAD,
        })?;
        let signer: Option<Signer> = envelope
            .signer
            .map(|value| serde_json::from_str(value.get()))
            .transpose()
            .map_err(|_| BAD)?;
        let signature = URL_SAFE_NO_PAD
            .decode(&envelope.signature)
            .map_err(|_| BAD)?;
        let payload = envelope
            .payload
            .map(|value| {
                let text: String = serde_json::from_str(value.get()).map_err(|_| BAD)?;
                URL_SAFE_NO_PAD.decode(text).map_err(|_| BAD)
            })
            .transpose()?;
        let (id, fleet_id, deliver_until_ms) = match &record {
            Record::Grant(g) => (&g.id, &g.fleet_id, Some(g.deliver_until_ms)),
            Record::Revoke(r) => (&r.id, &r.fleet_id, None),
            Record::Setting(s) => (&s.id, &s.fleet_id, None),
            Record::Result(r)
                if signer.is_none()
                    && payload.is_none()
                    && envelope.digests.is_none()
                    && envelope.signature.len() <= 512 =>
            {
                (&r.record_id, &r.fleet_id, None)
            }
            // The vault denies nothing, so neither kind is ever meant for it.
            Record::Deny(_) | Record::DenyLift(_) => return Err("kind_invalid"),
            _ => return Err(BAD),
        };
        let mut bad_list_digest = false;
        if !matches!(record, Record::Result(_)) {
            // Encoding only checks the pinned crate's signer form, signature length, payload
            // bounds and list rules, without reading a KeyBook or authenticating the
            // container. The delivered bytes are what is stored and verified, never these.
            let signer = signer.as_ref().ok_or(BAD)?;
            records::encode_container(&record, signer, &signature, payload.as_deref())
                .map_err(|_| BAD)?;
            if let Some(digests) = &envelope.digests {
                match records::encode_list_container(
                    &record,
                    signer,
                    digests,
                    &signature,
                    payload.as_deref(),
                ) {
                    // A list without this record's own digest has a valid shape. It is
                    // refused with the signature, once the signer's key is known.
                    Ok(_) => {}
                    Err(Refusal::SignatureInvalid) => bad_list_digest = true,
                    Err(_) => return Err(BAD),
                }
            }
        }
        Ok(Self {
            header: RecordHeader {
                key: RecordKey {
                    id: id.clone(),
                    digest: records::fingerprint(raw),
                },
                kind: record.kind(),
                fleet_id: fleet_id.clone(),
                deliver_until_ms,
            },
            raw,
            record,
            signer,
            payload,
            bad_list_digest,
        })
    }

    pub fn stage_one(&self, env: &Evaluation<'_>) -> Result<Option<GrantPayload>, &'static str> {
        let vocabulary = env.vocabulary;
        let (issuer, computers) = match &self.record {
            Record::Grant(g) => (&g.issuer, &g.computers),
            Record::Revoke(r) => (&r.issuer, &r.computers),
            _ => return Err("kind_invalid"),
        };
        if issuer != "claustrum" {
            return Err("issuer_invalid");
        }
        if let Computers::Listed(ids) = computers {
            if !ids.iter().any(|id| id == env.machine) {
                return Err("wrong_computer");
            }
        }
        let Record::Grant(grant) = &self.record else {
            return Ok(None);
        };
        if !matches!(self.signer, Some(Signer::Device { .. })) {
            return Err("signer_kind_invalid");
        }
        // A fleet-scoped grant is never accepted. GrantPayload requires a listed scope.
        let Computers::Listed(computers) = computers else {
            return Err("grant_fleet_scope");
        };
        let payload = decode_grant_payload(grant, computers, self.payload.as_deref())?;
        let is_secret = secret_delivery::is_secret(&payload);
        if !is_secret
            && payload.rows().iter().any(|row| {
                row.subject().kind != SubjectKind::Bot || app_id(&row.subject().id).is_none()
            })
        {
            return Err("subject_invalid");
        }
        if is_secret && !secret_permission::valid_holders(&payload, env.machine) {
            return Err("payload_mismatch");
        }
        if !is_secret
            && payload.rows().iter().any(|row| {
                row.resource()
                    .is_none_or(|resource| resource.kind != ResourceKind::Repository)
            })
        {
            return Err("resource_invalid");
        }
        // Keeping permissions is only for cards this vault prepared for its secrets switch
        // or a fleet join. A grant accepted before recovery was covered then.
        let covered = env.join_records.get(&grant.id) == Some(&self.header.key.digest)
            || (is_secret && env.secret_switch_records.contains(&grant.id));
        if payload.decision() == Decision::KeepExisting
            && !covered
            && !env.accepted_before(&self.header.key)
        {
            return Err("keep_existing_not_covered");
        }
        if is_secret {
            return Ok(Some(payload));
        }
        if payload
            .rows()
            .iter()
            .flat_map(|row| row.actions())
            .any(|a| {
                vocabulary.check_display(&a.id, &a.definition_digest, &a.label, a.effect.as_str())
                    == GithubActionSupport::DisplayMismatch
            })
            || payload.rows().iter().flat_map(|row| row.groups()).any(|g| {
                vocabulary.check_group_display(&g.id, &g.digest, &g.label, g.effect.as_str())
                    == GithubActionSupport::DisplayMismatch
            })
        {
            return Err("display_mismatch");
        }
        Ok(Some(payload))
    }
}

pub(super) fn decode_grant_payload(
    grant: &Grant,
    computers: &[String],
    bytes: Option<&[u8]>,
) -> Result<GrantPayload, &'static str> {
    let payload = GrantPayload::decode(
        bytes.ok_or("payload_mismatch")?,
        RecordFacts {
            id: &grant.id,
            computers,
            payload_digest: &grant.payload_digest,
            issued_at_ms: grant.issued_at_ms as i64,
        },
    )
    .map_err(|_| "payload_mismatch")?;
    if payload.issuer() != grant.issuer {
        return Err("payload_mismatch");
    }
    Ok(payload)
}

pub(super) fn app_id(subject: &str) -> Option<&str> {
    let id = subject.strip_prefix("github_app:")?;
    (!id.is_empty() && !id.starts_with('0') && id.bytes().all(|c| c.is_ascii_digit())).then_some(id)
}

/// The container that a delivery has just brought.
#[derive(Clone, Copy)]
pub(super) struct Delivered<'a> {
    pub hash: &'a str,
    /// When these bytes first arrived here.
    pub arrived_at: u64,
    /// Whether the record wasn't held before.
    pub first: bool,
    /// Only a new container needs room. A redelivery of old evidence is not an admission.
    pub new_container: bool,
}

/// A container whose signature counts.
struct VerifiedContainer<'a, 'b> {
    hash: &'a str,
    header: RecordHeader,
    raw: &'b [u8],
    verified: records::Verified,
    payload: Option<GrantPayload>,
    late: bool,
    ended: bool,
}

/// Evaluate a held record again with what the vault knows now.
///
/// Whether a grant came in time is decided by the first arrival of its container, not by the
/// time of this look: the vault may have needed until now to be able to check it. A record can
/// have several containers, each with its own arrival. A timely one counts before a late one,
/// in whatever order they came, and a late one doesn't end the record while a timely one still
/// waits for its check.
pub(super) fn settle_held(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
    env: &super::Evaluation<'_>,
    delivered: Option<Delivered<'_>>,
) -> rusqlite::Result<Option<RecordAnswer>> {
    let mut earliest = None;
    let mut bad_delivery = false;
    let mut verified_candidate: Option<VerifiedContainer<'_, '_>> = None;
    let mut timely_waits = false;
    let mut final_candidate = None;
    let mut secret = secret_delivery::Candidates::default();
    let accepted_before = env.accepted_before(key);
    let first = delivered.is_some_and(|delivered| delivered.first);
    let new_container = delivered.is_some_and(|delivered| delivered.new_container);
    let arrived_at = delivered.map(|delivered| (delivered.hash, delivered.arrived_at));
    let delivered = delivered.map(|delivered| delivered.hash);
    let containers = tx.containers(key)?;
    let pinned = tx.pinned_card_answer(key)?;
    // Until the saved answer itself reaches the guard, another signature can be held, but
    // cannot apply. Once the pinned container is here, its verification decides the record.
    let pinned_here = pinned.as_ref().and_then(|(hash, _)| {
        containers
            .iter()
            .any(|c| &c.hash == hash)
            .then_some(hash.as_str())
    });
    let mut pinned_invalid = false;
    for container in &containers {
        let selected = pinned_here.is_none_or(|hash| hash == container.hash);
        let record =
            Delivery::decode(&container.bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
        // The card this container answers, if its signer's key may not answer that card.
        let mut unanswerable = None;
        if let Some(Signer::Device { fingerprint }) = &record.signer {
            if let Some(request) = tx.pending_card_answer_request(key, &container.hash)? {
                if tx.records_only_answer_key(fingerprint)? {
                    // The device period may have ended since Approvals passed on the answer.
                    tx.discard_records_only_card_answer(&request, key, &container.hash)?;
                    return Ok(Some(answer("answer_pending")));
                }
                if !tx.key_may_answer(&request, fingerprint)? {
                    unanswerable = Some((request, fingerprint.clone()));
                }
            }
        }
        let payload = match record.stage_one(env) {
            Ok(payload) => payload,
            Err(code @ ("display_mismatch" | "keep_existing_not_covered")) => {
                let refusal = answer(code);
                tx.finalize(key, &container.hash, &refusal)?;
                return Ok(Some(refusal));
            }
            Err(_) => return Err(rusqlite::Error::InvalidQuery),
        };
        let is_secret = payload.as_ref().is_some_and(secret_delivery::is_secret);
        if is_secret {
            if !secret.any && delivered.is_none() && record.header.fleet_id == env.fleet {
                tx.observe_agent_card_delivery(key, env.fleet, env.now)?;
            }
            secret.any = true;
        }
        let late = match &record.record {
            Record::Grant(grant) => {
                // The delivery says when its own bytes came. For any other container without a
                // saved time, all the vault knows is that it is here now.
                let seen_at = arrived_at
                    .filter(|(hash, _)| *hash == container.hash)
                    .map_or(env.now, |(_, at)| at);
                let arrived = tx.note_record_arrival(&container.hash, grant, seen_at)?;
                !accepted_before && arrived > grant.deliver_until_ms
            }
            _ => false,
        };
        // A permission that has ended by itself meanwhile isn't given any more.
        let ended = !accepted_before
            && payload
                .as_ref()
                .and_then(GrantPayload::expires_at_ms)
                .is_some_and(|end| i64::try_from(env.now).map_or(true, |now| now >= end));
        if is_secret && late {
            secret.late.insert(container.hash.as_str());
        }
        let waiting = if env.fleet.is_empty() {
            "no_current_fleet"
        } else if record.header.fleet_id != env.fleet {
            "fleet_mismatch"
        } else if let Some(keys) = env.keys {
            // The verifier only knows the time of this look. Lateness is judged here instead.
            let past_deadline = record
                .header
                .deliver_until_ms
                .is_some_and(|end| env.now > end);
            let result = env.verify_container(
                tx,
                &record,
                &container.bytes,
                records::Context {
                    expected_kinds: &[Kind::Grant, Kind::Revoke],
                    fleet_id: env.fleet,
                    machine_id: env.machine,
                    now_ms: env.now,
                    keys,
                    first_apply: record.header.kind == Kind::Grant && !past_deadline,
                },
            )?;
            if let Some((request, fingerprint)) = unanswerable.as_ref().filter(|_| result.is_ok()) {
                // A key that isn't counted yet may still become one that answers. A device
                // that was removed and came back after the card was filed never may, so its
                // answer ends the card and the next call can ask again.
                if tx.answering_key(fingerprint)? {
                    tx.reject_card_answer(request)?;
                    let refusal = answer("not_prepared");
                    tx.finalize(key, &container.hash, &refusal)?;
                    return Ok(Some(refusal));
                }
            }
            match result {
                Ok(_) if unanswerable.is_some() => "answer_pending",
                Ok(verified) => {
                    if env.waiting_bounds {
                        tx.note_container_key_checked(key, &container.hash)?;
                    }
                    // The detached payload decoded at stage one is authenticated only here.
                    if let (Record::Grant(grant), Some(payload)) = (&verified.record, &payload) {
                        tx.remember_verified_grant(&grant.id, &grant.fleet_id, payload)?;
                    }
                    if is_secret {
                        secret.verified.insert(container.hash.as_str());
                    }
                    if selected
                        && verified_candidate
                            .as_ref()
                            .is_none_or(|before| before.late && !late)
                    {
                        verified_candidate = Some(VerifiedContainer {
                            hash: container.hash.as_str(),
                            header: record.header,
                            raw: record.raw,
                            verified,
                            payload,
                            late,
                            ended,
                        });
                    }
                    continue;
                }
                Err(Refusal::SignatureInvalid) => {
                    tx.drop_invalid_signature(key, &container.hash)?;
                    bad_delivery |= delivered == Some(container.hash.as_str());
                    pinned_invalid |= pinned_here == Some(container.hash.as_str());
                    if is_secret {
                        secret.rejected.insert(container.hash.as_str());
                    }
                    continue;
                }
                Err(Refusal::SignerRemoved) if is_secret => {
                    if env.waiting_bounds {
                        tx.note_container_key_checked(key, &container.hash)?;
                    }
                    secret.rejected.insert(container.hash.as_str());
                    secret.removed = true;
                    secret.removed_delivery |= delivered == Some(container.hash.as_str());
                    continue;
                }
                Err(Refusal::SignerRemoved) => {
                    if env.waiting_bounds {
                        tx.note_container_key_checked(key, &container.hash)?;
                    }
                    "signer_removed"
                }
                Err(Refusal::SignerUnknown) => "signer_unknown",
                Err(error @ (Refusal::IssuedInFuture | Refusal::WindowTooLong)) => {
                    // These checks occur only after a successful signature check.
                    if env.waiting_bounds {
                        tx.note_container_key_checked(key, &container.hash)?;
                    }
                    if is_secret {
                        secret.rejected.insert(container.hash.as_str());
                    }
                    if selected {
                        final_candidate
                            .get_or_insert((container.hash.as_str(), answer(error.code())));
                    }
                    continue;
                }
                Err(_) => return Err(rusqlite::Error::InvalidQuery),
            }
        } else {
            "keybook_unavailable"
        };
        if waiting != "signer_removed" {
            let arrival = arrived_at
                .filter(|(hash, _)| new_container && *hash == container.hash)
                .map(|(_, at)| at);
            if delivered != Some(container.hash.as_str())
                && waiting == "signer_unknown"
                && env.should_expire(tx, &record, &container.hash)?
            {
                tx.drop_invalid_signature(key, &container.hash)?;
                continue;
            }
            env.wait_for_key(tx, &record, &container.hash, container.bytes.len(), arrival)?;
        }
        if !selected {
            continue;
        }
        timely_waits |= !late && waiting != "signer_removed";
        let over = late || ended;
        if is_secret
            && secret
                .waiting
                .is_none_or(|(_, before_over)| before_over && !over)
        {
            secret.waiting = Some((container, over));
        }
        earliest.get_or_insert_with(|| answer(waiting));
    }
    let verified_candidate =
        verified_candidate.filter(|found| !found.late || found.ended || !timely_waits);
    if secret.any {
        for hash in &secret.rejected {
            tx.invalidate_rejected_secret_answer(key, hash)?;
        }
        // The rejected pin ends the card, not the record. Return a signature error only
        // for the container being delivered, and do not apply another container in this pass.
        if pinned_invalid {
            return Ok(if bad_delivery {
                Some(answer("signature_invalid"))
            } else if secret.removed_delivery {
                Some(answer("signer_removed"))
            } else {
                tx.held(key)?.map(|row| row.answer)
            });
        }
        let current = if let Some(VerifiedContainer {
            hash,
            header,
            raw,
            verified,
            payload,
            late,
            ended,
        }) = verified_candidate
        {
            let (Record::Grant(grant), Some(payload), Some(payload_bytes)) =
                (verified.record, payload, verified.payload)
            else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            if late || ended {
                let reason = if first && late {
                    "window_ended"
                } else {
                    "expired"
                };
                secret_delivery::finalize(tx, key, hash, reason)?
            } else {
                secret_delivery::settle_verified(
                    tx,
                    env,
                    &secret,
                    secret_delivery::VerifiedSecret {
                        header: &header,
                        record_bytes: raw,
                        grant,
                        payload,
                        payload_bytes,
                        hash,
                    },
                )?
            }
        } else if let Some((waiting, _)) = secret.waiting.filter(|(_, over)| *over) {
            secret_delivery::finalize(tx, key, &waiting.hash, "expired")?
        } else if let Some((hash, refusal)) = final_candidate {
            tx.finalize(key, hash, &refusal)?;
            refusal
        } else if let Some(current) =
            earliest.or_else(|| secret.removed.then(|| answer("signer_removed")))
        {
            tx.update_answer(key, &current)?;
            current
        } else {
            return Ok(bad_delivery.then(|| answer("signature_invalid")));
        };
        return Ok(Some(if bad_delivery {
            answer("signature_invalid")
        } else if secret.removed_delivery {
            answer("signer_removed")
        } else {
            current
        }));
    }
    let current = if let Some(VerifiedContainer {
        hash,
        header,
        raw,
        verified,
        payload,
        late,
        ..
    }) = verified_candidate
    {
        let unresolved_group = payload.as_ref().is_some_and(|payload| {
            payload
                .rows()
                .iter()
                .flat_map(|row| row.groups())
                .any(|g| env.vocabulary.find_group(&g.id, &g.digest).is_none())
        });
        // After the deadline the verifier runs without its window check, so for a late grant
        // the signature, the issue time and the detached payload have all passed.
        let superseded = header.kind == Kind::Grant && tx.proposal_record_superseded(key)?;
        let mut settled = if superseded {
            answer("record_conflict")
        } else if unresolved_group {
            answer("vocabulary_unknown")
        } else if late {
            answer("window_ended")
        } else {
            applied()
        };
        let changed = match (verified.record, payload) {
            (Record::Grant(_), Some(_)) if superseded => tx.finalize(key, hash, &settled)?,
            // Neither accepting a grant nor ending its delivery window may apply
            // replacements until all its groups resolve.
            (Record::Grant(_), Some(_)) if unresolved_group => {
                tx.update_answer(key, &settled)?;
                true
            }
            (Record::Grant(g), Some(payload)) => {
                let grant = accepted_grant(&header, g, &payload, env)?;
                if late {
                    tx.refuse_proposal_record(key, env.now)?;
                    tx.end_grant_window(&grant, hash, &verified.signer)?
                } else if let Some(reason) = bot_grant_refusal(tx, env, &grant, accepted_before)? {
                    settled = answer(reason);
                    if reason == "bound_to_other_agent" {
                        tx.refuse_proposal_record(key, env.now)?;
                        tx.finalize(key, hash, &settled)?
                    } else {
                        tx.update_answer(key, &settled)?;
                        true
                    }
                } else {
                    tx.accept_grant(&grant, hash, &settled)?
                }
            }
            (Record::Revoke(revoke), None) => {
                let accepted =
                    tx.accept_revoke(&revoke, &key.digest, hash, &verified.signer, &settled)?;
                if accepted && revoke.issuer == "claustrum" {
                    // A removal of another computer's grant is addressed to the whole
                    // fleet, so its signed revoke comes back as one of this computer's own.
                    tx.complete_ordinary_own_revoke(&header, raw, hash, env.now)?;
                }
                accepted
            }
            _ => return Err(rusqlite::Error::InvalidQuery),
        };
        if !changed {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Some(settled)
    } else if let Some((hash, refusal)) = final_candidate {
        if tx.finalize(key, hash, &refusal)? {
            tx.refuse_proposal_record(key, env.now)?;
        }
        Some(refusal)
    } else if let Some(current) = earliest {
        tx.update_answer(key, &current)?;
        Some(current)
    } else {
        None
    };
    Ok(if bad_delivery {
        Some(answer("signature_invalid"))
    } else {
        current
    })
}

fn bot_grant_refusal(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    grant: &AcceptedGrant,
    accepted_before: bool,
) -> rusqlite::Result<Option<&'static str>> {
    // Reserve nothing until every row can participate in the holder check.
    // Otherwise a row that is inactive now could become active after a conflicting grant.
    for row in &grant.rows {
        if let Some(reason) = effect::holder_refusal(tx, row)? {
            return Ok(Some(reason));
        }
        if row.actions.iter().any(|action| !action.checked) {
            return Ok(Some("vocabulary_unknown"));
        }
    }

    let mut incoming = BTreeMap::new();
    for row in &grant.rows {
        let repo = effect::repository(row)?;
        let holder = effect::agent_holder(row).ok_or(rusqlite::Error::InvalidQuery)?;
        if incoming
            .insert(repo, holder)
            .is_some_and(|other| other != holder)
        {
            return Ok(Some("bound_to_other_agent"));
        }
    }
    // This refusal is final. After a recovery the other grant's removal may still be on its
    // way, so a grant accepted before goes to the ranking of accepted rows, which lets only
    // one holder have a repository.
    Ok(
        (!accepted_before && effect::has_holder_conflict(tx, env.fleet, env.now, &incoming)?)
            .then_some("bound_to_other_agent"),
    )
}

pub(super) fn accepted_grant(
    header: &RecordHeader,
    grant: records::Grant,
    payload: &GrantPayload,
    env: &Evaluation<'_>,
) -> rusqlite::Result<AcceptedGrant> {
    let is_secret = secret_delivery::is_secret(payload);
    let rows = payload
        .rows()
        .iter()
        .map(|row| {
            let actions = row
                .actions()
                .iter()
                .map(|a| {
                    let mut action = StoredAction {
                        id: a.id.clone(),
                        definition_digest: a.definition_digest.clone(),
                        label: a.label.clone(),
                        effect: a.effect.as_str().into(),
                        checked: false,
                    };
                    action.checked = is_secret
                        || vocabulary_support(env.vocabulary, &action)
                            == GithubActionSupport::Matched;
                    action
                })
                .collect();
            let encode_error = |e| rusqlite::Error::ToSqlConversionFailure(Box::new(e));
            Ok(GrantRow {
                row_key: row.row_key().into(),
                actions,
                groups: row
                    .groups()
                    .iter()
                    .map(|group| StoredGroup {
                        id: group.id.clone(),
                        digest: group.digest.clone(),
                    })
                    .collect(),
                holder: serde_json::to_value(row.holder()).map_err(encode_error)?,
                subject: serde_json::to_value(row.subject()).map_err(encode_error)?,
                resource: serde_json::to_value(row.resource()).map_err(encode_error)?,
            })
        })
        .collect::<rusqlite::Result<_>>()?;
    Ok(AcceptedGrant {
        key: header.key.clone(),
        issuer: grant.issuer,
        fleet_id: grant.fleet_id,
        computers: grant.computers,
        issued_at_ms: grant.issued_at_ms,
        deliver_until_ms: grant.deliver_until_ms,
        expires_at_ms: payload.expires_at_ms().map(|ms| ms as u64),
        replaces: payload.replaces().to_vec(),
        accepted_at_ms: env.now,
        display_mismatch: false,
        rows,
    })
}

pub(super) enum Replay {
    Conflict,
    Settled,
}

pub(super) fn replay(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
) -> rusqlite::Result<Option<Replay>> {
    if tx
        .reserved_digest(&key.id)?
        .is_some_and(|digest| digest != key.digest)
    {
        return Ok(Some(Replay::Conflict));
    }
    Ok(tx
        .held(key)?
        .filter(|held| held.phase != RecordPhase::Held)
        .map(|_| Replay::Settled))
}
