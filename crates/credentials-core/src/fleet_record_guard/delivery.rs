use std::collections::{BTreeMap, BTreeSet};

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
                    Ok(_) | Err(Refusal::SignatureInvalid) => {}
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
        // Keeping existing permissions is only for what this vault itself asked to keep: its
        // frozen bot migration, the records of its own secrets switch, or exactly the
        // records it made for the permissions in effect before a join. A record accepted
        // before a recovery was covered then.
        let covered = env.join_records.get(&grant.id) == Some(&self.header.key.digest)
            || if is_secret {
                env.secret_switch_records.contains(&grant.id)
            } else {
                env.migration_id == Some(grant.id.as_str())
            };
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

pub(super) fn settle_held(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
    env: &super::Evaluation<'_>,
    delivered: Option<&str>,
    first_late: bool,
) -> rusqlite::Result<Option<RecordAnswer>> {
    let mut earliest = None;
    let mut bad_delivery = false;
    let mut verified_candidate = None;
    let mut final_candidate = None;
    let mut secret = secret_delivery::Candidates::default();
    let accepted_before = env.accepted_before(key);
    let containers = tx.containers(key)?;
    for container in &containers {
        let record =
            Delivery::decode(&container.bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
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
            secret.deadline = record.header.deliver_until_ms;
        }
        let waiting = if env.fleet.is_empty() {
            "no_current_fleet"
        } else if record.header.fleet_id != env.fleet {
            "fleet_mismatch"
        } else if let Some(keys) = env.keys {
            let past_deadline = record
                .header
                .deliver_until_ms
                .is_some_and(|end| env.now > end);
            let late = past_deadline && !accepted_before;
            let result = records::verify(
                &container.bytes,
                &records::Context {
                    expected_kinds: &[Kind::Grant, Kind::Revoke],
                    fleet_id: env.fleet,
                    machine_id: env.machine,
                    now_ms: env.now,
                    keys,
                    first_apply: record.header.kind == Kind::Grant && !past_deadline,
                },
            );
            match result {
                Ok(verified) => {
                    // The detached payload decoded at stage one is authenticated only here.
                    if let (Record::Grant(grant), Some(payload)) = (&verified.record, &payload) {
                        tx.remember_verified_grant(&grant.id, &grant.fleet_id, payload)?;
                    }
                    if is_secret {
                        secret.verified.insert(container.hash.as_str());
                    }
                    verified_candidate.get_or_insert((
                        container.hash.as_str(),
                        record.header,
                        record.raw,
                        verified,
                        payload,
                        late,
                    ));
                    continue;
                }
                Err(Refusal::SignatureInvalid) => {
                    tx.drop_invalid_signature(key, &container.hash)?;
                    bad_delivery |= delivered == Some(container.hash.as_str());
                    if is_secret {
                        secret.rejected.insert(container.hash.as_str());
                    }
                    continue;
                }
                Err(Refusal::SignerRemoved) if is_secret => {
                    secret.rejected.insert(container.hash.as_str());
                    secret.removed = true;
                    secret.removed_delivery |= delivered == Some(container.hash.as_str());
                    continue;
                }
                Err(Refusal::SignerRemoved) => "signer_removed",
                Err(Refusal::SignerUnknown) => "signer_unknown",
                Err(error @ (Refusal::IssuedInFuture | Refusal::WindowTooLong)) => {
                    // These checks occur only after a successful signature check.
                    if is_secret {
                        secret.rejected.insert(container.hash.as_str());
                    }
                    final_candidate.get_or_insert((container.hash.as_str(), answer(error.code())));
                    continue;
                }
                Err(_) => return Err(rusqlite::Error::InvalidQuery),
            }
        } else {
            "keybook_unavailable"
        };
        if is_secret {
            secret.waiting.get_or_insert(container);
        }
        earliest.get_or_insert_with(|| answer(waiting));
    }
    if let Some(deadline) = secret.deadline {
        for hash in &secret.rejected {
            tx.invalidate_rejected_secret_answer(key, hash)?;
        }
        let current = if let Some((hash, header, raw, verified, payload, late)) = verified_candidate
        {
            let (Record::Grant(grant), Some(payload), Some(payload_bytes)) =
                (verified.record, payload, verified.payload)
            else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            if late || first_late {
                let reason = if first_late {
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
        } else if let Some(waiting) = secret
            .waiting
            .filter(|_| first_late || (env.now > deadline && !accepted_before))
        {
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
    let current = if let Some((hash, header, raw, verified, payload, late)) = verified_candidate {
        if header.kind == Kind::Grant && env.migration_id == Some(key.id.as_str()) {
            let (Record::Grant(g), Some(payload)) = (verified.record, payload) else {
                return Err(rusqlite::Error::InvalidQuery);
            };
            // The frozen batch never replaces a grant, so ending its window needs
            // no reservation, even if a different body was delivered under its id.
            let settled = if late {
                let settled = answer("window_ended");
                if !tx.finalize(key, hash, &settled)? {
                    return Err(rusqlite::Error::InvalidQuery);
                }
                settled
            } else {
                let refusal =
                    tx.check_migration_batch(key, raw, &payload, env.machine, env.vocabulary)?;
                let refusal = if refusal.is_some() {
                    refusal
                } else if tx.fleet_is_paused(env.fleet)? {
                    Some("paused")
                } else {
                    let grant = accepted_grant(&header, g, &payload, env)?;
                    (!accept_migration(tx, env, &grant, hash)?).then_some("inventory")
                };
                if let Some(reason) = refusal {
                    let waiting = answer("migration_held");
                    tx.update_answer(key, &waiting)?;
                    tx.record_migration_refusal(key, reason, env.now, delivered.is_some())?;
                    waiting
                } else {
                    applied()
                }
            };
            return Ok(Some(if bad_delivery {
                answer("signature_invalid")
            } else {
                settled
            }));
        }
        let unresolved_group = payload.as_ref().is_some_and(|payload| {
            payload
                .rows()
                .iter()
                .flat_map(|row| row.groups())
                .any(|g| env.vocabulary.find_group(&g.id, &g.digest).is_none())
        });
        // For a late grant the verifier ran without its early window check,
        // so signature, time sanity and detached payload all passed first.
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
                } else if let Some(reason) = grants_mode_refusal(tx, env, &grant, accepted_before)?
                {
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
                    tx.complete_local_revoke(&key.id, raw)?;
                    // A removal of another computer's grant is addressed to the whole
                    // fleet, so its signed revoke comes back as one of this computer's own.
                    tx.complete_off_target_removal(&header, raw, env.now)?;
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

fn accept_migration(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    grant: &AcceptedGrant,
    hash: &str,
) -> rusqlite::Result<bool> {
    let mut expanded = grant.clone();
    if !effect::expand_groups(&mut expanded, env.vocabulary) {
        return Err(rusqlite::Error::InvalidQuery);
    }
    let expected = expanded
        .rows
        .iter()
        .flat_map(|row| {
            row.actions
                .iter()
                .map(|action| (&row.row_key, &action.id, &action.definition_digest))
        })
        .collect::<BTreeSet<_>>();

    if !tx.try_migration_inventory(|| {
        if !tx.accept_policy_migration_grant(grant, hash, &applied())? {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let inventory =
            super::inventory::inventory_with_vocabulary(tx, env.fleet, env.now, env.vocabulary)?;
        let mut actual = BTreeSet::new();
        for pair in inventory
            .iter()
            .filter(|pair| pair.row.subject["kind"] == "bot")
        {
            if pair.key.id != grant.key.id {
                return Ok(false);
            }
            actual.extend(
                pair.row
                    .actions
                    .iter()
                    .map(|action| (&pair.row.row_key, &action.id, &action.definition_digest)),
            );
        }
        Ok(expected == actual)
    })? {
        return Ok(false);
    }
    tx.switch_migration_batch(grant)?;
    // Compare the frozen expansion before hiding any of this batch's accepted rows.
    tx.suppress_accepted_grant(grant)?;
    Ok(true)
}

fn grants_mode_refusal(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    grant: &AcceptedGrant,
    accepted_before: bool,
) -> rusqlite::Result<Option<&'static str>> {
    if !tx.grants_mode()? {
        return Ok(None);
    }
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
