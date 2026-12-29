//! On-target secret grants share the fleet verifier, but not the bot acceptance path.
//! The `cingulate-grant` payload decoder refuses an unknown action on a `secret`
//! row as `payload_mismatch`, before the vocabulary gate can hold it.

use std::{collections::BTreeSet, sync::LazyLock};

use cingulate_grant::{GrantPayload, Holder, Row, SecretKind, SubjectKind};
use cortexkit_fleet_records::{Computers, Grant, Record};

use super::{
    answer, applied,
    delivery::{accepted_grant, decode_grant_payload, Delivery},
    flow_bindings::applied_flow_binding,
    secret_preparation::flow_of,
    Evaluation,
};
use crate::agent_policy::secret_vocabulary::{self, SecretActions};
use crate::store::fleet_records::{
    secrets::SubjectStatus, FleetRecordTransaction, GrantRow, HeldContainer, RecordAnswer,
    RecordHeader, RecordKey, SecretCatchUpStatus,
};

pub(crate) static SECRET_ACTIONS: LazyLock<SecretActions> =
    LazyLock::new(|| secret_vocabulary::load().expect("valid built-in secret vocabulary"));

/// Whether a payload's row may have the action that also covers pressing a website's sign-in
/// button. Only a saved login has such a button, and an automation has nobody who would
/// otherwise be asked a second time.
fn can_sign_in(row: &Row) -> bool {
    row.subject()
        .destination
        .as_ref()
        .is_some_and(|destination| destination.kind == SecretKind::SiteLogin)
        && matches!(row.holder(), Holder::Agent { .. })
}

/// Whether a signed row covers pressing the website's sign-in button.
pub(super) fn signed_sign_in(row: &Row) -> bool {
    can_sign_in(row) && row.actions().contains(&SECRET_ACTIONS.sign_in)
}

pub(super) fn is_secret(payload: &GrantPayload) -> bool {
    payload.rows().iter().all(|row| {
        matches!(
            row.subject().kind,
            SubjectKind::Secret | SubjectKind::Credential
        )
    })
}

/// A pending hour has two boundaries that can change its answer without a store write.
/// Use the same card match as the evaluator; another record with the reserved ID is not a timer.
pub(super) fn held_hour_deadlines(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
    now: u64,
) -> rusqlite::Result<Option<(u64, u64)>> {
    let Some(container) = tx.containers(key)?.into_iter().next() else {
        return Ok(None);
    };
    let delivery = Delivery::decode(&container.bytes).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let (Record::Grant(grant), Some(payload)) = (delivery.record, delivery.payload) else {
        return Ok(None);
    };
    let Computers::Listed(computers) = &grant.computers else {
        return Ok(None);
    };
    if !tx.pinned_card_answer(key)?.is_some_and(|(_, hour)| hour)
        && !tx.matches_outstanding_hour(key, delivery.raw, &payload, now)?
    {
        return Ok(None);
    }
    let end = decode_grant_payload(&grant, computers, Some(&payload))
        .ok()
        .and_then(|payload| u64::try_from(payload.expires_at_ms()?).ok());
    Ok(end.map(|end| (grant.issued_at_ms, end)))
}

pub(crate) fn is_secret_row(row: &GrantRow) -> bool {
    matches!(row.subject["kind"].as_str(), Some("secret" | "credential"))
}

#[derive(Default)]
pub(super) struct Candidates<'a> {
    /// Whether the record asks for a secret at all.
    pub any: bool,
    pub verified: BTreeSet<&'a str>,
    /// The containers that came after the delivery window, checked or not.
    pub late: BTreeSet<&'a str>,
    pub rejected: BTreeSet<&'a str>,
    /// The first container that can't be checked yet, a timely one before a late one, and
    /// whether it is already too late for it.
    pub waiting: Option<(&'a HeldContainer, bool)>,
    pub removed: bool,
    pub removed_delivery: bool,
}

pub(super) struct VerifiedSecret<'a> {
    pub header: &'a RecordHeader,
    pub record_bytes: &'a [u8],
    pub grant: Grant,
    pub payload: GrantPayload,
    pub payload_bytes: Vec<u8>,
    pub hash: &'a str,
}

pub(super) fn finalize(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
    hash: &str,
    reason: &str,
) -> rusqlite::Result<RecordAnswer> {
    let result = answer(reason);
    if !tx.finalize(key, hash, &result)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(result)
}

fn wait(
    tx: &FleetRecordTransaction<'_, '_>,
    key: &RecordKey,
    reason: &str,
) -> rusqlite::Result<RecordAnswer> {
    let result = answer(reason);
    tx.update_answer(key, &result)?;
    Ok(result)
}

pub(super) fn settle_verified(
    tx: &FleetRecordTransaction<'_, '_>,
    env: &Evaluation<'_>,
    candidates: &Candidates<'_>,
    verified: VerifiedSecret<'_>,
) -> rusqlite::Result<RecordAnswer> {
    let VerifiedSecret {
        header,
        record_bytes,
        grant,
        payload,
        payload_bytes,
        hash,
    } = verified;
    let key = &header.key;
    if tx.secret_catch_up_status()? != SecretCatchUpStatus::Complete {
        return wait(tx, key, "awaiting_switch");
    }
    let mut unknown = false;
    for row in payload.rows() {
        unknown |= !row.groups().is_empty();
        for action in row.actions() {
            let sign_in = &SECRET_ACTIONS.sign_in;
            let fits = if action.id == sign_in.id {
                action == sign_in && can_sign_in(row)
            } else if action.id == env.secret_action.id {
                action == env.secret_action
            } else {
                unknown = true;
                continue;
            };
            if !fits {
                return finalize(tx, key, hash, "display_mismatch");
            }
        }
    }
    if unknown {
        return wait(tx, key, "vocabulary_unknown");
    }
    // Preparations are minted only for a single local row and a single local computer.
    let [row] = payload.rows() else {
        return finalize(tx, key, hash, "not_prepared");
    };
    if !matches!(payload.computers(), [machine] if machine == env.machine) {
        return finalize(tx, key, hash, "not_prepared");
    }
    // A saved key's destination is signed from the reviewed one kept with the preparation.
    // A delivery under a prepared record's id that signs another destination is malformed;
    // it leaves the preparation to the genuine record.
    if row.subject().kind == SubjectKind::Credential {
        if let Some(reviewed) = tx.prepared_destination(&key.id)? {
            let same = row.subject().destination.as_ref().is_some_and(|signed| {
                signed.kind == reviewed.kind
                    && signed.r#use == reviewed.r#use
                    && signed.machine_id == reviewed.machine_id
            });
            if !same {
                return finalize(tx, key, hash, "payload_mismatch");
            }
        }
    }

    let accepted_before = env.accepted_before(key);
    // The preparation holds the bytes that the person was asked about, action included. A
    // record with the other action therefore finds no preparation, also after a restart.
    let Some(prepared) = tx.prepared_secret(
        key,
        record_bytes,
        &grant.payload_digest,
        &payload_bytes,
        // The record came in time, and its preparation has the same deadline.
        env.now.min(grant.deliver_until_ms),
        accepted_before,
    )?
    else {
        if tx.matches_outstanding_hour(key, record_bytes, &payload_bytes, env.now)? {
            return wait(tx, key, "answer_pending");
        }
        return finalize(tx, key, hash, "not_prepared");
    };
    if let Some(signed) = &row.subject().destination {
        if signed.kind == SecretKind::LocalProgram
            || signed.kind != prepared.destination.kind
            || signed.r#use != prepared.destination.r#use
            || signed.machine_id != prepared.destination.machine_id
        {
            tx.deactivate_preparation(&key.id)?;
            return finalize(tx, key, hash, "not_prepared");
        }
    }
    if let Some(flow) = flow_of(row.holder()) {
        let predecessor = applied_flow_binding(
            tx,
            Some(env.machine),
            &flow.install_id,
            &prepared.binding_name,
            env.now,
        )?;
        // The predecessor was checked when the record was first accepted. After a recovery it
        // may still be on its way.
        let matches = accepted_before
            || match predecessor {
                Some((_, id)) => payload.replaces() == [id],
                None => payload.replaces().is_empty(),
            };
        if !matches
            || tx.connection_holds_fence(
                &flow,
                &prepared.binding_name,
                prepared.resolved_provider.as_deref(),
                None,
            )?
        {
            tx.deactivate_preparation(&key.id)?;
            return finalize(tx, key, hash, "not_prepared");
        }
    }
    match tx.subject_status(&prepared, env.secret_catalog, true)? {
        SubjectStatus::Current => {}
        SubjectStatus::Missing => return wait(tx, key, "subject_unknown"),
        SubjectStatus::Changed | SubjectStatus::DestinationChanged => {
            tx.deactivate_preparation(&key.id)?;
            return finalize(tx, key, hash, "not_prepared");
        }
    }
    let hash = if let Some(request) = prepared.answer_request_id {
        let hashes = tx.pending_secret_answer_hashes(&request)?;
        match hashes.as_slice() {
            // The answer itself came late. Another container of the record can't stand in for it.
            [exact] if candidates.late.contains(exact.as_str()) => {
                return finalize(tx, key, hash, "expired")
            }
            [exact] if candidates.verified.contains(exact.as_str()) => exact.clone(),
            // The card is over and Approvals has passed on no answer to it.
            [] if env.now > grant.deliver_until_ms => return finalize(tx, key, hash, "expired"),
            _ => return wait(tx, key, "answer_pending"),
        }
    } else {
        hash.to_owned()
    };
    if !accepted_before
        && env.now < grant.issued_at_ms
        && tx.pinned_card_answer(key)?.is_some_and(|(_, hour)| hour)
    {
        return wait(tx, key, "answer_pending");
    }
    let accepted = accepted_grant(header, grant, &payload, env)?;
    let result = applied();
    if !tx.accept_secret_grant(&accepted, &payload, &hash, &result, accepted_before)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(result)
}
