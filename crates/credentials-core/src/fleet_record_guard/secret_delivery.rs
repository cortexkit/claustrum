//! On-target secret grants share the fleet verifier, but not the bot acceptance path.
//! The `cingulate-grant` payload decoder refuses an unknown action on a `secret`
//! row as `payload_mismatch`, before the vocabulary gate can hold it.

use std::{collections::BTreeSet, sync::LazyLock};

use cingulate_grant::{Action, GrantPayload, SecretKind, SubjectKind};
use cortexkit_fleet_records::Grant;

use super::{
    answer, applied, delivery::accepted_grant, flow_bindings::applied_flow_binding,
    secret_preparation::flow_of, Evaluation,
};
use crate::store::fleet_records::{
    secrets::SubjectStatus, FleetRecordTransaction, GrantRow, HeldContainer, RecordAnswer,
    RecordHeader, RecordKey, SecretCatchUpStatus,
};

pub(super) static PUBLISHED_ACTION: LazyLock<Action> = LazyLock::new(|| {
    crate::agent_policy::secret_vocabulary::load().expect("valid built-in secret vocabulary")
});

pub(super) fn is_secret(payload: &GrantPayload) -> bool {
    payload.rows().iter().all(|row| {
        matches!(
            row.subject().kind,
            SubjectKind::Secret | SubjectKind::Credential
        )
    })
}

pub(crate) fn is_secret_row(row: &GrantRow) -> bool {
    matches!(row.subject["kind"].as_str(), Some("secret" | "credential"))
}

#[derive(Default)]
pub(super) struct Candidates<'a> {
    pub deadline: Option<u64>,
    pub verified: BTreeSet<&'a str>,
    pub rejected: BTreeSet<&'a str>,
    pub waiting: Option<&'a HeldContainer>,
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
            if action.id != env.secret_action.id {
                unknown = true;
            } else if action != env.secret_action {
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
    let Some(prepared) = tx.prepared_secret(
        key,
        record_bytes,
        &grant.payload_digest,
        &payload_bytes,
        env.now,
        accepted_before,
    )?
    else {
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
        let hashes = tx.pending_secret_answer_hashes(&request, env.now)?;
        match hashes.as_slice() {
            [exact] if candidates.verified.contains(exact.as_str()) => exact.clone(),
            _ => return wait(tx, key, "answer_pending"),
        }
    } else {
        hash.to_owned()
    };
    let accepted = accepted_grant(header, grant, &payload, env)?;
    let result = applied();
    if !tx.accept_secret_grant(&accepted, &payload, &hash, &result, accepted_before)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(result)
}
