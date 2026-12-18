//! On-target secret grants share the fleet verifier, but not the bot acceptance path.
//! The `cingulate-grant` 0.3.0 payload decoder refuses an unknown action on a `secret`
//! row as `payload_mismatch`, before the vocabulary gate can hold it.

use std::{collections::BTreeSet, sync::LazyLock};

use cingulate_grant::{Action, GrantPayload, SecretKind, SubjectKind};
use cortexkit_fleet_records::Grant;

use super::{answer, applied, delivery::accepted_grant, Evaluation};
use crate::store::fleet_records::{
    FleetRecordTransaction, GrantRow, HeldContainer, RecordAnswer, RecordHeader, RecordKey,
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

pub(super) fn is_secret_row(row: &GrantRow) -> bool {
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

/// Preparers persist the signed bytes, canonical destination and reviewed incarnation or pin;
/// local changes deactivate the matching preparations before scheduling a recheck. Card answer
/// readers commit the exact container and hash for the request before offering it to the guard.
/// Before acceptance, the live binding check belongs in this transaction: it should compare the
/// prepared incarnation or pin, derive the current destination, and recheck `replaces` against the
/// binding's current Applied record. Use readers consume the accepted row and its stored use state,
/// never the preparation.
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

    let Some(prepared) =
        tx.prepared_secret(key, record_bytes, &grant.payload_digest, &payload_bytes)?
    else {
        return finalize(tx, key, hash, "not_prepared");
    };
    let destination: serde_json::Value = serde_json::from_str(&prepared.destination)
        .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?;
    for row in payload.rows() {
        if let Some(signed) = &row.subject().destination {
            if signed.kind == SecretKind::LocalProgram
                || serde_json::to_value(signed)
                    .map_err(|err| rusqlite::Error::ToSqlConversionFailure(Box::new(err)))?
                    != destination
            {
                return finalize(tx, key, hash, "not_prepared");
            }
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
    if !tx.accept_secret_grant(&accepted, &payload, &hash, &result)? {
        return Err(rusqlite::Error::InvalidQuery);
    }
    Ok(result)
}
