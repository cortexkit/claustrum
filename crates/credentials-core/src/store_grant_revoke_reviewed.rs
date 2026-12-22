use cortexkit_fleet_records::Computers;
use rusqlite::{params, Transaction};

use super::{
    intents::{self, invalid_stored_value, Evidence, FleetRevokeFailure, StoredIntent},
    GrantRevokeRequest, LocalMutation, ReviewedGrantRevoke, ReviewedMutation, RevokeOutcome, ACTOR,
};
use crate::{
    fleet_record_guard::{is_secret_row, reviewable_revoke_pairs},
    store::{
        fleet_records::{AcceptedGrant, FleetRecordTransaction},
        get_sql_uint,
        store_agent_secrets::phone,
        AuditOp,
    },
    EncryptedStore,
};

pub(super) fn apply(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
    target: &ReviewedGrantRevoke<'_>,
    machine: Option<&str>,
    now: i64,
) -> rusqlite::Result<Option<LocalMutation>> {
    let records = FleetRecordTransaction::for_read(tx, store);
    let matching = matching_records(&records, target)?;
    let intents = StoredIntent::for_pair(tx, target.grant_id, target.row_key)?;
    let Some(machine) = machine.filter(|machine| !machine.is_empty()) else {
        return Ok(None);
    };
    let fleet = records.current_fleet()?;
    let now = u64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let reviewable = reviewable_revoke_pairs(&records, &fleet, target.row_key, now)?;
    let eligible = matching.iter().find(|grant| {
        grant.fleet_id == fleet
            && matches!(&grant.computers, Computers::Listed(ids) if ids.iter().any(|id| id == machine))
            && reviewable.iter().any(|candidate| candidate.key.id == grant.key.id)
    });
    let mut mutation = LocalMutation {
        outcome: RevokeOutcome::NotFound,
        bound_fleet: Some(fleet),
        reviewed: None,
    };
    let not_newer = |grant: &AcceptedGrant| {
        u64::try_from(request.requested_at_ms).is_ok_and(|at| grant.accepted_at_ms <= at)
    };
    let Some(grant) = eligible else {
        // A conclusive absence wins over both the acceptance time and old intent history.
        let mut newly_narrowed = false;
        for grant in matching.iter().filter(|grant| not_newer(grant)) {
            newly_narrowed |= narrow(&records, tx, request, target, grant)?;
        }
        if newly_narrowed {
            audit(store, tx, request)?;
        }
        if matching.is_empty() {
            mark_unseen(tx, request, target)?;
        }
        for sibling in reviewable
            .iter()
            .filter(|grant| grant.key.id != target.grant_id)
        {
            if !locally_narrowed(tx, &sibling.key.id, target.row_key)? {
                mutation.outcome = RevokeOutcome::KeptRegranted;
                break;
            }
        }
        return Ok(Some(mutation));
    };
    if !not_newer(grant) {
        mutation.outcome = RevokeOutcome::KeptRegranted;
        return Ok(Some(mutation));
    }

    if narrow(&records, tx, request, target, grant)? {
        audit(store, tx, request)?;
        mutation.outcome = RevokeOutcome::Revoked;
    }
    let (reference, evidence) = if matches!(&grant.computers, Computers::Listed(ids) if ids.len() == 1)
    {
        let (reference, evidence) = intents::queue(
            tx,
            intents,
            &grant.fleet_id,
            target.grant_id,
            cancel_row(grant, target.row_key)?,
            &grant.computers,
            now,
        )?;
        (Some(reference), evidence)
    } else {
        (
            None,
            Evidence::Failure(FleetRevokeFailure {
                code: "unsupported_targets",
            }),
        )
    };
    mutation.reviewed = Some(ReviewedMutation {
        computers: grant.computers.clone(),
        reference,
        evidence,
    });
    Ok(Some(mutation))
}

/// Verify linkage separately from each intent's own bytes. Another revoke ID can
/// reuse this intent, so its issue time need not be the application's apply time.
pub(super) fn validate_pending(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
) -> rusqlite::Result<()> {
    let target = request.fleet.as_ref().ok_or_else(invalid_stored_value)?;
    let (id, fleet, bound, issued, scope): (String, String, String, u64, String) = tx.query_row(
        "SELECT intent_record_id, intent_fleet_id, bound_fleet_id, intent_issued_at_ms, computers
         FROM grant_revoke_applications WHERE account = ?1 AND revoke_id = ?2",
        params![request.account, request.revoke_id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                get_sql_uint(r, 3)?,
                r.get(4)?,
            ))
        },
    )?;
    let scope: Computers = serde_json::from_str(&scope).map_err(|_| invalid_stored_value())?;
    let records = FleetRecordTransaction::for_read(tx, store);
    let matching = matching_records(&records, target)?;
    let grant = matching
        .iter()
        .find(|grant| grant.fleet_id == fleet)
        .ok_or_else(invalid_stored_value)?;
    let cancel_row = cancel_row(grant, target.row_key)?;
    let intent = StoredIntent::for_pair(tx, target.grant_id, target.row_key)?
        .into_iter()
        .find(|intent| intent.reference.record_id == id)
        .ok_or_else(invalid_stored_value)?;
    let narrowed = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM grant_revoke_narrowed_pairs
         WHERE account = ?1 AND revoke_id = ?2 AND fleet_id = ?3 AND grant_id = ?4 AND row_key = ?5)",
        params![request.account, request.revoke_id, bound, target.grant_id, target.row_key],
        |row| row.get::<_, bool>(0),
    )?;
    if !narrowed
        || bound != fleet
        || scope != grant.computers
        || !intent.reviewed
        || intent.row_key.as_deref() != cancel_row
        || intent.scope.as_ref() != Some(&scope)
        || intent.reference.fleet_id != fleet
        || intent.reference.issued_at_ms != issued
    {
        return Err(invalid_stored_value());
    }
    Ok(())
}

fn matching_records(
    records: &FleetRecordTransaction<'_, '_>,
    target: &ReviewedGrantRevoke<'_>,
) -> rusqlite::Result<Vec<AcceptedGrant>> {
    let mut grants = records.accepted_revoke_pair(target.grant_id, target.row_key)?;
    for grant in &grants {
        if !matches!(&grant.computers, Computers::Listed(ids) if !ids.is_empty())
            || grant.rows.iter().any(|row| {
                row.subject["kind"].as_str().is_none() || row.subject["id"].as_str().is_none()
            })
        {
            return Err(invalid_stored_value());
        }
        cancel_row(grant, target.row_key)?;
    }
    grants.retain(|grant| target.fleet_id.is_none_or(|fleet| fleet == grant.fleet_id));
    Ok(grants)
}

fn cancel_row<'a>(grant: &AcceptedGrant, row_key: &'a str) -> rusqlite::Result<Option<&'a str>> {
    let row = grant
        .rows
        .iter()
        .find(|row| row.row_key == row_key)
        .ok_or_else(invalid_stored_value)?;
    if is_secret_row(row) {
        if grant.rows.len() != 1 {
            return Err(invalid_stored_value());
        }
        Ok(None)
    } else {
        Ok(Some(row_key))
    }
}

fn locally_narrowed(tx: &Transaction<'_>, grant_id: &str, row_key: &str) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM fleet_local_removals WHERE grant_id = ?1 AND row_key = ?2)",
        params![grant_id, row_key],
        |row| row.get(0),
    )
}

fn narrow(
    records: &FleetRecordTransaction<'_, '_>,
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
    target: &ReviewedGrantRevoke<'_>,
    grant: &AcceptedGrant,
) -> rusqlite::Result<bool> {
    let newly_narrowed = records.narrow_durable_local_pair(target.grant_id, target.row_key)?;
    tx.execute(
        "INSERT INTO grant_revoke_narrowed_pairs (account, revoke_id, fleet_id, grant_id, row_key)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            request.account,
            request.revoke_id,
            grant.fleet_id,
            target.grant_id,
            target.row_key
        ],
    )?;
    Ok(newly_narrowed)
}

fn audit(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
) -> rusqlite::Result<()> {
    phone::audit(
        tx,
        &store.audit_key,
        AuditOp::SecretGrantRevoke,
        None,
        ACTOR,
        &[b"fleet", request.grant_id.as_bytes()],
    )
}

/// A suppression marker alone does not affect a grant. Accepting a verified pair must
/// check its markers and persist any matching narrowing in the acceptance transaction.
fn mark_unseen(
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
    target: &ReviewedGrantRevoke<'_>,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE grant_revoke_applications SET suppression = 1,
            suppression_fleet_id = COALESCE(?3, (
                SELECT fleet_id FROM first_verified_fleet WHERE grant_id = ?4 AND row_key = ?5
            )) WHERE account = ?1 AND revoke_id = ?2",
        params![
            request.account,
            request.revoke_id,
            target.fleet_id,
            target.grant_id,
            target.row_key
        ],
    )?;
    Ok(())
}
