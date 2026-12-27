use cortexkit_fleet_records::Computers;
use rusqlite::{params, Transaction};

use super::{
    GrantRevokeRejection, GrantRevokeRequest, LocalApplyResult, LocalMutation, RevokeOutcome, ACTOR,
};
use crate::{
    fleet_record_guard::{
        effective_revoke_pairs, is_secret_row, permission_cancel_actions, FleetPermissionTarget,
    },
    store::{
        bot_grant_proposals::remember_removed_group, fleet_records::FleetRecordTransaction,
        store_agent_secrets::phone, AuditOp,
    },
    EncryptedStore,
};

pub(super) fn apply(
    store: &EncryptedStore,
    tx: &Transaction<'_>,
    request: &GrantRevokeRequest<'_>,
    target: FleetPermissionTarget<'_>,
    machine: Option<&str>,
    now: i64,
) -> LocalApplyResult {
    use GrantRevokeRejection::StoreIntegrity;

    let records = FleetRecordTransaction::for_read(tx, store);
    let fleet = records.current_fleet()?;
    let now = u64::try_from(now).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let FleetPermissionTarget::Row { row_key, group } = target else {
        return Ok(Ok(Some(mutation(fleet, RevokeOutcome::NotFound))));
    };
    let mut effective = Vec::new();
    for action in permission_cancel_actions(group) {
        effective.extend(
            effective_revoke_pairs(&records, &fleet, row_key, action, now)?
                .into_iter()
                .map(|grant| (grant, action)),
        );
    }
    let any_effective = !effective.is_empty();
    let candidates = effective.into_iter().filter(|(grant, _)| {
        i64::try_from(grant.accepted_at_ms)
            .is_ok_and(|accepted| accepted <= request.requested_at_ms)
    });
    let mut removed = false;
    for (grant, action) in candidates {
        let Some(machine) = machine.filter(|machine| !machine.is_empty()) else {
            return Ok(Ok(None));
        };
        let Computers::Listed(computers) = &grant.computers else {
            return Ok(Err(StoreIntegrity));
        };
        if computers.iter().any(|computer| computer == machine) {
            let secret = grant
                .rows
                .iter()
                .any(|row| row.row_key == row_key && is_secret_row(row));
            if (secret && grant.rows.len() != 1)
                || !records.queue_durable_local_revoke(
                    &fleet,
                    &grant.key.id,
                    (row_key, action),
                    secret,
                    machine,
                    now,
                )?
            {
                return Ok(Err(StoreIntegrity));
            }
        } else {
            // Previously accepted permissions are local authority even after a machine
            // change. Narrow the pair here without asking another computer to sign it.
            records.narrow_durable(&grant.key.id, row_key, action)?;
        }
        if let Some(group) = group {
            for row in grant.rows.iter().filter(|row| row.row_key == row_key) {
                remember_removed_group(tx, row, group)?;
            }
        } else {
            // These pairs stay narrowed as a whole, also when the grant is accepted again.
            tx.execute(
                "INSERT INTO grant_revoke_narrowed_pairs (account, revoke_id, fleet_id, grant_id, row_key)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![request.account, request.revoke_id, fleet, grant.key.id, row_key],
            )?;
        }
        removed = true;
    }
    let outcome = if removed {
        phone::audit(
            tx,
            &store.audit_key,
            AuditOp::SecretGrantRevoke,
            None,
            ACTOR,
            &[b"fleet", request.grant_id.as_bytes()],
        )?;
        RevokeOutcome::Revoked
    } else if any_effective {
        RevokeOutcome::KeptRegranted
    } else {
        RevokeOutcome::NotFound
    };
    Ok(Ok(Some(mutation(fleet, outcome))))
}

fn mutation(fleet: String, outcome: RevokeOutcome) -> LocalMutation {
    LocalMutation {
        outcome,
        bound_fleet: Some(fleet),
        reviewed: None,
    }
}
