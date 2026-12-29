//! A carrier may offer display candidates for unknown device signers. Decoding the offer
//! is not signature verification and cannot prepare, accept or remember a grant.

use cingulate_grant::{Decision, Holder, SecretKind, SubjectKind};
use cortexkit_fleet_records::{Computers, Record, Signer};

use super::{
    delivery::{decode_grant_payload, Delivery},
    secret_delivery::{signed_sign_in, single_secret_row, SECRET_ACTIONS},
    secret_permission::valid_holders,
};
use crate::{
    agent_secret::validate_name,
    store::fleet_records::{FleetRecordTransaction, RecordKey, ShownGrant, ShownHolder},
    EncryptedStore,
};

/// Transient failures of a shown offer. Every rejection based on the record itself is
/// acknowledged without keeping the candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordShownError {
    MachineIdUnavailable,
    StoreError,
}

impl FleetRecordTransaction<'_, '_> {
    pub(crate) fn queue_shown_grant_removal(
        &self,
        grant: &ShownGrant,
        now: u64,
    ) -> rusqlite::Result<RecordKey> {
        let revoke_id = super::fixed_ids::record_id().map_err(|_| rusqlite::Error::InvalidQuery)?;
        self.queue_off_target_removal(
            &grant.fleet,
            &grant.target,
            &grant.key.id,
            None,
            &revoke_id,
            now,
        )
    }
}

/// Ingest only from the authenticated local carrier. The carrier, not the vault, attests
/// that the target reported applying this record; this call keeps no such evidence.
pub fn record_shown(
    store: &EncryptedStore,
    machine: Option<&str>,
    bytes: &[u8],
    now: u64,
) -> Result<(), RecordShownError> {
    let Some(grant) = decode_shown(bytes, now) else {
        return Ok(());
    };
    let machine = machine
        .filter(|id| !id.is_empty())
        .ok_or(RecordShownError::MachineIdUnavailable)?;
    store.keep_shown(grant, machine)
}

fn decode_shown(bytes: &[u8], now: u64) -> Option<ShownGrant> {
    let incoming = Delivery::decode(bytes).ok()?;
    let Record::Grant(grant) = &incoming.record else {
        return None;
    };
    if grant.issuer != "claustrum" || incoming.record.canonical_bytes().ok()? != incoming.raw {
        return None;
    }
    let Some(Signer::Device { fingerprint }) = incoming.signer else {
        return None;
    };
    let Computers::Listed(computers) = &grant.computers else {
        return None;
    };
    let [target] = computers.as_slice() else {
        return None;
    };
    let payload = decode_grant_payload(grant, computers, incoming.payload.as_deref()).ok()?;
    if !matches!(payload.decision(), Decision::Use | Decision::KeepExisting)
        || !valid_holders(&payload, target)
    {
        return None;
    }
    let row = single_secret_row(&payload, &SECRET_ACTIONS.only_use).ok()?;
    let [action] = row.actions() else {
        return None;
    };
    let subject = row.subject();
    if subject.kind != SubjectKind::Secret
        || subject.destination.as_ref()?.kind == SecretKind::LocalProgram
        || validate_name(&subject.id).is_err()
    {
        return None;
    }
    // The delivery window limits first application only. A signed permission end still counts.
    let expires_at_ms = match payload.expires_at_ms() {
        Some(end) if u64::try_from(end).ok()? > now => Some(end as u64),
        Some(_) => return None,
        None => None,
    };
    let holder = match row.holder() {
        Holder::Agent {
            agent_id,
            workers: Some(workers),
        } => ShownHolder::Agent {
            agent_id: agent_id.clone(),
            workers: *workers,
        },
        Holder::Flow {
            flow_id,
            install_id,
            version,
            ..
        } => ShownHolder::Flow {
            flow_id: flow_id.clone(),
            install_id: install_id.clone(),
            version: u64::try_from(*version).ok()?,
        },
        _ => return None,
    };
    Some(ShownGrant {
        history_row: super::secret_permission_rows::remote_removal_row(
            &incoming.header.key.id,
            row,
            grant.issued_at_ms,
            payload.expires_at_ms(),
        ),
        fleet: incoming.header.fleet_id,
        key: incoming.header.key,
        target: target.clone(),
        signer: fingerprint,
        issued_at_ms: grant.issued_at_ms,
        expires_at_ms,
        name: subject.id.clone(),
        row_key: row.row_key().to_string(),
        action_id: action.id.clone(),
        holder,
        methods: row.methods().map(<[String]>::to_vec),
        sign_in: signed_sign_in(row),
    })
}

#[cfg(test)]
#[path = "shown_tests.rs"]
mod tests;
