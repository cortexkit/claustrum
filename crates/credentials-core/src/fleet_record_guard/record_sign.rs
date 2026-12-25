use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{signing_input, Computers, Record, Signer};
use serde::Serialize;

use super::{effect::fleet_gate, FleetRecordGuard};
use crate::{
    contract::MODULE_ID, fleet::RECORD_KEY_ID, signing,
    store::fleet_records::FleetRecordTransaction, CredentialKind, EncryptedStore, StoreOpError,
};

/// How far ahead of the vault's clock a revoke or a deny may be dated.
const MAX_REVOKE_FUTURE_MS: u64 = 5 * 60 * 1000;

#[derive(Debug, Serialize)]
pub struct SignedRecord {
    pub signer: Signer,
    pub signature_b64url: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct RecordSignRefusal {
    pub code: &'static str,
    pub class: &'static str,
}

impl RecordSignRefusal {
    const STORE_ERROR: Self = Self::transient("store_error");
    const CORRUPT: Self = Self::permanent("corrupt");

    const fn permanent(code: &'static str) -> Self {
        Self {
            code,
            class: "permanent",
        }
    }

    const fn transient(code: &'static str) -> Self {
        Self {
            code,
            class: "transient",
        }
    }

    fn key_lookup(error: StoreOpError) -> Self {
        match error {
            StoreOpError::NotFound | StoreOpError::NeedsReauth => Self::permanent("not_found"),
            StoreOpError::Decrypt(crate::envelope::EnvelopeError::KeyMismatch { .. }) => {
                Self::transient("vault_locked")
            }
            StoreOpError::Quarantined | StoreOpError::Corrupt(_) | StoreOpError::Decrypt(_) => {
                Self::CORRUPT
            }
            _ => Self::STORE_ERROR,
        }
    }
}

/// Sign for an already admitted Callosum caller. `guard` is the same instance
/// used to dispatch reports, or absent when the supervisor supplied no machine id.
pub fn sign_record(
    store: &EncryptedStore,
    guard: Option<&FleetRecordGuard>,
    record_b64url: &str,
    now_ms: u64,
) -> Result<SignedRecord, RecordSignRefusal> {
    sign_record_with(store, guard, record_b64url, now_ms, |prepared| {
        prepared.sign_b64url()
    })
}

pub(super) fn sign_record_with(
    store: &EncryptedStore,
    guard: Option<&FleetRecordGuard>,
    record_b64url: &str,
    now_ms: u64,
    sign: impl FnOnce(signing::PreparedEd25519Signature<'_>) -> String,
) -> Result<SignedRecord, RecordSignRefusal> {
    let invalid = RecordSignRefusal::permanent("record_invalid");
    let canonical = URL_SAFE_NO_PAD.decode(record_b64url).map_err(|_| invalid)?;
    let record = Record::decode(&canonical).map_err(|_| invalid)?;
    // The person's other computers no longer listen to a removed one, so no record that it
    // signs may leave here, whatever the kind.
    if store
        .with_fleet_record_read(FleetRecordTransaction::computer_was_removed)
        .map_err(|_| RecordSignRefusal::STORE_ERROR)?
    {
        return Err(RecordSignRefusal::permanent("computer_removed"));
    }
    match (&record, guard) {
        (Record::Result(result), Some(guard)) => guard
            .with_signable_result(store, result, || {
                let signer = Signer::Computer {
                    box_id: guard.machine.clone(),
                };
                // The pinned verifier checks result signatures over canonical record
                // bytes, not the signing envelope used by permission records.
                let signature_b64url =
                    sign_with_current_key(store, &guard.machine, &canonical, sign)?;
                Ok(SignedRecord {
                    signer,
                    signature_b64url,
                })
            })
            .map_err(|_| RecordSignRefusal::STORE_ERROR)?
            .map_err(RecordSignRefusal::permanent)?,
        (Record::Result(result), None) => {
            check_fleet(store, &result.fleet_id)?;
            Err(RecordSignRefusal::transient("machine_id_unavailable"))
        }
        // These two only take access away, so a computer may sign them without asking the
        // person. Lifting a deny gives access back, which takes one of the person's devices.
        (Record::Revoke(_) | Record::Deny(_), guard) => {
            let guard =
                guard.ok_or_else(|| RecordSignRefusal::transient("machine_id_unavailable"))?;
            check_removal(store, &guard.machine, &record, &canonical, now_ms)?;
            let signer = Signer::Computer {
                box_id: guard.machine.clone(),
            };
            let input = signing_input(&record, &signer);
            let signature_b64url = sign_with_current_key(store, &guard.machine, &input, sign)?;
            Ok(SignedRecord {
                signer,
                signature_b64url,
            })
        }
        _ => Err(RecordSignRefusal::permanent("record_kind_not_signable")),
    }
}

/// The checks of a revoke and a deny, in the order the wire contract lists them.
fn check_removal(
    store: &EncryptedStore,
    machine: &str,
    record: &Record,
    canonical: &[u8],
    now_ms: u64,
) -> Result<(), RecordSignRefusal> {
    let (computers, fleet_id, issued_at_ms, not_addressed) = match record {
        Record::Revoke(revoke) => (
            &revoke.computers,
            &revoke.fleet_id,
            revoke.issued_at_ms,
            "revoke_not_addressed",
        ),
        Record::Deny(deny) => (
            &deny.computers,
            &deny.fleet_id,
            deny.issued_at_ms,
            "deny_not_addressed",
        ),
        _ => return Err(RecordSignRefusal::permanent("record_kind_not_signable")),
    };
    if let Computers::Listed(boxes) = computers {
        if !matches!(boxes.as_slice(), [box_id] if box_id == machine) {
            return Err(RecordSignRefusal::permanent(not_addressed));
        }
    }
    let refusal = store
        .with_fleet_record_transaction(|tx| {
            if let Some(code) = fleet_gate(&tx.current_fleet()?, fleet_id) {
                return Ok(Some(code));
            }
            if issued_at_ms > now_ms.saturating_add(MAX_REVOKE_FUTURE_MS) {
                return Ok(Some("issued_in_future"));
            }
            Ok(match record {
                Record::Revoke(revoke)
                    if revoke.issuer == MODULE_ID
                        && !tx.matches_signable_local_revoke(&revoke.id, canonical)? =>
                {
                    Some("revoke_not_requested")
                }
                // The vault itself never denies anything, so nobody can have asked for this.
                Record::Deny(deny) if deny.issuer == MODULE_ID => Some("deny_not_requested"),
                _ => None,
            })
        })
        .map_err(|_| RecordSignRefusal::STORE_ERROR)?;
    refusal.map_or(Ok(()), |code| Err(RecordSignRefusal::permanent(code)))
}

fn check_fleet(store: &EncryptedStore, record_fleet: &str) -> Result<(), RecordSignRefusal> {
    let current = store
        .fleet_current_id()
        .map_err(|_| RecordSignRefusal::STORE_ERROR)?;
    match fleet_gate(&current, record_fleet) {
        Some(code) => Err(RecordSignRefusal::permanent(code)),
        None => Ok(()),
    }
}

fn sign_with_current_key(
    store: &EncryptedStore,
    machine: &str,
    input: &[u8],
    sign: impl FnOnce(signing::PreparedEd25519Signature<'_>) -> String,
) -> Result<String, RecordSignRefusal> {
    let meta = store
        .meta(RECORD_KEY_ID)
        .map_err(RecordSignRefusal::key_lookup)?;
    let incarnation = meta.incarnation.ok_or(RecordSignRefusal::CORRUPT)?;
    let key = store
        .get_snapshot(RECORD_KEY_ID, &incarnation)
        .map_err(RecordSignRefusal::key_lookup)?;
    let record = key.record;
    if record.kind != CredentialKind::SigningKey {
        return Err(RecordSignRefusal::CORRUPT);
    }
    let pem =
        std::str::from_utf8(record.payload.expose()).map_err(|_| RecordSignRefusal::CORRUPT)?;
    let prepared = signing::prepare_ed25519(pem, input).map_err(|_| RecordSignRefusal::CORRUPT)?;
    // Keep the key needed to verify a signature even if the vault rotates it later.
    store
        .append_own_fleet_record_key(machine, prepared.public_key())
        .map_err(|_| RecordSignRefusal::STORE_ERROR)?;
    if record.audit_each_signature {
        store
            .append_signature_audit(
                RECORD_KEY_ID,
                (record.record_version, &key.incarnation),
                input,
                "reserved:callosum",
            )
            .map_err(|_| RecordSignRefusal::STORE_ERROR)?;
    }
    Ok(sign(prepared))
}
