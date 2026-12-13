use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cortexkit_fleet_records::{Record, Signer};
use serde::Serialize;

use super::{effect::fleet_gate, FleetRecordGuard};
use crate::{fleet::RECORD_KEY_ID, signing, CredentialKind, EncryptedStore, StoreOpError};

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
) -> Result<SignedRecord, RecordSignRefusal> {
    let invalid = RecordSignRefusal::permanent("record_invalid");
    let canonical = URL_SAFE_NO_PAD.decode(record_b64url).map_err(|_| invalid)?;
    match (Record::decode(&canonical).map_err(|_| invalid)?, guard) {
        (Record::Result(result), Some(guard)) => guard
            .with_signable_result(store, &result, || {
                let signer = Signer::Computer {
                    box_id: guard.machine.clone(),
                };
                // The pinned verifier checks result signatures over canonical record
                // bytes, not the signing envelope used by permission records.
                let signature_b64url = sign_with_current_key(store, &canonical)?;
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
        (Record::Revoke(revoke), _) => {
            check_fleet(store, &revoke.fleet_id)?;
            // Revoke records have no box_id. No local revoke intents are stored.
            Err(RecordSignRefusal::permanent("revoke_not_requested"))
        }
        _ => Err(RecordSignRefusal::permanent("record_kind_not_signable")),
    }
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
    canonical: &[u8],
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
    let prepared =
        signing::prepare_ed25519(pem, canonical).map_err(|_| RecordSignRefusal::CORRUPT)?;
    if record.audit_each_signature {
        store
            .append_signature_audit(
                RECORD_KEY_ID,
                (record.record_version, &key.incarnation),
                canonical,
                "reserved:callosum",
            )
            .map_err(|_| RecordSignRefusal::STORE_ERROR)?;
    }
    Ok(prepared.sign_b64url())
}
