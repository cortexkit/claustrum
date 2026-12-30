use super::*;
use cingulate_statements::{Body, Device, RecoveryTransfer, RecoveryTransferAnswer};
use p256::ecdsa::{signature::Signer, DerSignature, SigningKey};
use zeroize::Zeroizing;

pub use cingulate_statements::{EnvelopeError, Statement, StatementError};

const STATEMENT_VERSION: &str = "ck-vault-recovery-transfer-statement/v1";
const P256_POINT_BYTES: usize = 65;
const MAX_TRANSFER_P256_DER_BYTES: usize = 72;

/// Facts from the admitted request, not from the card or its answer.
#[derive(Serialize)]
pub struct CardBinding<'a> {
    pub request_id: &'a str,
    pub sender: &'a Endpoint,
    pub receiver: &'a Endpoint,
    pub fleet_id: &'a str,
    pub recovery_key_id: &'a str,
    pub receive_key_sha256: &'a str,
    pub request_sha256: &'a str,
}

impl CardBinding<'_> {
    pub fn build(
        &self,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Statement, StatementError> {
        #[derive(Serialize)]
        struct Card<'a> {
            v: &'static str,
            #[serde(flatten)]
            binding: &'a CardBinding<'a>,
            issued_at_ms: u64,
            expires_at_ms: u64,
        }

        if !wire_time(issued_at_ms) || !wire_time(expires_at_ms) {
            return Err(StatementError::Number);
        }
        let bytes = serde_jcs::to_vec(&Card {
            v: STATEMENT_VERSION,
            binding: self,
            issued_at_ms,
            expires_at_ms,
        })
        .map_err(|_| StatementError::NotCanonical)?;
        Statement::decode(bytes)
    }

    /// Compare the card with the accepted offer and the signed start. The
    /// statement uses the giver's clock, so its issue may precede the start's.
    pub fn check(
        &self,
        statement: &Statement,
        start_issued_at_ms: u64,
        start_expires_at_ms: u64,
    ) -> Result<(), ContractError> {
        let card = transfer_card(statement).ok_or(ContractError::Invalid)?;
        let signed_span =
            transfer_span(start_issued_at_ms, start_expires_at_ms).ok_or(ContractError::Invalid)?;
        let card_span =
            transfer_span(card.issued_at_ms, card.expires_at_ms).ok_or(ContractError::Invalid)?;
        let matches_party = |expected: &Endpoint, actual: &cingulate_statements::Party| {
            expected.computer == actual.computer
                && expected.machine_id == actual.machine_id
                && expected.name == actual.name
        };
        require(
            distinct_computers(self.sender, self.receiver)
                && matches_party(self.sender, &card.sender)
                && matches_party(self.receiver, &card.receiver)
                && self.request_id == card.request_id
                && self.fleet_id == card.fleet_id
                && self.recovery_key_id == card.recovery_key_id
                && self.receive_key_sha256 == card.receive_key_sha256
                && self.request_sha256 == card.request_sha256
                && card_span <= signed_span
                && card.expires_at_ms <= start_expires_at_ms,
        )
    }
}

pub fn decode_card_statement(encoded: &str) -> Result<Statement, StatementError> {
    let statement = Statement::decode_b64url(encoded)?;
    if transfer_card(&statement).is_none() {
        return Err(StatementError::UnknownVersion);
    }
    Ok(statement)
}

pub fn transfer_card(statement: &Statement) -> Option<&RecoveryTransfer> {
    match statement.body() {
        Body::RecoveryTransfer(card) => Some(card),
        _ => None,
    }
}

/// Strict reader for the original signed envelope. Reading alone never proves
/// that the envelope was signed or that a vault should accept the answer.
pub fn decode_approval_envelope(
    encoded: &str,
    statement: &Statement,
) -> Result<RecoveryTransferAnswer, EnvelopeError> {
    RecoveryTransferAnswer::decode_b64url(encoded, statement)
}

/// A P-256 key for one giving process. There is no storage or registration form.
/// `SigningKey` zeroizes its scalar on drop.
pub struct DesktopTransferKey(SigningKey);

impl DesktopTransferKey {
    pub fn generate() -> Option<Self> {
        loop {
            let mut scalar = Zeroizing::new([0; 32]);
            getrandom::getrandom(scalar.as_mut_slice()).ok()?;
            if let Ok(key) = SigningKey::from_slice(scalar.as_slice()) {
                return Some(Self(key));
            }
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_scalar_for_test(scalar: &[u8; 32]) -> Self {
        Self(SigningKey::from_slice(scalar).unwrap())
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Return the original canonical envelope and a DER signature, both in unpadded base64url.
    pub fn sign_allow(
        &self,
        statement: &Statement,
        issued_at_ms: u64,
    ) -> Result<(String, String), ContractError> {
        let fingerprint = sha256(&self.public_key());
        let envelope = build_desktop_allow_envelope(statement, &fingerprint, issued_at_ms)?;
        let signature: DerSignature = self.0.sign(&envelope);
        Ok((
            URL_SAFE_NO_PAD.encode(envelope),
            URL_SAFE_NO_PAD.encode(signature.as_bytes()),
        ))
    }
}

fn build_desktop_allow_envelope(
    statement: &Statement,
    fingerprint: &str,
    issued_at_ms: u64,
) -> Result<Vec<u8>, ContractError> {
    let card = transfer_card(statement).ok_or(ContractError::Invalid)?;
    require(
        wire_time(issued_at_ms) && (card.issued_at_ms..card.expires_at_ms).contains(&issued_at_ms),
    )?;
    serde_jcs::to_vec(&serde_json::json!({
        "v": "ck-vault-recovery-transfer-envelope/v1",
        "decision": "allow",
        "device_fingerprint": fingerprint,
        "issued_at_ms": issued_at_ms,
        "request_id": card.request_id,
        "statement_sha256": statement.sha256(),
    }))
    .map_err(|_| ContractError::Invalid)
}

/// Authenticated route and current key supplied by the giver's own eligibility
/// check, independent of the envelope. The caller also checks live request and
/// pairing state, and for desktop, the live vault-held signing proof.
pub enum ApprovalSigner<'a> {
    Phone {
        route_fingerprint: &'a str,
        public_key: &'a [u8],
    },
    LocalDesktop {
        public_key: &'a [u8],
    },
}

/// Verify an allow signature over the exact envelope bytes, returning the
/// uncompressed public key's fingerprint for either kind of signer.
pub fn verify_approval(
    statement: &Statement,
    envelope_b64url: &str,
    signature_b64url: &str,
    signer: ApprovalSigner<'_>,
    now_ms: u64,
) -> Result<String, ContractError> {
    let answer =
        decode_approval_envelope(envelope_b64url, statement).map_err(|_| ContractError::Invalid)?;
    require(not_too_far_ahead(now_ms, answer.issued_at_ms))?;
    let public_key = match signer {
        ApprovalSigner::Phone { public_key, .. } | ApprovalSigner::LocalDesktop { public_key } => {
            public_key
        }
    };
    require(public_key.len() == P256_POINT_BYTES && public_key[0] == 4)?;
    let fingerprint = sha256(public_key);
    require(match (answer.device(), signer) {
        (
            Device::Pairing(claim),
            ApprovalSigner::Phone {
                route_fingerprint, ..
            },
        ) => claim == route_fingerprint,
        (Device::ApprovalKey(claim), ApprovalSigner::LocalDesktop { .. }) => claim == fingerprint,
        _ => false,
    })?;
    // The strict envelope reader already bounded and validated this encoding.
    // Decode its original bytes for verification, without rebuilding the JSON.
    let bytes = URL_SAFE_NO_PAD
        .decode(envelope_b64url)
        .map_err(|_| ContractError::Invalid)?;
    let signature = decode_b64(signature_b64url, MAX_TRANSFER_P256_DER_BYTES)?;
    crate::agent_secret::verify_approval_signature(&bytes, &signature, public_key)
        .map_err(|_| ContractError::Signature)?;
    Ok(fingerprint)
}
