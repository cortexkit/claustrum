use super::*;
use crate::{signing, sync_seal};
use base64::engine::general_purpose::STANDARD;
use ring::signature::{UnparsedPublicKey, ED25519};

const REQUEST_VERSION: &str = "ck-vault-recovery-request/v1";
const START_DOMAIN: &[u8] = b"ck-vault-recovery-start/v1\0";
const CANCEL_DOMAIN: &[u8] = b"ck-vault-recovery-cancel/v1\0";
const ACK_DOMAIN: &[u8] = b"ck-vault-recovery-ack/v1\0";
// THRESHOLD: Room for the fixed-width key and identifiers and the two signed names.
const MAX_TRANSFER_REQUEST_BODY_BYTES: usize = 4096;
const RECEIVE_KEY_BYTES: usize = sync_seal::ML_KEM_PUBLIC_LEN + sync_seal::X25519_LEN;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationAction {
    Start,
    Cancel,
    Ack,
}

impl MutationAction {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Start => START_DOMAIN,
            Self::Cancel => CANCEL_DOMAIN,
            Self::Ack => ACK_DOMAIN,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RequestBody {
    pub v: String,
    pub action: MutationAction,
    pub request_id: String,
    pub process_id: String,
    pub sender_binding_sha256: String,
    pub sender: Endpoint,
    pub receiver: Endpoint,
    pub fleet_id: String,
    pub sender_key_id: String,
    pub receiver_key_id: String,
    pub recovery_key_id: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub receive_key_b64url: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub request_sha256: Option<String>,
}

impl RequestBody {
    pub const VERSION: &str = REQUEST_VERSION;

    fn validate(&self) -> Result<(), ContractError> {
        if self.v != REQUEST_VERSION {
            return Err(ContractError::Version);
        }
        require(
            [
                &self.request_id,
                &self.process_id,
                &self.fleet_id,
                &self.recovery_key_id,
            ]
            .into_iter()
            .all(|id| lower_hex(id, 32))
                && lower_hex(&self.sender_binding_sha256, 64)
                && lower_hex(&self.sender_key_id, 16)
                && lower_hex(&self.receiver_key_id, 16)
                && self.sender.is_valid()
                && self.receiver.is_valid()
                && distinct_computers(&self.sender, &self.receiver)
                && transfer_span(self.issued_at_ms, self.expires_at_ms).is_some(),
        )?;
        match (self.action, &self.receive_key_b64url, &self.request_sha256) {
            (MutationAction::Start, Some(key), None) => {
                decode_fixed::<RECEIVE_KEY_BYTES>(key).map(|_| ())
            }
            (MutationAction::Cancel | MutationAction::Ack, None, Some(digest)) => {
                require(lower_hex(digest, 64))
            }
            _ => Err(ContractError::Invalid),
        }
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        let body = serde_jcs::to_vec(self).map_err(|_| ContractError::Invalid)?;
        require(body.len() <= MAX_TRANSFER_REQUEST_BODY_BYTES)?;
        Ok(body)
    }

    pub fn receive_key(&self) -> Result<sync_seal::PublicKey, ContractError> {
        require(self.action == MutationAction::Start)?;
        let encoded = self
            .receive_key_b64url
            .as_ref()
            .ok_or(ContractError::Invalid)?;
        let bytes = decode_fixed::<RECEIVE_KEY_BYTES>(encoded)?;
        let (ml_kem, x25519) = bytes.split_at(sync_seal::ML_KEM_PUBLIC_LEN);
        Ok(sync_seal::PublicKey {
            ml_kem_768: ml_kem.try_into().expect("fixed ML-KEM public key length"),
            x25519: x25519.try_into().expect("fixed X25519 public key length"),
        })
    }

    /// The caller must pass the receiver's current vault fleet-record key, never
    /// a key selected by the request or taken from key history.
    pub fn sign(&self, receiver_key_pem: &str) -> Result<SignedMutation, ContractError> {
        let bytes = self.canonical_bytes()?;
        let signature_b64url = sign_fleet(
            receiver_key_pem,
            &signing_input(self.action, &bytes),
            Some(&self.receiver_key_id),
        )?;
        Ok(SignedMutation {
            body_b64url: URL_SAFE_NO_PAD.encode(bytes),
            signature_b64url,
        })
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMutation {
    pub body_b64url: String,
    pub signature_b64url: String,
}

pub struct DecodedMutation {
    body: RequestBody,
    bytes: Vec<u8>,
    signature: [u8; 64],
}

impl SignedMutation {
    pub fn decode(wire: &[u8]) -> Result<DecodedMutation, ContractError> {
        let envelope: Self = serde_json::from_slice(wire).map_err(|_| ContractError::Invalid)?;
        let bytes = decode_b64(&envelope.body_b64url, MAX_TRANSFER_REQUEST_BODY_BYTES)?;
        let body: RequestBody =
            serde_json::from_slice(&bytes).map_err(|_| ContractError::Invalid)?;
        require(body.canonical_bytes()? == bytes)?;
        let signature = decode_fixed(&envelope.signature_b64url)?;
        Ok(DecodedMutation {
            body,
            bytes,
            signature,
        })
    }
}

impl DecodedMutation {
    pub fn body(&self) -> &RequestBody {
        &self.body
    }

    /// Digest of the original start, without the signing domain. For an ack or
    /// cancel use the `request_sha256` member rather than hashing its own bytes.
    pub fn start_sha256(&self) -> Option<String> {
        (self.body.action == MutationAction::Start).then(|| sha256(&self.bytes))
    }

    pub fn verify(&self, receiver_key: &[u8; 32]) -> Result<(), ContractError> {
        require(signing::key_id_for_public(receiver_key) == self.body.receiver_key_id)?;
        verify_fleet(
            receiver_key,
            &signing_input(self.body.action, &self.bytes),
            &self.signature,
        )
    }
}

fn signing_input(action: MutationAction, bytes: &[u8]) -> Vec<u8> {
    [action.domain(), bytes].concat()
}

pub(super) fn sign_fleet(
    pem: &str,
    input: &[u8],
    key_id: Option<&str>,
) -> Result<String, ContractError> {
    let signed = signing::sign_ed25519(pem, input).map_err(|_| ContractError::Signature)?;
    if key_id.is_some_and(|id| id != signed.key_id) {
        return Err(ContractError::Signature);
    }
    let bytes = STANDARD
        .decode(signed.signature_b64)
        .map_err(|_| ContractError::Signature)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn verify_fleet(
    key: &[u8; 32],
    input: &[u8],
    sig: &[u8; 64],
) -> Result<(), ContractError> {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(input, sig)
        .map_err(|_| ContractError::Signature)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum CollectRequest {
    Offer {
        recovery_key_id: String,
    },
    Poll {
        process_id: String,
        request_id: String,
        request_sha256: String,
        nonce: String,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        card_id: Option<String>,
    },
}

impl CollectRequest {
    pub fn decode(wire: &[u8]) -> Result<Self, ContractError> {
        let query = serde_json::from_slice(wire).map_err(|_| ContractError::Invalid)?;
        require(match &query {
            Self::Offer { recovery_key_id } => lower_hex(recovery_key_id, 32),
            Self::Poll {
                process_id,
                request_id,
                request_sha256,
                nonce,
                card_id,
            } => {
                [process_id, request_id, nonce]
                    .into_iter()
                    .all(|id| lower_hex(id, 32))
                    && lower_hex(request_sha256, 64)
                    && card_id.as_deref().is_none_or(valid_card_id)
            }
        })?;
        Ok(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_mutation_size_is_checked_before_json_decoding() {
        let limit = MAX_TRANSFER_REQUEST_BODY_BYTES;
        assert_eq!(limit, 4096);
        assert_eq!(
            decode_b64(&URL_SAFE_NO_PAD.encode(vec![0; limit]), limit)
                .unwrap()
                .len(),
            limit
        );
        assert!(decode_b64(&URL_SAFE_NO_PAD.encode(vec![0; limit + 1]), limit).is_err());
    }
}
