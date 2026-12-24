//! The vault's side of phone recovery: reading a seal request, checking the approval
//! signature, and the times in which an approval counts. The formats themselves are in
//! `cortexkit_recovery_file`.

use cortexkit_recovery_file::vault_internal::decode_bounded;
use serde::Deserialize;
use serde_json::Value;

use super::PASSKEY_CREDENTIAL_ID_MAX_BYTES;
use crate::{
    agent_secret::{
        verify_approval_signature, SecretError, RSA_APPROVAL_SIGNATURE_BYTES,
        SECRET_ISSUE_SKEW_LIMIT_MS,
    },
    enrollment::decode_lower_hex_32,
};

pub use cortexkit_recovery_file::{
    envelope_bytes, evaluated_prf_input, seal_answer, statement_sha256, Answer, DecapsulationKey,
    Envelope, Statement, StatementInvalid, TransportInvalid, KEM_CIPHERTEXT_BYTES,
    KEM_PUBLIC_BYTES, REQUEST_LIFETIME_MS, SEALED_PRF_BYTES, STATEMENT_MAX_BYTES,
};

pub const ENVELOPE_MAX_BYTES: usize = 1_024;
pub const SIGNATURE_MAX_BYTES: usize = RSA_APPROVAL_SIGNATURE_BYTES;

/// The decoded parameters. At this stage neither approval nor transport is checked.
pub struct SealParams {
    pub envelope: Vec<u8>,
    pub signature: Vec<u8>,
    pub payload: Answer,
}

impl SealParams {
    pub fn parse(params: &Value) -> Result<Self, SecretError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire<'a> {
            envelope_b64url: &'a str,
            signature_b64url: &'a str,
            credential_id_b64url: &'a str,
            kem_ciphertext_b64url: &'a str,
            sealed_prf_b64url: &'a str,
        }

        let invalid = SecretError::InvalidParams;
        if !params.is_object() {
            return Err(invalid);
        }
        let wire = Wire::deserialize(params).map_err(|_| invalid)?;
        Ok(Self {
            envelope: decode_bounded(wire.envelope_b64url, 1, ENVELOPE_MAX_BYTES).ok_or(invalid)?,
            signature: decode_bounded(wire.signature_b64url, 1, SIGNATURE_MAX_BYTES)
                .ok_or(invalid)?,
            payload: Answer::from_parts(
                decode_bounded(
                    wire.credential_id_b64url,
                    1,
                    PASSKEY_CREDENTIAL_ID_MAX_BYTES,
                )
                .ok_or(invalid)?,
                decode_exact(wire.kem_ciphertext_b64url).ok_or(invalid)?,
                decode_exact(wire.sealed_prf_b64url).ok_or(invalid)?,
            )
            .map_err(|_| invalid)?,
        })
    }
}

fn decode_exact<const N: usize>(value: &str) -> Option<[u8; N]> {
    decode_bounded(value, N, N)?.try_into().ok()
}

/// The checks of an [`Envelope`] that need a key, a clock or a request the vault holds.
pub trait EnvelopeChecks: Sized {
    /// Verify the signed bytes without checking time: a replay can outlive the issue window.
    fn verify_for_replay(
        params: &SealParams,
        public_key: &[u8],
        fingerprint: &str,
    ) -> Result<Self, SecretError>;

    fn check_payload(&self, payload: &Answer) -> Result<(), SecretError>;

    /// Check the hash and clock only after lookup finds a pending request, not on replay.
    fn check_pending(
        &self,
        statement_sha256: &[u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
        now: i64,
    ) -> Result<(), SecretError>;
}

impl EnvelopeChecks for Envelope {
    fn verify_for_replay(
        params: &SealParams,
        public_key: &[u8],
        fingerprint: &str,
    ) -> Result<Self, SecretError> {
        let envelope = Self::from_bytes(&params.envelope, fingerprint)
            .map_err(|_| SecretError::ApprovalInvalid)?;
        verify_approval_signature(&params.envelope, &params.signature, public_key)?;
        Ok(envelope)
    }

    fn check_payload(&self, payload: &Answer) -> Result<(), SecretError> {
        if decode_lower_hex_32(&self.payload_sha256) != Some(payload.payload_sha256()) {
            return Err(SecretError::ApprovalInvalid);
        }
        Ok(())
    }

    fn check_pending(
        &self,
        statement_sha256: &[u8; 32],
        issued_at_ms: u64,
        expires_at_ms: u64,
        now: i64,
    ) -> Result<(), SecretError> {
        if decode_lower_hex_32(&self.statement_sha256).as_ref() != Some(statement_sha256)
            || now.abs_diff(self.issued_at_ms as i64) > SECRET_ISSUE_SKEW_LIMIT_MS as u64
            || self.issued_at_ms < issued_at_ms
            || self.issued_at_ms >= expires_at_ms
        {
            return Err(SecretError::ApprovalInvalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recovery::PrfOutput;
    use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::json;

    const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210";
    const COMPUTER: &str = "fed-computer:0123456789abcdef0123456789abcdef";

    fn b64(bytes: impl AsRef<[u8]>) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(bytes)
    }

    fn seal_json() -> Value {
        json!({
            "envelope_b64url": b64([1]),
            "signature_b64url": b64([2]),
            "credential_id_b64url": b64([0, 1, 0xff]),
            "kem_ciphertext_b64url": b64([0x2a; 1_088]),
            "sealed_prf_b64url": b64([0xe7; 72]),
        })
    }

    #[test]
    fn seal_param_length_boundaries() {
        for (member, accepted, refused) in [
            ("envelope_b64url", &[1, 1_024][..], &[0, 1_025][..]),
            ("signature_b64url", &[1, 256][..], &[0, 257][..]),
            ("credential_id_b64url", &[1, 1_023][..], &[0, 1_024][..]),
            (
                "kem_ciphertext_b64url",
                &[1_088][..],
                &[0, 1_087, 1_089][..],
            ),
            ("sealed_prf_b64url", &[72][..], &[0, 71, 73][..]),
        ] {
            let mut value = seal_json();
            for &len in accepted {
                value[member] = json!(b64(vec![0; len]));
                assert!(
                    SealParams::parse(&value).is_ok(),
                    "valid {member} length {len}"
                );
            }
            for &len in refused {
                value[member] = json!(b64(vec![0; len]));
                assert_eq!(
                    SealParams::parse(&value).err(),
                    Some(SecretError::InvalidParams),
                    "invalid {member} length {len}"
                );
            }
        }
    }

    #[test]
    fn seal_params_are_closed_unpadded_base64url() {
        let valid = seal_json();
        assert!(SealParams::parse(&valid).is_ok());
        let positional = json!([
            valid["envelope_b64url"],
            valid["signature_b64url"],
            valid["credential_id_b64url"],
            valid["kem_ciphertext_b64url"],
            valid["sealed_prf_b64url"],
        ]);
        assert_eq!(
            SealParams::parse(&positional).err(),
            Some(SecretError::InvalidParams)
        );
        for member in valid.as_object().unwrap().keys() {
            let mut missing = valid.clone();
            missing.as_object_mut().unwrap().remove(member).unwrap();
            assert_eq!(
                SealParams::parse(&missing).err(),
                Some(SecretError::InvalidParams),
                "missing {member}"
            );
            let mut invalid = valid.clone();
            for wrong in [json!("AA="), json!("+A"), json!(0)] {
                invalid[member] = wrong;
                assert_eq!(
                    SealParams::parse(&invalid).err(),
                    Some(SecretError::InvalidParams),
                    "invalid {member}"
                );
            }
        }
        let mut extra = valid;
        extra["extra"] = json!("AA");
        assert_eq!(
            SealParams::parse(&extra).err(),
            Some(SecretError::InvalidParams)
        );
    }

    const PAYLOAD_HASH: &str = "2e3b45467823e55a867e93c8c170b18935a653cf4dd7e8f6e8816302d5219913";

    fn literal_envelope(statement: &str, payload: &str) -> Vec<u8> {
        // Literal wire order, independent of the crate that encodes the envelope.
        format!(
            r#"{{"decision":"allow","device_fingerprint":"{FINGERPRINT}","issued_at_ms":123,"payload_sha256":"{payload}","request_id":"{REQUEST_ID}","statement_sha256":"{statement}","v":"ck-vault-recovery-passkey-envelope/v1"}}"#,
        ).into_bytes()
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x72; 32]).unwrap()
    }

    fn signed_params(bytes: Vec<u8>, payload: Answer) -> SealParams {
        let signature: Signature = signing_key().sign(&bytes);
        SealParams {
            envelope: bytes,
            signature: signature.to_der().as_bytes().to_vec(),
            payload,
        }
    }

    fn verify(params: &SealParams) -> Result<Envelope, SecretError> {
        let key = signing_key().verifying_key().to_encoded_point(false);
        Envelope::verify_for_replay(params, key.as_bytes(), FINGERPRINT)
    }

    fn verify_bytes(bytes: Vec<u8>) -> Result<Envelope, SecretError> {
        verify(&signed_params(
            bytes,
            SealParams::parse(&seal_json()).unwrap().payload,
        ))
    }

    #[test]
    fn envelope_canonical_bytes_and_signature() {
        let bytes = literal_envelope(&"1".repeat(64), PAYLOAD_HASH);
        let parsed = verify_bytes(bytes.clone()).unwrap();
        assert_eq!(parsed.request_id, REQUEST_ID);
        assert_eq!(parsed.issued_at_ms, 123);

        let text = std::str::from_utf8(&bytes).unwrap();
        for noncanonical in [
            format!(" {text}"),
            text.replace("allow", "all\\u006fw"),
            text.replacen('{', r#"{"issued_at_ms":123,"#, 1),
            text.replacen(r#"{"decision":"allow","#, "{", 1)
                .replace('}', r#","decision":"allow"}"#),
        ] {
            assert_eq!(
                verify_bytes(noncanonical.into_bytes()).err(),
                Some(SecretError::ApprovalInvalid)
            );
        }

        let mut params = signed_params(bytes, SealParams::parse(&seal_json()).unwrap().payload);
        let wrong_key = SigningKey::from_slice(&[0x73; 32]).unwrap();
        let wrong_verifier = wrong_key.verifying_key().to_encoded_point(false);
        assert_eq!(
            Envelope::verify_for_replay(&params, wrong_verifier.as_bytes(), FINGERPRINT).err(),
            Some(SecretError::ApprovalInvalid)
        );
        let signature: Signature = wrong_key.sign(&params.envelope);
        params.signature = signature.to_der().as_bytes().to_vec();
        assert_eq!(verify(&params).err(), Some(SecretError::ApprovalInvalid));
        params.signature = vec![0];
        assert_eq!(verify(&params).err(), Some(SecretError::ApprovalInvalid));
    }

    #[test]
    fn pending_approval_checks_statement_hash_skew_and_issue_window() {
        let hash = [0x11; 32];
        let envelope = verify_bytes(literal_envelope(&"11".repeat(32), PAYLOAD_HASH)).unwrap();
        assert_eq!(envelope.check_pending(&hash, 123, 600_123, 120_123), Ok(()));
        for (hash, issued, expires, now) in [
            ([0x12; 32], 123, 600_123, 123),
            (hash, 123, 600_123, 120_124),
            (hash, 124, 600_124, 123),
            (hash, 0, 123, 123),
        ] {
            assert_eq!(
                envelope.check_pending(&hash, issued, expires, now),
                Err(SecretError::ApprovalInvalid)
            );
        }
    }

    const PRF_OUTPUT: [u8; 32] = [0x9f; 32];

    /// A request, and an app's signed answer to it.
    fn answered_request() -> (DecapsulationKey, [u8; 32], SealParams) {
        let (key, public) = DecapsulationKey::generate().unwrap();
        let statement = Statement::new(REQUEST_ID, COMPUTER, "r", &[0; 32], &public, 123)
            .unwrap()
            .encode()
            .unwrap();
        let answer = seal_answer(&statement, &[0x25, 0xab, 0], &PRF_OUTPUT).unwrap();
        let envelope = envelope_bytes(&statement, &answer, FINGERPRINT, 123).unwrap();
        (
            key,
            statement_sha256(&statement),
            signed_params(envelope, answer),
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn transport_round_trip_and_redacted_debug() {
        let (key, hash, params) = answered_request();
        let envelope = verify(&params).unwrap();
        assert_eq!(envelope.check_payload(&params.payload), Ok(()));
        assert_eq!(envelope.check_pending(&hash, 123, 600_123, 123), Ok(()));
        assert_eq!(format!("{key:?}"), "DecapsulationKey { .. }");
        let prf = key.open(&hash, &params.payload).unwrap();
        assert_eq!(prf, PrfOutput::new(PRF_OUTPUT));
        assert_eq!(format!("{prf:?}"), "<redacted>");
    }

    #[test]
    fn payload_tampers_fail_approval_or_transport_when_resigned() {
        type Tamper = fn(&mut Vec<u8>, &mut [u8; 1_088], &mut [u8; 72]);
        let tampers: [Tamper; 3] = [
            |_, kem_ciphertext, _| kem_ciphertext[0] ^= 1,
            |_, _, sealed_prf| sealed_prf[24] ^= 1,
            |credential_id, _, _| credential_id[0] ^= 1,
        ];
        for tamper in tampers {
            let (key, hash, mut params) = answered_request();
            let mut credential_id = params.payload.credential_id().to_vec();
            let mut kem_ciphertext = *params.payload.kem_ciphertext();
            let mut sealed_prf = *params.payload.sealed_prf();
            tamper(&mut credential_id, &mut kem_ciphertext, &mut sealed_prf);
            params.payload = Answer::from_parts(credential_id, kem_ciphertext, sealed_prf).unwrap();
            assert_eq!(
                verify(&params).unwrap().check_payload(&params.payload),
                Err(SecretError::ApprovalInvalid)
            );

            let payload = params.payload;
            let resigned = signed_params(
                literal_envelope(&hex(&hash), &hex(&payload.payload_sha256())),
                payload,
            );
            let envelope = verify(&resigned).unwrap();
            assert_eq!(envelope.check_payload(&resigned.payload), Ok(()));
            assert_eq!(envelope.check_pending(&hash, 123, 600_123, 123), Ok(()));
            assert_eq!(key.open(&hash, &resigned.payload), Err(TransportInvalid));
        }
    }

    #[test]
    fn wrong_statement_hash_fails_pending_approval_after_valid_payload() {
        let (_key, hash, params) = answered_request();
        let mut wrong_hash = hash;
        wrong_hash[0] ^= 1;
        let payload = params.payload;
        let params = signed_params(
            literal_envelope(&hex(&wrong_hash), &hex(&payload.payload_sha256())),
            payload,
        );
        let envelope = verify(&params).unwrap();
        assert_eq!(envelope.check_payload(&params.payload), Ok(()));
        assert_eq!(
            envelope.check_pending(&hash, 123, 600_123, 123),
            Err(SecretError::ApprovalInvalid)
        );
    }
}
