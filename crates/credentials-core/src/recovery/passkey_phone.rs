//! Canonical approval messages and one-time PRF transport for phone recovery.

use std::fmt;

use aws_lc_rs::{hkdf, kem};
use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    open_secret, ENTROPY_BYTES, NONCE_BYTES, PASSKEY_CREDENTIAL_ID_MAX_BYTES, PASSKEY_RP_ID,
    SEALED_BYTES,
};
use crate::{
    agent_secret::{
        verify_approval_signature, SecretError, MAX_SECRET_JSON_INTEGER,
        RSA_APPROVAL_SIGNATURE_BYTES, SECRET_ISSUE_SKEW_LIMIT_MS,
    },
    enrollment::decode_lower_hex_32,
    federation::{is_lower_hex_16_bytes, is_lower_hex_sha256},
    secret::Secret,
};

const STATEMENT_VERSION: &str = "ck-vault-recovery-passkey-statement/v1";
const ENVELOPE_VERSION: &[u8] = b"ck-vault-recovery-passkey-envelope/v1";
const KEM_NAME: &str = "ML-KEM-768";
const TRANSPORT_INFO: &[u8] = b"claustrum/passkey-phone-transport/v1";

pub const REQUEST_LIFETIME_MS: u64 = 600_000;
pub const STATEMENT_MAX_BYTES: usize = 4_096;
pub const ENVELOPE_MAX_BYTES: usize = 1_024;
pub const SIGNATURE_MAX_BYTES: usize = RSA_APPROVAL_SIGNATURE_BYTES;
pub const KEM_PUBLIC_BYTES: usize = 1_184;
pub const KEM_CIPHERTEXT_BYTES: usize = 1_088;
pub const SEALED_PRF_BYTES: usize = NONCE_BYTES + SEALED_BYTES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementInvalid;

impl fmt::Display for StatementInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid phone recovery statement")
    }
}

impl std::error::Error for StatementInvalid {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    v: String,
    pub request_id: String,
    pub computer: String,
    pub recovery_key_id: String,
    rp_id: String,
    pub prf_input_b64url: String,
    kem: String,
    pub kem_public_b64url: String,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Statement {
    pub fn new(
        request_id: &str,
        computer: &str,
        recovery_key_id: &str,
        prf_input: &[u8; ENTROPY_BYTES],
        kem_public: &[u8; KEM_PUBLIC_BYTES],
        issued_at_ms: i64,
    ) -> Result<Self, StatementInvalid> {
        let issued_at_ms = u64::try_from(issued_at_ms).map_err(|_| StatementInvalid)?;
        let statement = Self {
            v: STATEMENT_VERSION.into(),
            request_id: request_id.into(),
            computer: computer.into(),
            recovery_key_id: recovery_key_id.into(),
            rp_id: PASSKEY_RP_ID.into(),
            prf_input_b64url: BASE64_URL_SAFE_NO_PAD.encode(prf_input),
            kem: KEM_NAME.into(),
            kem_public_b64url: BASE64_URL_SAFE_NO_PAD.encode(kem_public),
            issued_at_ms,
            expires_at_ms: issued_at_ms + REQUEST_LIFETIME_MS,
        };
        statement.check()?;
        Ok(statement)
    }

    /// Encode the statement to canonical JSON bytes, before base64url wrapping.
    pub fn encode(&self) -> Result<Vec<u8>, StatementInvalid> {
        self.check()?;
        let bytes = canonical_bytes(self).map_err(|_| StatementInvalid)?;
        if bytes.len() > STATEMENT_MAX_BYTES {
            return Err(StatementInvalid);
        }
        Ok(bytes)
    }

    pub fn decode(statement_b64url: &str) -> Result<Self, StatementInvalid> {
        let bytes =
            decode_bounded(statement_b64url, 1, STATEMENT_MAX_BYTES).ok_or(StatementInvalid)?;
        let statement: Self = serde_json::from_slice(&bytes).map_err(|_| StatementInvalid)?;
        if statement.encode()? != bytes {
            return Err(StatementInvalid);
        }
        Ok(statement)
    }

    fn check(&self) -> Result<(), StatementInvalid> {
        if self.v != STATEMENT_VERSION
            || !is_lower_hex_16_bytes(&self.request_id)
            || !self
                .computer
                .strip_prefix("fed-computer:")
                .is_some_and(is_lower_hex_16_bytes)
            || self.recovery_key_id.is_empty()
            || self.rp_id != PASSKEY_RP_ID
            || decode_bounded(&self.prf_input_b64url, ENTROPY_BYTES, ENTROPY_BYTES).is_none()
            || self.kem != KEM_NAME
            || decode_bounded(&self.kem_public_b64url, KEM_PUBLIC_BYTES, KEM_PUBLIC_BYTES).is_none()
            || self.issued_at_ms > MAX_SECRET_JSON_INTEGER
            || self.expires_at_ms != self.issued_at_ms + REQUEST_LIFETIME_MS
        {
            return Err(StatementInvalid);
        }
        Ok(())
    }
}

fn canonical_bytes(value: &impl Serialize) -> serde_json::Result<Vec<u8>> {
    // As with vault access, ASCII field names sort in RFC 8785 order.
    let mut value = serde_json::to_value(value)?;
    value.sort_all_objects();
    serde_json::to_vec(&value)
}

fn decode_bounded(value: &str, min_bytes: usize, max_bytes: usize) -> Option<Vec<u8>> {
    // Bound the allocation before decoding even a malformed base64url value.
    if value.len() > (max_bytes * 4).div_ceil(3) {
        return None;
    }
    let bytes = BASE64_URL_SAFE_NO_PAD.decode(value).ok()?;
    (min_bytes..=max_bytes)
        .contains(&bytes.len())
        .then_some(bytes)
}

/// Hash the decoded canonical statement, not its base64url spelling.
pub fn statement_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The 32 bytes the phone passes as the passkey PRF `eval.first`, and the vault
/// writes into a phone-made file's header in place of the raw statement input.
///
/// Every recovery file uses one passkey RP, and a file's header carries its PRF
/// input in clear. If the phone evaluated a statement's input raw, a paired
/// computer that read another computer's file could file a card naming that
/// file's input and receive the PRF output that opens it. Binding the input to
/// the computer the phone answers means a card can only produce outputs for
/// that computer's own phone-made files. Openers still pass the header bytes
/// unchanged, so the file format stays the same.
pub fn evaluated_prf_input(computer: &str, prf_input: &[u8; ENTROPY_BYTES]) -> [u8; ENTROPY_BYTES] {
    let mut hash = Sha256::new();
    hash.update(b"ck-recovery-passkey-phone-prf/v1");
    hash.update([0]);
    hash.update(computer.as_bytes());
    hash.update([0]);
    hash.update(prf_input);
    hash.finalize().into()
}

/// The decoded parameters. At this stage neither approval nor transport is checked.
pub struct SealParams {
    pub envelope: Vec<u8>,
    pub signature: Vec<u8>,
    pub payload: SealPayload,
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
            payload: SealPayload {
                credential_id: decode_bounded(
                    wire.credential_id_b64url,
                    1,
                    PASSKEY_CREDENTIAL_ID_MAX_BYTES,
                )
                .ok_or(invalid)?,
                kem_ciphertext: decode_exact(wire.kem_ciphertext_b64url).ok_or(invalid)?,
                sealed_prf: decode_exact(wire.sealed_prf_b64url).ok_or(invalid)?,
            },
        })
    }
}

fn decode_exact<const N: usize>(value: &str) -> Option<[u8; N]> {
    decode_bounded(value, N, N)?.try_into().ok()
}

/// The three byte strings bound into the signed envelope, also used to recognize replays.
#[derive(PartialEq, Eq)]
pub struct SealPayload {
    credential_id: Vec<u8>,
    kem_ciphertext: [u8; KEM_CIPHERTEXT_BYTES],
    sealed_prf: [u8; SEALED_PRF_BYTES],
}

impl SealPayload {
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    pub fn kem_ciphertext(&self) -> &[u8; KEM_CIPHERTEXT_BYTES] {
        &self.kem_ciphertext
    }

    pub fn sealed_prf(&self) -> &[u8; SEALED_PRF_BYTES] {
        &self.sealed_prf
    }

    pub fn sha256(&self) -> [u8; 32] {
        // Parsing caps credential ids at 1,023 bytes, so their length fits in u16.
        let mut hash = Sha256::new();
        hash.update((self.credential_id.len() as u16).to_be_bytes());
        hash.update(&self.credential_id);
        hash.update(self.kem_ciphertext);
        hash.update(self.sealed_prf);
        hash.finalize().into()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    v: String,
    decision: String,
    device_fingerprint: String,
    pub request_id: String,
    pub statement_sha256: String,
    pub payload_sha256: String,
    pub issued_at_ms: u64,
}

impl Envelope {
    fn parse_for_replay(
        bytes: &[u8],
        fingerprint: &str,
        expected_tag: &[u8],
    ) -> Result<Self, SecretError> {
        let invalid = SecretError::ApprovalInvalid;
        let envelope: Self = serde_json::from_slice(bytes).map_err(|_| invalid)?;
        if envelope.v.as_bytes() != expected_tag
            || envelope.decision != "allow"
            || envelope.device_fingerprint != fingerprint
            || !is_lower_hex_16_bytes(&envelope.request_id)
            || !is_lower_hex_sha256(&envelope.statement_sha256)
            || !is_lower_hex_sha256(&envelope.payload_sha256)
            || envelope.issued_at_ms > MAX_SECRET_JSON_INTEGER
            || canonical_bytes(&envelope).map_err(|_| invalid)? != bytes
        {
            return Err(invalid);
        }
        Ok(envelope)
    }

    /// Read an envelope that nobody has signed yet, with every check of the signed one.
    pub(crate) fn read_unverified(bytes: &[u8], fingerprint: &str) -> Result<Self, SecretError> {
        Self::parse_for_replay(bytes, fingerprint, ENVELOPE_VERSION)
    }

    /// Verify the signed bytes without checking time: a replay can outlive the issue window.
    pub fn verify_for_replay(
        params: &SealParams,
        public_key: &[u8],
        fingerprint: &str,
    ) -> Result<Self, SecretError> {
        let envelope = Self::parse_for_replay(&params.envelope, fingerprint, ENVELOPE_VERSION)?;
        verify_approval_signature(&params.envelope, &params.signature, public_key)?;
        Ok(envelope)
    }

    pub fn check_payload(&self, payload: &SealPayload) -> Result<(), SecretError> {
        if decode_lower_hex_32(&self.payload_sha256) != Some(payload.sha256()) {
            return Err(SecretError::ApprovalInvalid);
        }
        Ok(())
    }

    /// Check the hash and clock only after lookup finds a pending request, not on replay.
    pub fn check_pending(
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportInvalid;

impl fmt::Display for TransportInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid phone recovery transport")
    }
}

impl std::error::Error for TransportInvalid {}

/// Owns the AWS-LC key, whose private storage is cleansed when freed.
/// Only public bytes are exported, so no reference to the private key escapes.
pub struct DecapsulationKey(kem::DecapsulationKey);

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    pub fn generate() -> Result<(Self, [u8; KEM_PUBLIC_BYTES]), SecretError> {
        let failed = SecretError::StoreError;
        let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(|_| failed)?;
        let public = key
            .encapsulation_key()
            .map_err(|_| failed)?
            .key_bytes()
            .map_err(|_| failed)?;
        Ok((Self(key), public.as_ref().try_into().map_err(|_| failed)?))
    }

    /// Consume the one-time key and open the fixed-size authenticated PRF output.
    pub fn open(
        self,
        statement_sha256: &[u8; 32],
        payload: &SealPayload,
    ) -> Result<Secret<[u8; ENTROPY_BYTES]>, TransportInvalid> {
        let shared = self
            .0
            .decapsulate(kem::Ciphertext::from(payload.kem_ciphertext.as_slice()))
            .map_err(|_| TransportInvalid)?;
        drop(self);
        // AWS-LC scrubs the shared secret on drop; keep the derived key in a secret buffer too.
        let key = derive_transport_key(shared.as_ref(), statement_sha256)?;
        drop(shared);
        let mut aad = Vec::with_capacity(statement_sha256.len() + payload.credential_id.len());
        aad.extend_from_slice(statement_sha256);
        aad.extend_from_slice(&payload.credential_id);
        let (nonce, sealed) = payload.sealed_prf.split_at(NONCE_BYTES);
        let prf = open_secret(
            &key,
            nonce.try_into().map_err(|_| TransportInvalid)?,
            &aad,
            sealed.try_into().map_err(|_| TransportInvalid)?,
        )
        .map_err(|_| TransportInvalid)?;
        Ok(Secret::new(*prf))
    }
}

fn derive_transport_key(
    shared_secret: &[u8],
    statement_sha256: &[u8; 32],
) -> Result<Secret<[u8; 32]>, TransportInvalid> {
    let mut transport_key = Zeroizing::new([0; 32]);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, statement_sha256);
    // AWS-LC cleanses the intermediate PRK as well as its copy of the shared secret.
    salt.extract(shared_secret)
        .expand(&[TRANSPORT_INFO], hkdf::HKDF_SHA256)
        .map_err(|_| TransportInvalid)?
        .fill(transport_key.as_mut_slice())
        .map_err(|_| TransportInvalid)?;
    Ok(Secret::new(*transport_key))
}

/// Build a phone payload for daemon tests without linking the phone's crypto
/// dependencies into the daemon.
#[cfg(feature = "test-support")]
pub fn seal_payload_for_test(
    kem_public: &[u8],
    statement_hash: &[u8; 32],
    credential_id: Vec<u8>,
    nonce: &[u8; NONCE_BYTES],
    prf_output: &Secret<[u8; ENTROPY_BYTES]>,
) -> Result<SealPayload, TransportInvalid> {
    let public =
        kem::EncapsulationKey::new(&kem::ML_KEM_768, kem_public).map_err(|_| TransportInvalid)?;
    let (ciphertext, shared) = public.encapsulate().map_err(|_| TransportInvalid)?;
    let key = derive_transport_key(shared.as_ref(), statement_hash)?;
    drop(shared);
    let aad = [statement_hash.as_slice(), credential_id.as_slice()].concat();
    let sealed = super::seal_secret(&key, nonce, &aad, prf_output.expose());
    let mut sealed_prf = [0; SEALED_PRF_BYTES];
    sealed_prf[..NONCE_BYTES].copy_from_slice(nonce);
    sealed_prf[NONCE_BYTES..].copy_from_slice(&sealed);
    Ok(SealPayload {
        credential_id,
        kem_ciphertext: ciphertext
            .as_ref()
            .try_into()
            .map_err(|_| TransportInvalid)?,
        sealed_prf,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::hkdf::Hkdf;
    use chacha20poly1305::{
        aead::{Aead, Payload},
        KeyInit, XChaCha20Poly1305, XNonce,
    };
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};
    use serde_json::json;

    const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210";
    const COMPUTER: &str = "fed-computer:0123456789abcdef0123456789abcdef";

    fn statement(recovery_key_id: &str) -> Statement {
        Statement::new(
            REQUEST_ID,
            COMPUTER,
            recovery_key_id,
            &[0; 32],
            &[0; KEM_PUBLIC_BYTES],
            123,
        )
        .unwrap()
    }

    fn b64(bytes: impl AsRef<[u8]>) -> String {
        BASE64_URL_SAFE_NO_PAD.encode(bytes)
    }

    fn statement_json() -> Value {
        serde_json::from_slice(&statement("r").encode().unwrap()).unwrap()
    }

    fn decode_statement_json(value: &Value) -> Result<Statement, StatementInvalid> {
        Statement::decode(&b64(canonical_bytes(value).unwrap()))
    }

    #[test]
    fn evaluated_prf_input_matches_sha256_vector() {
        let input =
            decode_lower_hex_32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let expected =
            decode_lower_hex_32("e6d229171adb47940832d788cda8cd626a4b76c8457da7bb86b6ce9bc6d83311")
                .unwrap();
        assert_eq!(evaluated_prf_input(COMPUTER, &input), expected);
    }

    #[test]
    fn evaluated_prf_input_changes_with_computer() {
        let input = [0; ENTROPY_BYTES];
        assert_ne!(
            evaluated_prf_input(COMPUTER, &input),
            evaluated_prf_input("fed-computer:fedcba9876543210fedcba9876543210", &input),
        );
    }

    #[test]
    fn statement_canonical_bytes() {
        let expected = format!(
            r#"{{"computer":"fed-computer:0123456789abcdef0123456789abcdef","expires_at_ms":600123,"issued_at_ms":123,"kem":"ML-KEM-768","kem_public_b64url":"{}","prf_input_b64url":"{}","recovery_key_id":"r","request_id":"0123456789abcdef0123456789abcdef","rp_id":"recovery.cortexkit.io","v":"ck-vault-recovery-passkey-statement/v1"}}"#,
            "A".repeat(1_579),
            "A".repeat(43),
        );
        let encoded = statement("r").encode().unwrap();
        assert_eq!(encoded, expected.as_bytes());
        assert_eq!(
            Some(statement_sha256(&encoded)),
            decode_lower_hex_32("3b5a1e41433f823ab02abe071ca2d7af0c05edea9a5bdd62b0822ce103298252"),
        );
        assert_eq!(
            Statement::decode(&b64(&expected))
                .unwrap()
                .encode()
                .unwrap(),
            encoded
        );

        for noncanonical in [
            format!(" {expected}"),
            expected.replace("fed-computer", "fed\\u002dcomputer"),
            expected.replacen('{', r#"{"issued_at_ms":123,"#, 1),
            expected
                .replacen('{', r#"{"v":"ck-vault-recovery-passkey-statement/v1","#, 1)
                .replace(r#","v":"ck-vault-recovery-passkey-statement/v1""#, ""),
        ] {
            assert_eq!(
                Statement::decode(&b64(noncanonical)).err(),
                Some(StatementInvalid)
            );
        }
        assert_eq!(
            Statement::decode(&format!("{}=", b64(expected))).err(),
            Some(StatementInvalid)
        );
    }

    #[test]
    fn statement_members_are_required_and_closed() {
        let valid = statement_json();
        assert!(decode_statement_json(&valid).is_ok());
        for member in [
            "v",
            "request_id",
            "computer",
            "recovery_key_id",
            "rp_id",
            "prf_input_b64url",
            "kem",
            "kem_public_b64url",
            "issued_at_ms",
            "expires_at_ms",
        ] {
            let mut missing = valid.clone();
            assert!(missing.as_object_mut().unwrap().remove(member).is_some());
            assert_eq!(
                decode_statement_json(&missing).err(),
                Some(StatementInvalid),
                "missing {member}"
            );
        }
        let mut extra = valid;
        extra["computer_name"] = json!("laptop");
        assert_eq!(decode_statement_json(&extra).err(), Some(StatementInvalid));
    }

    #[test]
    fn statement_member_rules() {
        let valid = statement_json();
        for (member, wrong) in [
            ("v", json!("ck-vault-access-statement/v1")),
            ("request_id", json!(&REQUEST_ID[..31])),
            ("request_id", json!(REQUEST_ID.to_uppercase())),
            ("request_id", json!(format!("g{}", &REQUEST_ID[1..]))),
            ("computer", json!(REQUEST_ID)),
            ("computer", json!(format!("fed-phone:{REQUEST_ID}"))),
            (
                "computer",
                json!(format!("fed-computer:{}", REQUEST_ID.to_uppercase())),
            ),
            ("recovery_key_id", json!("")),
            ("recovery_key_id", json!(1)),
            ("rp_id", json!("")),
            ("prf_input_b64url", json!(b64([0; 31]))),
            ("prf_input_b64url", json!(b64([0; 33]))),
            ("prf_input_b64url", json!(format!("{}=", b64([0; 32])))),
            ("prf_input_b64url", json!(format!("{}+", "A".repeat(42)))),
            ("prf_input_b64url", json!(format!("{}B", "A".repeat(42)))),
            ("kem", json!("ML-KEM-512")),
            (
                "kem_public_b64url",
                json!(format!("{}=", b64([0; KEM_PUBLIC_BYTES]))),
            ),
            ("issued_at_ms", json!(-1)),
            ("issued_at_ms", json!(123.0)),
            ("issued_at_ms", json!("123")),
            ("expires_at_ms", json!(600_122)),
            ("expires_at_ms", json!(600_124)),
            ("expires_at_ms", json!(600_123.0)),
        ] {
            let mut value = valid.clone();
            value[member] = wrong;
            assert_eq!(
                decode_statement_json(&value).err(),
                Some(StatementInvalid),
                "invalid {member}"
            );
        }
        for (issued, allowed) in [
            (0, true),
            (9_007_199_254_740_991_u64, true),
            (9_007_199_254_740_992, false),
        ] {
            let mut value = valid.clone();
            value["issued_at_ms"] = json!(issued);
            value["expires_at_ms"] = json!(issued + 600_000);
            assert_eq!(
                decode_statement_json(&value).is_ok(),
                allowed,
                "issue time {issued}"
            );
        }
    }

    #[test]
    fn statement_kem_public_length_boundary() {
        for (len, allowed) in [(1_183, false), (1_184, true), (1_185, false)] {
            let mut value = statement_json();
            // Deliberately not a generated KEM key: the codec checks only the length.
            value["kem_public_b64url"] = json!(b64(vec![0xff; len]));
            assert_eq!(
                decode_statement_json(&value).is_ok(),
                allowed,
                "public key length {len}"
            );
        }
    }

    #[test]
    fn statement_decoded_size_boundary() {
        for (len, allowed) in [(4_096, true), (4_097, false)] {
            let mut value = statement_json();
            let size = canonical_bytes(&value).unwrap().len();
            let recovery_key_id = "a".repeat(len - size + 1);
            value["recovery_key_id"] = json!(recovery_key_id);
            assert_eq!(canonical_bytes(&value).unwrap().len(), len);
            assert_eq!(
                decode_statement_json(&value).is_ok(),
                allowed,
                "decode length {len}"
            );
            assert_eq!(
                statement(&recovery_key_id).encode().is_ok(),
                allowed,
                "encode length {len}"
            );
        }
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

    #[test]
    fn payload_hash_binds_length_and_wire_order() {
        let params = SealParams::parse(&seal_json()).unwrap();
        assert_eq!(
            Some(params.payload.sha256()),
            decode_lower_hex_32(PAYLOAD_HASH)
        );
    }

    fn envelope_bytes(statement: &str, payload: &str) -> Vec<u8> {
        // Literal wire order, independent of canonical_bytes and the Envelope fields.
        format!(
            r#"{{"decision":"allow","device_fingerprint":"{FINGERPRINT}","issued_at_ms":123,"payload_sha256":"{payload}","request_id":"{REQUEST_ID}","statement_sha256":"{statement}","v":"ck-vault-recovery-passkey-envelope/v1"}}"#,
        ).into_bytes()
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_slice(&[0x72; 32]).unwrap()
    }

    fn signed_params(bytes: Vec<u8>, payload: SealPayload) -> SealParams {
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
        let bytes = envelope_bytes(&"1".repeat(64), PAYLOAD_HASH);
        let parsed = verify_bytes(bytes.clone()).unwrap();
        assert_eq!(parsed.request_id, REQUEST_ID);
        assert_eq!(parsed.issued_at_ms, 123);
        assert_eq!(canonical_bytes(&parsed).unwrap(), bytes);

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
    fn envelope_members_are_required_and_closed() {
        let valid: Value =
            serde_json::from_slice(&envelope_bytes(&"1".repeat(64), PAYLOAD_HASH)).unwrap();
        for member in [
            "v",
            "decision",
            "device_fingerprint",
            "request_id",
            "statement_sha256",
            "payload_sha256",
            "issued_at_ms",
        ] {
            let mut missing = valid.clone();
            assert!(missing.as_object_mut().unwrap().remove(member).is_some());
            assert_eq!(
                verify_bytes(canonical_bytes(&missing).unwrap()).err(),
                Some(SecretError::ApprovalInvalid),
                "missing {member}"
            );
        }
        let mut extra = valid;
        extra["extra"] = json!(true);
        assert_eq!(
            verify_bytes(canonical_bytes(&extra).unwrap()).err(),
            Some(SecretError::ApprovalInvalid)
        );
    }

    #[test]
    fn envelope_member_rules() {
        let valid: Value =
            serde_json::from_slice(&envelope_bytes(&"1".repeat(64), PAYLOAD_HASH)).unwrap();
        for (member, wrong) in [
            ("v", json!("ck-vault-access-envelope/v1")),
            ("decision", json!("deny")),
            ("device_fingerprint", json!(REQUEST_ID)),
            ("device_fingerprint", json!(null)),
            ("request_id", json!(&REQUEST_ID[..31])),
            ("request_id", json!(REQUEST_ID.to_uppercase())),
            ("statement_sha256", json!("1".repeat(63))),
            ("statement_sha256", json!("A".repeat(64))),
            ("payload_sha256", json!("1".repeat(65))),
            ("payload_sha256", json!("g".repeat(64))),
            ("issued_at_ms", json!(-1)),
            ("issued_at_ms", json!(123.0)),
            ("issued_at_ms", json!("123")),
        ] {
            let mut value = valid.clone();
            value[member] = wrong;
            assert_eq!(
                verify_bytes(canonical_bytes(&value).unwrap()).err(),
                Some(SecretError::ApprovalInvalid),
                "invalid {member}"
            );
        }
        for (issued, allowed) in [
            (0, true),
            (9_007_199_254_740_991_u64, true),
            (9_007_199_254_740_992, false),
        ] {
            let mut value = valid.clone();
            value["issued_at_ms"] = json!(issued);
            assert_eq!(
                verify_bytes(canonical_bytes(&value).unwrap()).is_ok(),
                allowed,
                "issue time {issued}"
            );
        }
    }

    #[test]
    fn pending_approval_checks_statement_hash_skew_and_issue_window() {
        let hash = [0x11; 32];
        let envelope = verify_bytes(envelope_bytes(&"11".repeat(32), PAYLOAD_HASH)).unwrap();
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

    #[test]
    fn transport_hkdf_uses_raw_statement_hash_as_salt() {
        let key = derive_transport_key(&[0x11; 32], &[0x37; 32]).unwrap();
        let expected =
            decode_lower_hex_32("d1f7e3b420fac25c24948c51570787e33878ba24721e7f818ff9d55f82904e38")
                .unwrap();
        assert_eq!(key, Secret::new(expected));
    }

    const PRF_OUTPUT: [u8; 32] = [0x9f; 32];

    fn transport_fixture() -> (DecapsulationKey, [u8; 32], SealPayload) {
        let (key, public) = DecapsulationKey::generate().unwrap();
        let statement = Statement::new(REQUEST_ID, COMPUTER, "r", &[0; 32], &public, 123)
            .unwrap()
            .encode()
            .unwrap();
        let hash = statement_sha256(&statement);
        let encapsulation_key = kem::EncapsulationKey::new(&kem::ML_KEM_768, &public).unwrap();
        let (ciphertext, shared) = encapsulation_key.encapsulate().unwrap();

        // Model the phone's encryption directly from the wire labels and field order.
        let nonce = [0x25; 24];
        let credential_id: Vec<u8> = vec![0x25, 0xab, 0];
        let mut transport_key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&hash), shared.as_ref())
            .expand(
                b"claustrum/passkey-phone-transport/v1",
                transport_key.as_mut_slice(),
            )
            .unwrap();
        let aead = XChaCha20Poly1305::new((&*transport_key).into());
        let ciphertext_and_tag = aead
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &PRF_OUTPUT,
                    aad: &[hash.as_slice(), credential_id.as_slice()].concat(),
                },
            )
            .unwrap();
        (
            key,
            hash,
            SealPayload {
                credential_id,
                kem_ciphertext: ciphertext.as_ref().try_into().unwrap(),
                sealed_prf: [nonce.as_slice(), &ciphertext_and_tag]
                    .concat()
                    .try_into()
                    .unwrap(),
            },
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn transport_round_trip_and_redacted_debug() {
        let (key, hash, payload) = transport_fixture();
        let params = signed_params(
            envelope_bytes(&hex(&hash), &hex(&payload.sha256())),
            payload,
        );
        let envelope = verify(&params).unwrap();
        assert_eq!(envelope.check_payload(&params.payload), Ok(()));
        assert_eq!(envelope.check_pending(&hash, 123, 600_123, 123), Ok(()));
        assert_eq!(format!("{key:?}"), "DecapsulationKey { .. }");
        let prf = key.open(&hash, &params.payload).unwrap();
        assert_eq!(prf, Secret::new(PRF_OUTPUT));
        assert_eq!(format!("{prf:?}"), "<redacted>");
    }

    #[test]
    fn payload_tampers_fail_approval_or_transport_when_resigned() {
        let tampers: [fn(&mut SealPayload); 3] = [
            |p| p.kem_ciphertext[0] ^= 1,
            |p| p.sealed_prf[24] ^= 1,
            |p| p.credential_id[0] ^= 1,
        ];
        for tamper in tampers {
            let (key, hash, payload) = transport_fixture();
            let mut params = signed_params(
                envelope_bytes(&hex(&hash), &hex(&payload.sha256())),
                payload,
            );
            tamper(&mut params.payload);
            assert_eq!(
                verify(&params).unwrap().check_payload(&params.payload),
                Err(SecretError::ApprovalInvalid)
            );

            let payload = params.payload;
            let resigned = signed_params(
                envelope_bytes(&hex(&hash), &hex(&payload.sha256())),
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
        let (_key, hash, payload) = transport_fixture();
        let mut wrong_hash = hash;
        wrong_hash[0] ^= 1;
        let params = signed_params(
            envelope_bytes(&hex(&wrong_hash), &hex(&payload.sha256())),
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
