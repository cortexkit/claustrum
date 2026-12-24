//! The answer to a vault's card: a passkey's PRF output, sealed to the statement's key.

use std::fmt;

use aws_lc_rs::{hkdf, kem};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    aead::{open_secret, seal_secret},
    statement::{statement_sha256, Statement, KEM_PUBLIC_BYTES},
    validate_passkey_credential_id, PrfOutput, RecoveryFileInvalid, NONCE_BYTES, SEALED_BYTES,
    SECRET_BYTES,
};

const TRANSPORT_INFO: &[u8] = b"claustrum/passkey-phone-transport/v1";

/// Bytes in an ML-KEM-768 ciphertext.
pub const KEM_CIPHERTEXT_BYTES: usize = 1_088;
/// Bytes in the sealed PRF output: a 24-byte nonce, then 48 bytes of ciphertext and tag.
pub const SEALED_PRF_BYTES: usize = NONCE_BYTES + SEALED_BYTES;

/// Three byte strings that an app sends, and the hash of them that its envelope binds.
/// None of them is secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    credential_id: Vec<u8>,
    kem_ciphertext: [u8; KEM_CIPHERTEXT_BYTES],
    sealed_prf: [u8; SEALED_PRF_BYTES],
    payload_sha256: [u8; 32],
}

impl Answer {
    /// Put a received answer together again. Only the length of the credential id is
    /// checked here; [`DecapsulationKey::open`] checks the contents.
    pub fn from_parts(
        credential_id: Vec<u8>,
        kem_ciphertext: [u8; KEM_CIPHERTEXT_BYTES],
        sealed_prf: [u8; SEALED_PRF_BYTES],
    ) -> Result<Self, RecoveryFileInvalid> {
        validate_passkey_credential_id(credential_id.len())?;
        // A valid credential id has at most 1,023 bytes, so its length fits in u16.
        let mut hash = Sha256::new();
        hash.update((credential_id.len() as u16).to_be_bytes());
        hash.update(&credential_id);
        hash.update(kem_ciphertext);
        hash.update(sealed_prf);
        Ok(Self {
            payload_sha256: hash.finalize().into(),
            credential_id,
            kem_ciphertext,
            sealed_prf,
        })
    }

    /// The id of the passkey that answered. Send it as `credential_id_b64url`.
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The ML-KEM-768 ciphertext. Send it as `kem_ciphertext_b64url`.
    pub fn kem_ciphertext(&self) -> &[u8; KEM_CIPHERTEXT_BYTES] {
        &self.kem_ciphertext
    }

    /// The sealed PRF output with its nonce in front. Send it as `sealed_prf_b64url`.
    pub fn sealed_prf(&self) -> &[u8; SEALED_PRF_BYTES] {
        &self.sealed_prf
    }

    /// SHA-256 over the big-endian two-byte length of the credential id, the credential id,
    /// the KEM ciphertext and the sealed PRF output. It covers the raw bytes, not their
    /// base64url text.
    pub fn payload_sha256(&self) -> [u8; 32] {
        self.payload_sha256
    }
}

/// Why [`seal_answer`] refused. No variant carries any of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealAnswerError {
    /// The statement bytes are not a valid statement.
    InvalidStatement,
    /// The credential id is empty or longer than 1,023 bytes.
    InvalidCredentialId,
    /// The PRF output is not 32 bytes, or all of its bytes are zero. Some authenticators
    /// answer this way when they don't support the PRF extension, so the person needs
    /// another passkey.
    InvalidPrfOutput,
    /// The statement's public key is not usable, or the random source failed.
    Encapsulation,
}

impl fmt::Display for SealAnswerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidStatement => "invalid recovery statement",
            Self::InvalidCredentialId => "invalid passkey credential id length",
            Self::InvalidPrfOutput => "the passkey returned no usable PRF output",
            Self::Encapsulation => "the recovery answer could not be sealed",
        })
    }
}

impl std::error::Error for SealAnswerError {}

/// Seal a passkey's PRF output so that only the vault that made the statement can open it.
///
/// `statement_bytes` are the card's decoded canonical bytes, from [`Statement::encode`].
/// `credential_id` names the passkey that answered, and `prf_output` is what it returned
/// for [`Statement::evaluated_prf_input`]. The operating system's random source supplies
/// the key encapsulation and the nonce, so two calls give two different answers.
pub fn seal_answer(
    statement_bytes: &[u8],
    credential_id: &[u8],
    prf_output: &[u8],
) -> Result<Answer, SealAnswerError> {
    let statement =
        Statement::from_bytes(statement_bytes).map_err(|_| SealAnswerError::InvalidStatement)?;
    validate_passkey_credential_id(credential_id.len())
        .map_err(|_| SealAnswerError::InvalidCredentialId)?;
    let prf_output: &[u8; SECRET_BYTES] = prf_output
        .try_into()
        .map_err(|_| SealAnswerError::InvalidPrfOutput)?;
    // Look at every byte before deciding, so the time taken says nothing about the output.
    if prf_output.iter().fold(0, |seen, byte| seen | byte) == 0 {
        return Err(SealAnswerError::InvalidPrfOutput);
    }

    let failed = SealAnswerError::Encapsulation;
    let public = statement.kem_public().ok_or(failed)?;
    let public = kem::EncapsulationKey::new(&kem::ML_KEM_768, &public).map_err(|_| failed)?;
    let (kem_ciphertext, shared) = public.encapsulate().map_err(|_| failed)?;
    let mut nonce = [0; NONCE_BYTES];
    getrandom::getrandom(&mut nonce).map_err(|_| failed)?;

    let hash = statement_sha256(statement_bytes);
    let key = derive_transport_key(shared.as_ref(), &hash).map_err(|_| failed)?;
    drop(shared);
    let sealed = seal_secret(
        &key,
        &nonce,
        &transport_aad(&hash, credential_id),
        prf_output,
    );
    let mut sealed_prf = [0; SEALED_PRF_BYTES];
    sealed_prf[..NONCE_BYTES].copy_from_slice(&nonce);
    sealed_prf[NONCE_BYTES..].copy_from_slice(&sealed);
    Answer::from_parts(
        credential_id.to_vec(),
        kem_ciphertext.as_ref().try_into().map_err(|_| failed)?,
        sealed_prf,
    )
    .map_err(|_| SealAnswerError::InvalidCredentialId)
}

/// The answer did not open. It was made for another statement, or it was changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportInvalid;

impl fmt::Display for TransportInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid phone recovery transport")
    }
}

impl std::error::Error for TransportInvalid {}

/// The vault's side of one request: a one-time ML-KEM-768 private key.
///
/// AWS-LC cleanses its private storage when it is freed. Only public bytes are exported,
/// so no reference to the private key escapes.
pub struct DecapsulationKey(kem::DecapsulationKey);

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecapsulationKey").finish_non_exhaustive()
    }
}

impl DecapsulationKey {
    /// Generate a key pair from the random source, and return the public key for the
    /// statement beside it.
    pub fn generate() -> Result<(Self, [u8; KEM_PUBLIC_BYTES]), TransportInvalid> {
        let failed = TransportInvalid;
        let key = kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(|_| failed)?;
        let public = key
            .encapsulation_key()
            .map_err(|_| failed)?
            .key_bytes()
            .map_err(|_| failed)?;
        Ok((Self(key), public.as_ref().try_into().map_err(|_| failed)?))
    }

    #[cfg(test)]
    pub(crate) fn from_expanded(bytes: &[u8]) -> Self {
        Self(kem::DecapsulationKey::new(&kem::ML_KEM_768, bytes).unwrap())
    }

    /// Consume the one-time key and open the answer to the statement with this hash.
    pub fn open(
        self,
        statement_sha256: &[u8; 32],
        answer: &Answer,
    ) -> Result<PrfOutput, TransportInvalid> {
        let shared = self
            .0
            .decapsulate(kem::Ciphertext::from(answer.kem_ciphertext.as_slice()))
            .map_err(|_| TransportInvalid)?;
        drop(self);
        // AWS-LC scrubs the shared secret on drop; the derived key is wiped on drop too.
        let key = derive_transport_key(shared.as_ref(), statement_sha256)?;
        drop(shared);
        let (nonce, sealed) = answer.sealed_prf.split_at(NONCE_BYTES);
        let prf = open_secret(
            &key,
            nonce.try_into().map_err(|_| TransportInvalid)?,
            &transport_aad(statement_sha256, &answer.credential_id),
            sealed.try_into().map_err(|_| TransportInvalid)?,
        )
        .map_err(|_| TransportInvalid)?;
        Ok(PrfOutput::new(*prf))
    }
}

/// The sealed PRF output is bound to the statement and to the passkey that answered.
fn transport_aad(statement_sha256: &[u8; 32], credential_id: &[u8]) -> Vec<u8> {
    [statement_sha256.as_slice(), credential_id].concat()
}

fn derive_transport_key(
    shared_secret: &[u8],
    statement_sha256: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, TransportInvalid> {
    let mut transport_key = Zeroizing::new([0; 32]);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, statement_sha256);
    // AWS-LC cleanses the intermediate pseudorandom key as well as its copy of the shared secret.
    salt.extract(shared_secret)
        .expand(&[TRANSPORT_INFO], hkdf::HKDF_SHA256)
        .map_err(|_| TransportInvalid)?
        .fill(transport_key.as_mut_slice())
        .map_err(|_| TransportInvalid)?;
    Ok(transport_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::{
        aead::{Aead, Payload},
        KeyInit, XChaCha20Poly1305, XNonce,
    };

    const PRF_OUTPUT: [u8; 32] = [0x9f; 32];
    const CREDENTIAL_ID: [u8; 3] = [0x25, 0xab, 0];

    fn statement() -> (DecapsulationKey, Vec<u8>) {
        let (key, public) = DecapsulationKey::generate().unwrap();
        let statement = Statement::new(
            "0123456789abcdef0123456789abcdef",
            "fed-computer:0123456789abcdef0123456789abcdef",
            "r",
            &[0; 32],
            &public,
            123,
        )
        .unwrap();
        (key, statement.encode().unwrap())
    }

    /// Open an answer from the wire labels and field order alone, without this crate's own
    /// derivation or associated data.
    fn open_like_the_contract(
        key: DecapsulationKey,
        statement: &[u8],
        answer: &Answer,
        aad: &[u8],
    ) -> Result<Vec<u8>, chacha20poly1305::Error> {
        let shared = key
            .0
            .decapsulate(kem::Ciphertext::from(answer.kem_ciphertext().as_slice()))
            .unwrap();
        let mut transport_key = [0; 32];
        ::hkdf::Hkdf::<Sha256>::new(Some(&Sha256::digest(statement)), shared.as_ref())
            .expand(b"claustrum/passkey-phone-transport/v1", &mut transport_key)
            .unwrap();
        let (nonce, msg) = answer.sealed_prf().split_at(24);
        XChaCha20Poly1305::new(&transport_key.into())
            .decrypt(XNonce::from_slice(nonce), Payload { msg, aad })
    }

    #[test]
    fn seal_answer_binds_the_statement_hash_and_the_credential_id() {
        let (key, statement) = statement();
        let answer = seal_answer(&statement, &CREDENTIAL_ID, &PRF_OUTPUT).unwrap();
        assert_eq!(answer.credential_id(), CREDENTIAL_ID);
        let hash = Sha256::digest(&statement);
        let aad = [hash.as_slice(), &CREDENTIAL_ID].concat();
        assert_eq!(
            open_like_the_contract(key, &statement, &answer, &aad),
            Ok(PRF_OUTPUT.to_vec())
        );
    }

    #[test]
    fn answers_open_only_for_their_statement_and_unchanged_parts() {
        let (key, bytes) = statement();
        let answer = seal_answer(&bytes, &CREDENTIAL_ID, &PRF_OUTPUT).unwrap();
        assert_eq!(format!("{key:?}"), "DecapsulationKey { .. }");
        assert_eq!(
            key.open(&statement_sha256(&bytes), &answer),
            Ok(PrfOutput::new(PRF_OUTPUT))
        );

        type Change = fn(&mut Vec<u8>, &mut [u8; 1_088], &mut [u8; 72], &mut [u8; 32]);
        let changes: [Change; 5] = [
            |credential_id, _, _, _| credential_id[0] ^= 1,
            |_, kem_ciphertext, _, _| kem_ciphertext[0] ^= 1,
            |_, _, sealed_prf, _| sealed_prf[0] ^= 1,
            |_, _, sealed_prf, _| sealed_prf[24] ^= 1,
            |_, _, _, statement_hash| statement_hash[0] ^= 1,
        ];
        for change in changes {
            let (key, bytes) = statement();
            let answer = seal_answer(&bytes, &CREDENTIAL_ID, &PRF_OUTPUT).unwrap();
            let mut credential_id = answer.credential_id().to_vec();
            let (mut kem_ciphertext, mut sealed_prf) =
                (*answer.kem_ciphertext(), *answer.sealed_prf());
            let mut hash = statement_sha256(&bytes);
            change(
                &mut credential_id,
                &mut kem_ciphertext,
                &mut sealed_prf,
                &mut hash,
            );
            let changed = Answer::from_parts(credential_id, kem_ciphertext, sealed_prf).unwrap();
            assert_eq!(key.open(&hash, &changed), Err(TransportInvalid));
        }
    }

    #[test]
    fn seal_answer_refuses_zero_and_wrong_length_prf_outputs() {
        let (_, statement) = statement();
        for prf_output in [&[0; 32][..], &[], &[1; 31], &[1; 33], &[1; 64]] {
            assert_eq!(
                seal_answer(&statement, &CREDENTIAL_ID, prf_output).err(),
                Some(SealAnswerError::InvalidPrfOutput),
                "{} bytes",
                prf_output.len()
            );
        }
        for set in [0, 31] {
            let mut one_bit = [0; 32];
            one_bit[set] = 1;
            assert!(seal_answer(&statement, &CREDENTIAL_ID, &one_bit).is_ok());
        }
    }

    #[test]
    fn seal_answer_refuses_a_bad_statement_or_credential_id() {
        let (_, statement) = statement();
        let mut spaced = statement.clone();
        spaced.push(b' ');
        for bytes in [&spaced[..], b"", b"{}"] {
            assert_eq!(
                seal_answer(bytes, &CREDENTIAL_ID, &PRF_OUTPUT).err(),
                Some(SealAnswerError::InvalidStatement)
            );
        }
        for (len, allowed) in [(0, false), (1, true), (1_023, true), (1_024, false)] {
            let result = seal_answer(&statement, &vec![7; len], &PRF_OUTPUT);
            assert_eq!(result.is_ok(), allowed, "credential id length {len}");
        }
    }

    #[test]
    fn two_answers_never_share_a_ciphertext_or_nonce() {
        let (_, statement) = statement();
        let seal = || seal_answer(&statement, &CREDENTIAL_ID, &PRF_OUTPUT).unwrap();
        let (first, second) = (seal(), seal());
        assert_ne!(first.kem_ciphertext(), second.kem_ciphertext());
        assert_ne!(first.sealed_prf()[..24], second.sealed_prf()[..24]);
    }

    #[test]
    fn payload_hash_binds_length_and_wire_order() {
        let answer = Answer::from_parts(vec![0, 1, 0xff], [0x2a; 1_088], [0xe7; 72]).unwrap();
        assert_eq!(
            crate::encoding::hex(&answer.payload_sha256()),
            "2e3b45467823e55a867e93c8c170b18935a653cf4dd7e8f6e8816302d5219913"
        );
    }

    #[test]
    fn transport_hkdf_uses_raw_statement_hash_as_salt() {
        let key = derive_transport_key(&[0x11; 32], &[0x37; 32]).unwrap();
        assert_eq!(
            crate::encoding::hex(key.as_slice()),
            "d1f7e3b420fac25c24948c51570787e33878ba24721e7f818ff9d55f82904e38"
        );
    }
}
