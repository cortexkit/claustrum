//! The statement on a vault's card, and the PRF input an app derives from it.

use std::fmt;

use base64::prelude::{Engine, BASE64_URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    encoding::{canonical_bytes, decode_bounded, is_lower_hex, MAX_JSON_INTEGER},
    PASSKEY_RP_ID, SECRET_BYTES,
};

const STATEMENT_VERSION: &str = "ck-vault-recovery-passkey-statement/v1";
const KEM_NAME: &str = "ML-KEM-768";

/// How long a request can be answered, in milliseconds after its `issued_at_ms`.
pub const REQUEST_LIFETIME_MS: u64 = 600_000;
/// The longest statement, in decoded bytes.
pub const STATEMENT_MAX_BYTES: usize = 4_096;
/// Bytes in the statement's ML-KEM-768 public key.
pub const KEM_PUBLIC_BYTES: usize = 1_184;

/// The bytes are not a valid v1 statement. The error does not say which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementInvalid;

impl fmt::Display for StatementInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid phone recovery statement")
    }
}

impl std::error::Error for StatementInvalid {}

/// What the vault asks for on its card: one recovery file, for one recovery key, answered
/// to one computer.
///
/// Its encoding is canonical JSON, and both sides hash exactly those bytes. The struct
/// holds nothing secret.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    v: String,
    /// The vault's id for this request, 32 lowercase hex characters.
    pub request_id: String,
    /// The computer that asks: `fed-computer:` and 32 lowercase hex characters.
    pub computer: String,
    /// The id of the recovery key that the file will hold.
    pub recovery_key_id: String,
    rp_id: String,
    /// The raw 32-byte PRF input. Never pass it to a passkey as it is: use
    /// [`Statement::evaluated_prf_input`].
    pub prf_input_b64url: String,
    kem: String,
    /// The one-time ML-KEM-768 public key that the answer is sealed to.
    pub kem_public_b64url: String,
    /// When the vault made the request, in Unix milliseconds.
    pub issued_at_ms: u64,
    /// Always [`REQUEST_LIFETIME_MS`] after `issued_at_ms`. This crate has no clock, so the
    /// caller compares it with the time.
    pub expires_at_ms: u64,
}

impl Statement {
    /// Make the statement for a new request. The vault calls this; an app decodes one.
    pub fn new(
        request_id: &str,
        computer: &str,
        recovery_key_id: &str,
        prf_input: &[u8; SECRET_BYTES],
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

    /// Decode the `statement_b64url` of a card, with every check that needs no clock.
    ///
    /// `computer` is the `fed-computer:` id of the computer whose card this is, from your
    /// own connection to it and never from the card. A statement that names another
    /// computer is refused: answering it would give the PRF output for that other
    /// computer's recovery file to the one that filed the card.
    ///
    /// It also refuses another relying party or KEM, unknown members, and JSON that is not
    /// canonical, so [`Statement::encode`] gives back exactly the card's bytes.
    pub fn decode(statement_b64url: &str, computer: &str) -> Result<Self, StatementInvalid> {
        let statement = Self::decode_for_any_computer(statement_b64url)?;
        if statement.computer != computer {
            return Err(StatementInvalid);
        }
        Ok(statement)
    }

    /// Like [`Statement::decode`], without the check of the computer. This is for the vault,
    /// which reads back its own statements. An app must not answer what this returns.
    pub fn decode_for_any_computer(statement_b64url: &str) -> Result<Self, StatementInvalid> {
        let bytes =
            decode_bounded(statement_b64url, 1, STATEMENT_MAX_BYTES).ok_or(StatementInvalid)?;
        Self::from_bytes(&bytes)
    }

    /// Like [`Statement::decode_for_any_computer`], for the canonical bytes themselves.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StatementInvalid> {
        if bytes.len() > STATEMENT_MAX_BYTES {
            return Err(StatementInvalid);
        }
        let statement: Self = serde_json::from_slice(bytes).map_err(|_| StatementInvalid)?;
        if statement.encode()? != bytes {
            return Err(StatementInvalid);
        }
        Ok(statement)
    }

    /// The 32 bytes to pass to the passkey as the PRF input (`eval.first`), bound to the
    /// computer that asks. [`evaluated_prf_input`] says why.
    pub fn evaluated_prf_input(&self) -> Result<[u8; SECRET_BYTES], StatementInvalid> {
        let raw = decode_bounded(&self.prf_input_b64url, SECRET_BYTES, SECRET_BYTES)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(StatementInvalid)?;
        Ok(evaluated_prf_input(&self.computer, &raw))
    }

    pub(crate) fn kem_public(&self) -> Option<Vec<u8>> {
        decode_bounded(&self.kem_public_b64url, KEM_PUBLIC_BYTES, KEM_PUBLIC_BYTES)
    }

    fn check(&self) -> Result<(), StatementInvalid> {
        if self.v != STATEMENT_VERSION
            || !is_lower_hex(&self.request_id, 16)
            || !self
                .computer
                .strip_prefix("fed-computer:")
                .is_some_and(|id| is_lower_hex(id, 16))
            || self.recovery_key_id.is_empty()
            || self.rp_id != PASSKEY_RP_ID
            || decode_bounded(&self.prf_input_b64url, SECRET_BYTES, SECRET_BYTES).is_none()
            || self.kem != KEM_NAME
            || self.kem_public().is_none()
            || self.issued_at_ms > MAX_JSON_INTEGER
            || self.expires_at_ms != self.issued_at_ms + REQUEST_LIFETIME_MS
        {
            return Err(StatementInvalid);
        }
        Ok(())
    }
}

/// Hash the decoded canonical statement, not its base64url spelling.
pub fn statement_sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The 32 bytes an app passes as the passkey PRF `eval.first`, and the vault
/// writes into an app-made file's header in place of the raw statement input.
///
/// Every recovery file uses one passkey RP, and a file's header carries its PRF
/// input in clear. If the app evaluated a statement's input raw, a paired
/// computer that read another computer's file could file a card naming that
/// file's input and receive the PRF output that opens it. Binding the input to
/// the computer the app answers means a card can only produce outputs for
/// that computer's own app-made files. Openers still pass the header bytes
/// unchanged, so the file format stays the same.
pub fn evaluated_prf_input(computer: &str, prf_input: &[u8; SECRET_BYTES]) -> [u8; SECRET_BYTES] {
    let mut hash = Sha256::new();
    hash.update(b"ck-recovery-passkey-phone-prf/v1");
    hash.update([0]);
    hash.update(computer.as_bytes());
    hash.update([0]);
    hash.update(prf_input);
    hash.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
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

    fn unhex(hex: &str) -> [u8; 32] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
    }

    fn decode_statement_json(value: &Value) -> Result<Statement, StatementInvalid> {
        Statement::decode_for_any_computer(&b64(canonical_bytes(value).unwrap()))
    }

    #[test]
    fn evaluated_prf_input_matches_sha256_vector() {
        let input = unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let expected = unhex("e6d229171adb47940832d788cda8cd626a4b76c8457da7bb86b6ce9bc6d83311");
        assert_eq!(evaluated_prf_input(COMPUTER, &input), expected);
    }

    #[test]
    fn statement_gives_the_computer_bound_input_not_its_raw_one() {
        let statement = statement("r");
        let evaluated = statement.evaluated_prf_input().unwrap();
        assert_ne!(
            evaluated, [0; 32],
            "the raw input must never reach a passkey"
        );
        assert_eq!(evaluated, evaluated_prf_input(COMPUTER, &[0; 32]));
    }

    #[test]
    fn decode_refuses_a_statement_that_names_another_computer() {
        let card = b64(statement("r").encode().unwrap());
        assert_eq!(
            Statement::decode(&card, COMPUTER).unwrap().computer,
            COMPUTER
        );
        for other in [
            "fed-computer:fedcba9876543210fedcba9876543210",
            &COMPUTER["fed-computer:".len()..],
            "",
        ] {
            assert_eq!(
                Statement::decode(&card, other).err(),
                Some(StatementInvalid),
                "{other}"
            );
        }
    }

    #[test]
    fn evaluated_prf_input_changes_with_computer() {
        let input = [0; 32];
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
            statement_sha256(&encoded),
            unhex("3b5a1e41433f823ab02abe071ca2d7af0c05edea9a5bdd62b0822ce103298252"),
        );
        assert_eq!(
            Statement::decode_for_any_computer(&b64(&expected))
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
                Statement::decode_for_any_computer(&b64(noncanonical)).err(),
                Some(StatementInvalid)
            );
        }
        assert_eq!(
            Statement::decode_for_any_computer(&format!("{}=", b64(expected))).err(),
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
}
