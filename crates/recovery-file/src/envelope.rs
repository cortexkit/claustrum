//! The envelope: the bytes an app signs to say that it allows this file.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    encoding::{canonical_bytes, hex, is_lower_hex, MAX_JSON_INTEGER},
    statement::{statement_sha256, Statement},
    Answer,
};

// Written as bytes because scripts/endpoint-hosts.py pins versioned byte strings only, and
// this one is part of what an app signs.
const ENVELOPE_VERSION: &str = match std::str::from_utf8(b"ck-vault-recovery-passkey-envelope/v1") {
    Ok(version) => version,
    Err(_) => panic!("the version is ASCII"),
};
const DECISION: &str = "allow";

/// The bytes are not a valid v1 envelope, or one can't be made from these values. The
/// error does not say which check failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnvelopeInvalid;

impl fmt::Display for EnvelopeInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid phone recovery envelope")
    }
}

impl std::error::Error for EnvelopeInvalid {}

/// What an app allows with its signature: one [`Answer`] to one [`Statement`].
///
/// This crate checks no signature and no time. A value of this type says only that the
/// bytes had the right form.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    v: String,
    decision: String,
    device_fingerprint: String,
    /// The request being answered, from the statement.
    pub request_id: String,
    /// SHA-256 of the statement's canonical bytes, as 64 lowercase hex characters.
    pub statement_sha256: String,
    /// [`Answer::payload_sha256`], as 64 lowercase hex characters.
    pub payload_sha256: String,
    /// When the app answered, in Unix milliseconds.
    pub issued_at_ms: u64,
}

impl Envelope {
    /// Read canonical envelope bytes that name the device with `fingerprint`.
    pub fn from_bytes(bytes: &[u8], fingerprint: &str) -> Result<Self, EnvelopeInvalid> {
        let envelope: Self = serde_json::from_slice(bytes).map_err(|_| EnvelopeInvalid)?;
        if envelope.v != ENVELOPE_VERSION
            || envelope.decision != DECISION
            || envelope.device_fingerprint != fingerprint
            || !is_lower_hex(&envelope.request_id, 16)
            || !is_lower_hex(&envelope.statement_sha256, 32)
            || !is_lower_hex(&envelope.payload_sha256, 32)
            || envelope.issued_at_ms > MAX_JSON_INTEGER
            || canonical_bytes(&envelope).map_err(|_| EnvelopeInvalid)? != bytes
        {
            return Err(EnvelopeInvalid);
        }
        Ok(envelope)
    }
}

/// The canonical bytes that the app signs with its own approval key, and then sends as
/// `envelope_b64url` beside the signature. Sign them exactly as returned.
///
/// `statement_bytes` must be the ones that `answer` was sealed for. `device_fingerprint`
/// names the approving device in lowercase hex. A paired phone or app uses the 32
/// characters after `fed-phone:` or `fed-app:` in its route identity. The desktop app on
/// the vault's own computer uses the 64 characters of the SHA-256 of its public key.
/// `issued_at_ms` is the current time in Unix milliseconds. The vault refuses an answer
/// from outside the statement's lifetime, which this function doesn't check.
pub fn envelope_bytes(
    statement_bytes: &[u8],
    answer: &Answer,
    device_fingerprint: &str,
    issued_at_ms: u64,
) -> Result<Vec<u8>, EnvelopeInvalid> {
    let statement = Statement::from_bytes(statement_bytes).map_err(|_| EnvelopeInvalid)?;
    if !(is_lower_hex(device_fingerprint, 16) || is_lower_hex(device_fingerprint, 32))
        || issued_at_ms > MAX_JSON_INTEGER
    {
        return Err(EnvelopeInvalid);
    }
    canonical_bytes(&Envelope {
        v: ENVELOPE_VERSION.into(),
        decision: DECISION.into(),
        device_fingerprint: device_fingerprint.into(),
        request_id: statement.request_id,
        statement_sha256: hex(&statement_sha256(statement_bytes)),
        payload_sha256: hex(&answer.payload_sha256()),
        issued_at_ms,
    })
    .map_err(|_| EnvelopeInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KEM_PUBLIC_BYTES;
    use serde_json::{json, Value};

    const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";
    const FINGERPRINT: &str = "fedcba9876543210fedcba9876543210";
    const PAYLOAD_HASH: &str = "2e3b45467823e55a867e93c8c170b18935a653cf4dd7e8f6e8816302d5219913";

    fn literal_envelope(statement: &str, payload: &str) -> Vec<u8> {
        // Literal wire order, independent of canonical_bytes and the Envelope fields.
        format!(
            r#"{{"decision":"allow","device_fingerprint":"{FINGERPRINT}","issued_at_ms":123,"payload_sha256":"{payload}","request_id":"{REQUEST_ID}","statement_sha256":"{statement}","v":"ck-vault-recovery-passkey-envelope/v1"}}"#,
        ).into_bytes()
    }

    fn read(bytes: Vec<u8>) -> Result<Envelope, EnvelopeInvalid> {
        Envelope::from_bytes(&bytes, FINGERPRINT)
    }

    #[test]
    fn envelope_bytes_are_the_literal_wire_form() {
        let statement = Statement::new(
            REQUEST_ID,
            "fed-computer:0123456789abcdef0123456789abcdef",
            "r",
            &[0; 32],
            &[0; KEM_PUBLIC_BYTES],
            123,
        )
        .unwrap()
        .encode()
        .unwrap();
        let answer = Answer::from_parts(vec![0, 1, 0xff], [0x2a; 1_088], [0xe7; 72]).unwrap();
        let make =
            |fingerprint: &str, issued| envelope_bytes(&statement, &answer, fingerprint, issued);
        assert_eq!(
            make(FINGERPRINT, 123).unwrap(),
            literal_envelope(
                "3b5a1e41433f823ab02abe071ca2d7af0c05edea9a5bdd62b0822ce103298252",
                PAYLOAD_HASH
            )
        );
        for (fingerprint, allowed) in [
            (FINGERPRINT.repeat(2), true),
            (FINGERPRINT.to_uppercase(), false),
            (format!("fed-phone:{FINGERPRINT}"), false),
            (FINGERPRINT[..31].into(), false),
            (String::new(), false),
        ] {
            assert_eq!(make(&fingerprint, 123).is_ok(), allowed, "{fingerprint}");
        }
        assert!(make(FINGERPRINT, 9_007_199_254_740_991).is_ok());
        assert!(make(FINGERPRINT, 9_007_199_254_740_992).is_err());
        let mut spaced = statement.clone();
        spaced.push(b' ');
        assert!(envelope_bytes(&spaced, &answer, FINGERPRINT, 123).is_err());
    }

    #[test]
    fn envelope_refuses_bytes_that_are_not_canonical() {
        let bytes = literal_envelope(&"1".repeat(64), PAYLOAD_HASH);
        assert_eq!(
            canonical_bytes(&read(bytes.clone()).unwrap()).unwrap(),
            bytes
        );
        let text = std::str::from_utf8(&bytes).unwrap();
        for noncanonical in [
            format!(" {text}"),
            text.replace("allow", "all\\u006fw"),
            text.replacen('{', r#"{"issued_at_ms":123,"#, 1),
            text.replacen(r#"{"decision":"allow","#, "{", 1)
                .replace('}', r#","decision":"allow"}"#),
        ] {
            assert_eq!(read(noncanonical.into_bytes()).err(), Some(EnvelopeInvalid));
        }
    }

    #[test]
    fn envelope_members_are_required_and_closed() {
        let valid: Value =
            serde_json::from_slice(&literal_envelope(&"1".repeat(64), PAYLOAD_HASH)).unwrap();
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
                read(canonical_bytes(&missing).unwrap()).err(),
                Some(EnvelopeInvalid),
                "missing {member}"
            );
        }
        let mut extra = valid;
        extra["extra"] = json!(true);
        assert_eq!(
            read(canonical_bytes(&extra).unwrap()).err(),
            Some(EnvelopeInvalid)
        );
    }

    #[test]
    fn envelope_member_rules() {
        let valid: Value =
            serde_json::from_slice(&literal_envelope(&"1".repeat(64), PAYLOAD_HASH)).unwrap();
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
                read(canonical_bytes(&value).unwrap()).err(),
                Some(EnvelopeInvalid),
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
                read(canonical_bytes(&value).unwrap()).is_ok(),
                allowed,
                "issue time {issued}"
            );
        }
    }
}
